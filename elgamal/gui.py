"""Графический интерфейс (окно программы) протокола ЭЦП Эль-Гамаля.

Модули tkinter/threading/time используются ТОЛЬКО для интерфейса;
вся криптография — в пакете elgamal без единого импорта сторонних
или стандартных модулей.
"""

import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from .primes import (GenerationStats, PrimalityResult, fermat_test, generate_prime,
                     generate_safe_prime, miller_rabin_test, solovay_strassen_test,
                     trial_division_test)
from .protocol import (Channel, Participant, ReceiveReport, SendReport,
                       Transmission, distribute_keys, receive_message, send_message)
from .rng import SecureRandom
from .scheme import block_payload_size

APP_TITLE = "Протокол ЭЦП Эль-Гамаля — практическая работа № 5"
NAMES = ("Алиса", "Боб")
DEFAULT_MESSAGE = ("Боб, привет! Передаю договор № 42 от 11.11.2026. "
                   "Сумма: 1 000 000 руб. Подпись Алисы прилагается.")

GREEN = "#1b7f3b"
RED = "#b3261e"
BLUE = "#1a4fa0"
ORANGE = "#a35200"
GREY = "#6b6b6b"

EXAMPLES = (
    ("2¹²⁷ − 1 (простое Мерсенна)", str((1 << 127) - 1)),
    ("число Кармайкла", "1296005097246682578520326409"),
    ("2¹²⁸ + 1 (составное)", str((1 << 128) + 1)),
    ("561 (Кармайкл)", "561"),
)


# --------------------------------------------------------------------------- #
#                               Виджеты                                        #
# --------------------------------------------------------------------------- #

class OutputText(ScrolledText):
    """Поле вывода только для чтения, с цветными тегами."""

    def __init__(self, master: tk.Misc, **kw) -> None:
        kw.setdefault("height", 10)
        kw.setdefault("wrap", "char")
        kw.setdefault("font", "TkFixedFont")
        super().__init__(master, **kw)
        bold = tkfont.Font(font=self.cget("font"))
        bold.configure(weight="bold")
        self.tag_configure("h", font=bold, foreground=BLUE, spacing1=6)
        self.tag_configure("ok", foreground=GREEN, font=bold)
        self.tag_configure("bad", foreground=RED, font=bold)
        self.tag_configure("secret", foreground=ORANGE)
        self.tag_configure("dim", foreground=GREY)
        self.configure(state="disabled")

    def clear(self) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.configure(state="disabled")

    def write(self, text: str = "", tag: str | None = None) -> None:
        self.configure(state="normal")
        self.insert("end", text + "\n", tag or ())
        self.configure(state="disabled")

    def show(self, lines: list[tuple[str, str | None]]) -> None:
        self.clear()
        for text, tag in lines:
            self.write(text, tag)
        self.see("1.0")


def labeled(master: tk.Misc, text: str) -> ttk.LabelFrame:
    return ttk.LabelFrame(master, text=text, padding=8)


# --------------------------------------------------------------------------- #
#                               Приложение                                     #
# --------------------------------------------------------------------------- #

class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1320x900")
        self.minsize(1100, 720)

        self.rng = SecureRandom()
        self.channel = Channel()
        self.participants = {name: Participant(name) for name in NAMES}
        self.keys_distributed = False
        self.last_send: SendReport | None = None
        self.in_transit: Transmission | None = None
        self.delivered: Transmission | None = None
        self.busy = False

        self._init_style()

        outer = ttk.PanedWindow(self, orient="vertical")
        outer.pack(fill="both", expand=True, padx=6, pady=(6, 0))

        self.notebook = ttk.Notebook(outer)
        self.primes_tab = PrimesTab(self.notebook, self)
        self.keys_tab = KeysTab(self.notebook, self)
        self.sender_tab = SenderTab(self.notebook, self)
        self.channel_tab = ChannelTab(self.notebook, self)
        self.receiver_tab = ReceiverTab(self.notebook, self)
        for tab, title in ((self.primes_tab, "1. Простые числа"),
                           (self.keys_tab, "2. Генерация и распространение ключей"),
                           (self.sender_tab, "3. Отправитель: подпись и шифрование"),
                           (self.channel_tab, "4. Канал связи"),
                           (self.receiver_tab, "5. Получатель: расшифрование и проверка ЭЦП")):
            self.notebook.add(tab, text=title)
        outer.add(self.notebook, weight=5)

        log_frame = labeled(outer, "Журнал протокола")
        self.log_text = OutputText(log_frame, height=7, wrap="word")
        self.log_text.pack(fill="both", expand=True)
        outer.add(log_frame, weight=1)

        status = ttk.Frame(self, padding=(8, 4))
        status.pack(fill="x")
        self.status_var = tk.StringVar(value="Готово")
        ttk.Label(status, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=180)
        self.progress.pack(side="right")

        self.log("Программа запущена. Криптоядро: собственные SHA-256, ГПСЧ (Hash_DRBG), "
                 "модульная арифметика, тесты простоты — без библиотечных функций.")

    def _init_style(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(size=10)
        tkfont.nametofont("TkFixedFont").configure(size=10)
        style.configure("TNotebook.Tab", padding=(12, 5))
        style.configure("Accent.TButton", font=(base.actual("family"), 10, "bold"))
        for name, color in (("Ok", GREEN), ("Bad", RED), ("Neutral", GREY)):
            style.configure(f"Verdict.{name}.TLabel", foreground=color,
                            font=(base.actual("family"), 14, "bold"))

    # ------------------------------------------------------------------ utils
    def log(self, message: str, tag: str | None = None) -> None:
        self.log_text.write(f"[{time.strftime('%H:%M:%S')}] {message}", tag)
        self.log_text.see("end")

    def run_task(self, title: str, work, on_done) -> None:
        """Выполнить work() в фоне (интерфейс не «зависает»), затем on_done(result, сек)."""
        if self.busy:
            messagebox.showinfo(APP_TITLE, "Дождитесь завершения текущей операции.")
            return
        self.busy = True
        self.status_var.set(f"{title}…")
        self.progress.start(12)
        self.configure(cursor="watch")
        box: dict[str, object] = {}
        started = time.perf_counter()

        def target() -> None:
            try:
                box["value"] = work()
            except Exception as exc:  # noqa: BLE001 — показываем любую ошибку пользователю
                box["error"] = exc

        worker = threading.Thread(target=target, daemon=True)
        worker.start()

        def poll() -> None:
            if worker.is_alive():
                self.after(40, poll)
                return
            self.busy = False
            self.progress.stop()
            self.configure(cursor="")
            elapsed = time.perf_counter() - started
            if "error" in box:
                err = box["error"]
                self.status_var.set(f"{title}: ошибка")
                self.log(f"{title}: ошибка — {err}", "bad")
                messagebox.showerror(APP_TITLE, str(err))
            else:
                self.status_var.set(f"{title}: выполнено за {elapsed:.3f} с")
                on_done(box["value"], elapsed)

        poll()

    def reset_exchange(self) -> None:
        self.last_send = None
        self.in_transit = None
        self.delivered = None
        self.sender_tab.reset()
        self.channel_tab.refresh()
        self.receiver_tab.reset()


# --------------------------------------------------------------------------- #
#                      Вкладка 1. Простые числа                                #
# --------------------------------------------------------------------------- #

class PrimesTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: App) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.columnconfigure(0, weight=1, uniform="col")
        self.columnconfigure(1, weight=1, uniform="col")
        self.rowconfigure(0, weight=1)
        self.last_prime: int | None = None
        self._build_generator(labeled(self, "Генерация простого числа"))
        self._build_tester(labeled(self, "Проверка числа на простоту"))

    # ---------------------------------------------------------------- генерация
    def _build_generator(self, frame: ttk.LabelFrame) -> None:
        frame.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(4, weight=1)

        ttk.Label(frame, text="Разрядность, бит:").grid(row=0, column=0, sticky="w")
        self.bits_var = tk.StringVar(value="256")
        ttk.Spinbox(frame, from_=8, to=2048, increment=8, width=8,
                    textvariable=self.bits_var).grid(row=0, column=1, sticky="w", padx=6)

        self.kind_var = tk.StringVar(value="safe")
        kinds = ttk.Frame(frame)
        kinds.grid(row=1, column=0, columnspan=2, sticky="w", pady=4)
        ttk.Radiobutton(kinds, text="Простое число", value="prime",
                        variable=self.kind_var).pack(side="left")
        ttk.Radiobutton(kinds, text="Безопасное простое p = 2q + 1 (для Эль-Гамаля)",
                        value="safe", variable=self.kind_var).pack(side="left", padx=12)

        ttk.Button(frame, text="Сгенерировать", style="Accent.TButton",
                   command=self.generate).grid(row=2, column=0, sticky="w", pady=4)
        ttk.Button(frame, text="Передать на проверку →",
                   command=self.send_to_tester).grid(row=2, column=1, sticky="e", pady=4)

        ttk.Label(frame, text="Алгоритм: случайное нечётное n → решето по простым ≤ 10 000 "
                  "на окне из 4096 кандидатов → Ферма (осн. 2) → Миллер — Рабин → "
                  "итоговая проверка тремя тестами.",
                  foreground=GREY, wraplength=560).grid(row=3, column=0, columnspan=2,
                                                        sticky="w")
        self.gen_out = OutputText(frame, height=20)
        self.gen_out.grid(row=4, column=0, columnspan=2, sticky="nsew", pady=(6, 0))

    def generate(self) -> None:
        try:
            bits = int(self.bits_var.get())
            if not 8 <= bits <= 4096:
                raise ValueError
        except ValueError:
            messagebox.showerror(APP_TITLE, "Разрядность — целое число от 8 до 4096.")
            return
        safe = self.kind_var.get() == "safe"
        stats = GenerationStats(bits, safe)
        rng = self.app.rng

        def work() -> tuple[int, int | None]:
            if safe:
                return generate_safe_prime(bits, rng, stats)
            return generate_prime(bits, rng, stats), None

        def done(result: tuple[int, int | None], elapsed: float) -> None:
            p, q = result
            self.last_prime = p
            lines: list[tuple[str, str | None]] = [
                ("Сгенерированное число", "h"),
                (f"p = {p}", None),
                (f"p (hex) = 0x{p:X}", "dim"),
                (f"длина: {p.bit_length()} бит, {len(str(p))} десятичных цифр", None),
            ]
            if q is not None:
                lines += [(f"q = (p − 1) / 2 = {q}", None), ("q — тоже простое", "ok")]
            lines += [("", None), ("Ход генерации", "h")]
            lines += [(ln, None) for ln in stats.lines()]
            lines += [(f"  время: {elapsed:.3f} с", None)]
            self.gen_out.show(lines)
            kind = "безопасное простое" if safe else "простое"
            self.app.log(f"Сгенерировано {kind} число, {bits} бит, кандидатов: "
                         f"{stats.candidates}, время {elapsed:.3f} с.", "ok")

        self.app.run_task("Генерация простого числа", work, done)

    def send_to_tester(self) -> None:
        if self.last_prime is None:
            messagebox.showinfo(APP_TITLE, "Сначала сгенерируйте число.")
            return
        self.set_candidate(str(self.last_prime))
        self.check()

    # ---------------------------------------------------------------- проверка
    def _build_tester(self, frame: ttk.LabelFrame) -> None:
        frame.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(5, weight=1)

        ttk.Label(frame, text="Число n (десятичное или 0x…):").grid(row=0, column=0, sticky="w")
        self.n_input = tk.Text(frame, height=4, wrap="char", font="TkFixedFont")
        self.n_input.grid(row=1, column=0, sticky="ew", pady=4)

        examples = ttk.Frame(frame)
        examples.grid(row=2, column=0, sticky="ew")
        ttk.Label(examples, text="Примеры:").grid(row=0, column=0, rowspan=2, sticky="nw",
                                                  padx=(0, 4))
        for i, (title, value) in enumerate(EXAMPLES):
            ttk.Button(examples, text=title, command=lambda v=value: self.set_candidate(v)
                       ).grid(row=i // 2, column=1 + i % 2, sticky="ew", padx=2, pady=1)

        opts = ttk.Frame(frame)
        opts.grid(row=3, column=0, sticky="ew", pady=6)
        self.test_vars = {name: tk.BooleanVar(value=True)
                          for name in ("trial", "fermat", "mr", "ss")}
        tests_row = ttk.Frame(opts)
        tests_row.pack(fill="x")
        ttk.Label(tests_row, text="Тесты:").pack(side="left")
        for key, title in (("trial", "Пробное деление"), ("fermat", "Ферма"),
                           ("mr", "Миллер — Рабин"), ("ss", "Соловей — Штрассен")):
            ttk.Checkbutton(tests_row, text=title,
                            variable=self.test_vars[key]).pack(side="left", padx=(6, 0))
        run_row = ttk.Frame(opts)
        run_row.pack(fill="x", pady=(6, 0))
        ttk.Label(run_row, text="Раундов вероятностных тестов:").pack(side="left")
        self.rounds_var = tk.StringVar(value="20")
        ttk.Spinbox(run_row, from_=1, to=200, width=5,
                    textvariable=self.rounds_var).pack(side="left", padx=4)
        ttk.Button(run_row, text="Проверить", style="Accent.TButton",
                   command=self.check).pack(side="right")

        self.tree = ttk.Treeview(frame, columns=("test", "verdict", "rounds", "error"),
                                 show="headings", height=4)
        for col, title, width in (("test", "Тест", 200), ("verdict", "Результат", 150),
                                  ("rounds", "Раундов", 70), ("error", "Вер. ошибки", 110)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.tag_configure("ok", foreground=GREEN)
        self.tree.tag_configure("bad", foreground=RED)
        self.tree.grid(row=4, column=0, sticky="ew")

        self.check_out = OutputText(frame, height=8)
        self.check_out.grid(row=5, column=0, sticky="nsew", pady=(6, 0))
        self.verdict = ttk.Label(frame, text="", style="Verdict.Neutral.TLabel",
                                 wraplength=600)
        self.verdict.grid(row=6, column=0, sticky="w", pady=(6, 0))

    def set_candidate(self, value: str) -> None:
        self.n_input.delete("1.0", "end")
        self.n_input.insert("1.0", value)

    def check(self) -> None:
        raw = "".join(self.n_input.get("1.0", "end").split()).replace("_", "")
        try:
            n = int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)
            rounds = int(self.rounds_var.get())
            if rounds < 1:
                raise ValueError
        except ValueError:
            messagebox.showerror(APP_TITLE, "Введите целое число n (десятичное или 0x…) "
                                            "и положительное число раундов.")
            return
        selected = [k for k, v in self.test_vars.items() if v.get()]
        if not selected:
            messagebox.showerror(APP_TITLE, "Выберите хотя бы один тест.")
            return
        rng = self.app.rng

        def work() -> list[tuple[PrimalityResult, float]]:
            out = []
            for key in selected:
                t0 = time.perf_counter()
                match key:
                    case "trial":
                        r = trial_division_test(n)
                    case "fermat":
                        r = fermat_test(n, rounds, rng)
                    case "mr":
                        r = miller_rabin_test(n, rounds, rng)
                    case _:
                        r = solovay_strassen_test(n, rounds, rng)
                out.append((r, time.perf_counter() - t0))
            return out

        def done(results: list[tuple[PrimalityResult, float]], _elapsed: float) -> None:
            self.tree.delete(*self.tree.get_children())
            lines: list[tuple[str, str | None]] = [
                (f"n = {n}", None),
                (f"длина: {n.bit_length()} бит, {len(str(n))} десятичных цифр", "dim"),
                ("", None),
            ]
            for r, dt in results:
                tag = "bad" if not r.is_prime else (None if r.inconclusive else "ok")
                self.tree.insert("", "end", values=(r.test, r.verdict, r.rounds, r.error_bound),
                                 tags=(tag,) if tag else ())
                lines.append((f"{r.test} ({dt * 1000:.1f} мс):", "h"))
                lines.append((f"  {r.detail}", tag))
            self.check_out.show(lines)

            composite = [r for r, _ in results if not r.is_prime]
            if composite:
                text = "Итог: СОСТАВНОЕ"
                fooled = [r.test for r, _ in results
                          if r.is_prime and not r.certain and not r.inconclusive]
                if fooled:
                    text += f" — {', '.join(fooled)} ошибся: n псевдопростое"
                self.verdict.configure(text=text, style="Verdict.Bad.TLabel")
            elif any(r.certain for r, _ in results):
                self.verdict.configure(text="Итог: ПРОСТОЕ (доказано)", style="Verdict.Ok.TLabel")
            else:
                self.verdict.configure(text="Итог: ВЕРОЯТНО ПРОСТОЕ", style="Verdict.Ok.TLabel")
            self.app.log(f"Проверка на простоту ({n.bit_length()} бит): "
                         + "; ".join(f"{r.test} — {r.verdict}" for r, _ in results),
                         "bad" if composite else "ok")

        self.app.run_task("Проверка на простоту", work, done)


# --------------------------------------------------------------------------- #
#               Вкладка 2. Генерация и распространение ключей                  #
# --------------------------------------------------------------------------- #

class KeysTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: App) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.columnconfigure(0, weight=1, uniform="col")
        self.columnconfigure(1, weight=1, uniform="col")
        self.rowconfigure(1, weight=3)
        self.rowconfigure(2, weight=2)

        bar = ttk.Frame(self)
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        ttk.Label(bar, text="Разрядность модуля p, бит:").pack(side="left")
        self.bits_var = tk.StringVar(value="256")
        ttk.Combobox(bar, textvariable=self.bits_var, width=6, state="readonly",
                     values=("64", "128", "256", "512", "768", "1024")).pack(side="left", padx=6)
        ttk.Button(bar, text="Сгенерировать ключи абонентов", style="Accent.TButton",
                   command=self.generate).pack(side="left", padx=6)
        ttk.Button(bar, text="Распространить открытые ключи →", style="Accent.TButton",
                   command=self.distribute).pack(side="left", padx=6)
        self.show_secret = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="Показывать секретные ключи", variable=self.show_secret,
                        command=self.render).pack(side="right")

        self.outputs: dict[str, OutputText] = {}
        for col, name in enumerate(NAMES):
            frame = labeled(self, f"Абонент «{name}»")
            frame.grid(row=1, column=col, sticky="nsew", padx=(0, 4) if col == 0 else (4, 0))
            out = OutputText(frame, height=16)
            out.pack(fill="both", expand=True)
            self.outputs[name] = out

        dist = labeled(self, "Распространение ключей: что передано по каналу и что "
                             "сохранено в ключевых справочниках абонентов")
        dist.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(6, 0))
        self.dist_out = OutputText(dist, height=10)
        self.dist_out.pack(fill="both", expand=True)
        self.render()

    def _secret(self, value: int) -> str:
        return str(value) if self.show_secret.get() else "•••••••• (скрыто)"

    def render(self) -> None:
        for name, out in self.outputs.items():
            part = self.app.participants[name]
            if not part.has_keys or part.params is None:
                out.show([("Ключи ещё не сгенерированы.", "dim")])
                continue
            prm = part.params
            assert part.enc is not None and part.sig is not None
            lines: list[tuple[str, str | None]] = [
                ("Параметры домена (открытые)", "h"),
                (f"p = {prm.p}", None),
                (f"q = (p−1)/2 = {prm.q}", None),
                (f"g = {prm.g}   (первообразный корень: g² ≠ 1, g^q ≠ 1 mod p)", None),
                (f"длина p: {prm.bits} бит; блок шифрования: "
                 f"{block_payload_size(prm.p)} байт данных", "dim"),
                ("Ключи ШИФРОВАНИЯ", "h"),
                (f"секретный x_enc = {self._secret(part.enc.private.x)}", "secret"),
                (f"открытый  y_enc = g^x_enc mod p = {part.enc.public.y}", None),
                ("Ключи ПОДПИСИ", "h"),
                (f"секретный x_sig = {self._secret(part.sig.private.x)}", "secret"),
                (f"открытый  y_sig = g^x_sig mod p = {part.sig.public.y}", None),
                ("", None),
                (f"Отпечаток открытых ключей: {part.public_bundle().fingerprint()}", "dim"),
            ]
            if part.stats is not None:
                lines += [("", None)] + [(ln, "dim") for ln in part.stats.lines()]
            out.show(lines)

    def generate(self) -> None:
        bits = int(self.bits_var.get())
        rng = self.app.rng
        parts = list(self.app.participants.values())

        def work() -> None:
            for part in parts:
                part.generate_keys(bits, rng)

        def done(_: None, elapsed: float) -> None:
            self.app.keys_distributed = False
            self.app.reset_exchange()
            self.dist_out.show([("Открытые ключи ещё не распространены.", "dim")])
            self.render()
            self.app.log(f"Сгенерированы параметры домена ({bits} бит) и по две ключевые пары "
                         f"(шифрование, подпись) для абонентов: {', '.join(NAMES)}; "
                         f"{elapsed:.2f} с.", "ok")

        self.app.run_task("Генерация ключей", work, done)

    def distribute(self) -> None:
        parts = list(self.app.participants.values())
        if not all(p.has_keys for p in parts):
            messagebox.showinfo(APP_TITLE, "Сначала сгенерируйте ключи абонентов.")
            return
        rng = self.app.rng
        start = len(self.app.channel.history)

        def work() -> list[str]:
            return distribute_keys(parts, self.app.channel, rng)

        def done(log: list[str], _elapsed: float) -> None:
            self.app.keys_distributed = True
            lines: list[tuple[str, str | None]] = []
            for rec in self.app.channel.history[start:]:
                lines.append((f"{rec.sender} → {rec.recipient} (по открытому каналу):", "h"))
                lines += [(ln, None) for ln in rec.original.splitlines()]
            lines.append(("Ключевые справочники", "h"))
            for part in parts:
                for owner, bundle in part.keyring.items():
                    lines.append((f"У абонента «{part.name}» сохранены ключи «{owner}»: "
                                  f"y_enc — для шифрования писем ему, y_sig — для проверки "
                                  f"его подписи; отпечаток {bundle.fingerprint()}", "ok"))
            lines.append(("Принимающая сторона проверила: p и q = (p−1)/2 простые, "
                          "1 < g, y < p−1.", "dim"))
            self.dist_out.show(lines)
            for ln in log:
                self.app.log(ln, "ok")
            self.app.channel_tab.refresh()

        self.app.run_task("Распространение ключей", work, done)


# --------------------------------------------------------------------------- #
#                 Вкладка 3. Отправитель: подпись и шифрование                 #
# --------------------------------------------------------------------------- #

class SenderTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: App) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        bar = ttk.Frame(self)
        bar.grid(row=0, column=0, sticky="ew")
        ttk.Label(bar, text="Направление:").pack(side="left")
        self.direction = tk.StringVar(value=f"{NAMES[0]} → {NAMES[1]}")
        ttk.Combobox(bar, textvariable=self.direction, state="readonly", width=14,
                     values=(f"{NAMES[0]} → {NAMES[1]}", f"{NAMES[1]} → {NAMES[0]}")
                     ).pack(side="left", padx=6)
        ttk.Label(bar, text="Подпись — секретным ключом подписи отправителя; шифрование — "
                            "открытым ключом шифрования получателя.",
                  foreground=GREY).pack(side="left", padx=12)

        src = labeled(self, "Исходный документ (введите текст)")
        src.grid(row=1, column=0, sticky="ew", pady=6)
        self.message = tk.Text(src, height=5, wrap="word", font=("TkDefaultFont", 11))
        self.message.pack(fill="both", expand=True)
        self.message.insert("1.0", DEFAULT_MESSAGE)

        buttons = ttk.Frame(self)
        buttons.grid(row=2, column=0, sticky="ew")
        ttk.Button(buttons, text="Подписать и зашифровать", style="Accent.TButton",
                   command=self.sign_and_encrypt).pack(side="left")
        self.send_button = ttk.Button(buttons, text="Отправить по каналу →",
                                      style="Accent.TButton", command=self.send,
                                      state="disabled")
        self.send_button.pack(side="left", padx=8)

        res = labeled(self, "Результат: ЭЦП и зашифрованный текст")
        res.grid(row=3, column=0, sticky="nsew", pady=(6, 0))
        self.out = OutputText(res, height=18)
        self.out.pack(fill="both", expand=True)

    def reset(self) -> None:
        self.send_button.configure(state="disabled")
        self.out.clear()

    def _pair(self) -> tuple[Participant, Participant]:
        sender, recipient = (s.strip() for s in self.direction.get().split("→"))
        return self.app.participants[sender], self.app.participants[recipient]

    def sign_and_encrypt(self) -> None:
        sender, recipient = self._pair()
        text = self.message.get("1.0", "end-1c")
        if not self.app.keys_distributed:
            messagebox.showinfo(APP_TITLE, "Сначала сгенерируйте и распространите ключи "
                                           "(вкладка 2).")
            return
        rng = self.app.rng

        def work() -> SendReport:
            return send_message(sender, recipient.name, text, rng)

        def done(rep: SendReport, elapsed: float) -> None:
            self.app.last_send = rep
            sg, prm = rep.signing, rep.sender_key.private.params
            rk = rep.recipient_key
            lines: list[tuple[str, str | None]] = [
                (f"Отправитель: {sender.name}; получатель: {recipient.name}; "
                 f"документ: {len(text)} символов = {len(rep.data)} байт UTF-8", "dim"),
                ("1. Электронная подпись (секретный ключ подписи отправителя x_sig)", "h"),
                (f"H(M) = SHA-256(M) = {sg.digest.hex()}", None),
                (f"h = H(M) mod (p−1) = {sg.h}", None),
                (f"k (случайное, НОД(k, p−1) = 1) = {sg.k}", "secret"),
                (f"k⁻¹ mod (p−1) = {sg.k_inv}", "secret"),
                (f"r = g^k mod p = {sg.signature.r}", None),
                (f"s = (h − x_sig·r)·k⁻¹ mod (p−1) = {sg.signature.s}", None),
                (f"(модуль подписи p отправителя: {prm.bits} бит)", "dim"),
                ("2. Шифрование (открытый ключ шифрования получателя y_enc)", "h"),
                (f"y_enc получателя = {rk.y}", "dim"),
                (f"блоков: {len(rep.encryption)} по ≤ {block_payload_size(rk.params.p)} байт "
                 f"(+ маркер 0x01)", None),
            ]
            for i, st in enumerate(rep.encryption, 1):
                lines += [
                    (f"Блок {i}: m = {st.m}", None),
                    (f"   k = {st.k}", "secret"),
                    (f"   a = g^k mod p   = {st.a}", None),
                    (f"   b = y^k·m mod p = {st.b}", None),
                ]
            lines += [("3. Зашифрованный текст с подписью (пакет для пересылки)", "h")]
            lines += [(ln, None) for ln in rep.packet.serialize().splitlines()]
            lines += [(f"Готово за {elapsed * 1000:.1f} мс.", "ok")]
            self.out.show(lines)
            self.send_button.configure(state="normal")
            self.app.log(f"{sender.name}: документ подписан (r, s) и зашифрован "
                         f"{len(rep.encryption)} блок(ами) для {recipient.name}.", "ok")

        self.app.run_task("Подписание и шифрование", work, done)

    def send(self) -> None:
        rep = self.app.last_send
        if rep is None:
            return
        pkt = rep.packet
        self.app.in_transit = self.app.channel.send("сообщение", pkt.sender, pkt.recipient,
                                                    pkt.serialize())
        self.app.delivered = None
        self.app.receiver_tab.reset()
        self.app.channel_tab.refresh()
        self.app.notebook.select(self.app.channel_tab)
        self.app.log(f"Пакет {pkt.sender} → {pkt.recipient} передан в открытый канал.")


# --------------------------------------------------------------------------- #
#                         Вкладка 4. Канал связи                               #
# --------------------------------------------------------------------------- #

class ChannelTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: App) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=3)
        self.rowconfigure(3, weight=1)

        self.info = tk.StringVar(value="Канал пуст.")
        ttk.Label(self, textvariable=self.info, font=("TkDefaultFont", 11, "bold")
                  ).grid(row=0, column=0, sticky="w")

        pkt = labeled(self, "Пакет в канале (подписанный зашифрованный текст)")
        pkt.grid(row=1, column=0, sticky="nsew", pady=6)
        self.packet = ScrolledText(pkt, height=14, wrap="char", font="TkFixedFont")
        self.packet.pack(fill="both", expand=True)
        self.packet.tag_configure("diff", background="#ffb4ab", foreground=RED)
        self.packet.bind("<<Modified>>", self._on_modified)
        self.packet.configure(state="disabled")

        bar = ttk.Frame(self)
        bar.grid(row=2, column=0, sticky="ew")
        self.intercept = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Злоумышленник перехватывает канал (разрешить правку пакета)",
                        variable=self.intercept, command=self._toggle_edit).pack(side="left")
        ttk.Button(bar, text="Исказить 1 символ", command=self.tamper).pack(side="left", padx=8)
        ttk.Button(bar, text="Отменить изменения", command=self.restore).pack(side="left")
        ttk.Button(bar, text="Доставить получателю →", style="Accent.TButton",
                   command=self.deliver).pack(side="right")

        hist = labeled(self, "Журнал передач по каналу")
        hist.grid(row=3, column=0, sticky="nsew", pady=(6, 0))
        self.tree = ttk.Treeview(hist, columns=("n", "kind", "from", "to", "size", "state"),
                                 show="headings", height=6)
        for col, title, width in (("n", "№", 40), ("kind", "Тип", 110), ("from", "От", 90),
                                  ("to", "Кому", 90), ("size", "Размер, симв.", 110),
                                  ("state", "Состояние", 260)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.tag_configure("bad", foreground=RED)
        self.tree.pack(fill="both", expand=True)

    def _set_packet(self, text: str) -> None:
        self.packet.configure(state="normal")
        self.packet.delete("1.0", "end")
        self.packet.insert("1.0", text)
        self._toggle_edit()
        self._highlight_changes()

    def _on_modified(self, _event: object = None) -> None:
        if self.packet.edit_modified():
            self._highlight_changes()
            self.packet.edit_modified(False)

    def _highlight_changes(self) -> None:
        """Подсветить символы, отличающиеся от отправленного оригинала."""
        self.packet.tag_remove("diff", "1.0", "end")
        rec = self.app.in_transit
        if rec is None:
            return
        original = rec.original.splitlines()
        for row, line in enumerate(self._current().splitlines(), 1):
            ref = original[row - 1] if row <= len(original) else ""
            for col, ch in enumerate(line):
                if col >= len(ref) or ref[col] != ch:
                    self.packet.tag_add("diff", f"{row}.{col}", f"{row}.{col + 1}")

    def _current(self) -> str:
        return self.packet.get("1.0", "end-1c")

    def _toggle_edit(self) -> None:
        editable = self.intercept.get() and self.app.in_transit is not None
        self.packet.configure(state="normal" if editable else "disabled",
                              background="#fff3e0" if editable else "white")

    def refresh(self) -> None:
        rec = self.app.in_transit
        if rec is None:
            self.info.set("Канал пуст — пакет для доставки отсутствует.")
            self._set_packet("")
        else:
            self.info.set(f"В канале: {rec.kind} {rec.sender} → {rec.recipient}, "
                          "ожидает доставки")
            self._set_packet(rec.original)
        self.tree.delete(*self.tree.get_children())
        for i, r in enumerate(self.app.channel.history, 1):
            if r.delivered is None:
                state = "в пути"
            elif r.tampered:
                state = "доставлено ИЗМЕНЁННЫМ в канале"
            else:
                state = "доставлено без изменений"
            self.tree.insert("", "end", values=(i, r.kind, r.sender, r.recipient,
                                                len(r.original), state),
                             tags=("bad",) if r.tampered else ())

    def tamper(self) -> None:
        if self.app.in_transit is None:
            messagebox.showinfo(APP_TITLE, "В канале нет пакета.")
            return
        lines = self._current().splitlines()
        targets = [i for i, ln in enumerate(lines)
                   if ln.startswith("C") or ln.startswith("Signature")]
        if not targets:
            return
        rng = self.app.rng
        idx = targets[rng.randbelow(len(targets))]
        key, _, value = lines[idx].partition(": ")
        hex_positions = [i for i, ch in enumerate(value) if ch in "0123456789ABCDEF"]
        pos = hex_positions[rng.randbelow(len(hex_positions))]
        alphabet = "0123456789ABCDEF".replace(value[pos], "")
        new_char = alphabet[rng.randbelow(len(alphabet))]
        lines[idx] = f"{key}: {value[:pos]}{new_char}{value[pos + 1:]}"
        self.intercept.set(True)
        self._set_packet("\n".join(lines))
        self.app.log(f"Злоумышленник изменил поле {key}: символ №{pos + 1} "
                     f"«{value[pos]}» → «{new_char}».", "bad")

    def restore(self) -> None:
        if self.app.in_transit is not None:
            self._set_packet(self.app.in_transit.original)
            self.app.log("Пакет в канале восстановлен в исходном виде.")

    def deliver(self) -> None:
        rec = self.app.in_transit
        if rec is None:
            messagebox.showinfo(APP_TITLE, "В канале нет пакета для доставки.")
            return
        self.app.channel.deliver(rec, self._current())
        self.app.in_transit = None
        self.app.delivered = rec
        self.refresh()
        self.app.receiver_tab.load(rec)
        self.app.notebook.select(self.app.receiver_tab)
        self.app.log(f"Пакет доставлен абоненту {rec.recipient}"
                     + (" (ИЗМЕНЁН в канале!)" if rec.tampered else "."),
                     "bad" if rec.tampered else None)


# --------------------------------------------------------------------------- #
#             Вкладка 5. Получатель: расшифрование и проверка ЭЦП              #
# --------------------------------------------------------------------------- #

class ReceiverTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: App) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.columnconfigure(0, weight=2, uniform="col")
        self.columnconfigure(1, weight=3, uniform="col")
        self.rowconfigure(1, weight=1)
        self.rowconfigure(3, weight=3)

        self.info = tk.StringVar(value="Входящих пакетов нет.")
        ttk.Label(self, textvariable=self.info, font=("TkDefaultFont", 11, "bold")
                  ).grid(row=0, column=0, columnspan=2, sticky="w")

        pkt = labeled(self, "Полученный пакет (зашифрованный текст с подписью)")
        pkt.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=6)
        self.packet = OutputText(pkt, height=6)
        self.packet.pack(fill="both", expand=True)

        bar = ttk.Frame(self)
        bar.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Button(bar, text="Расшифровать и проверить ЭЦП", style="Accent.TButton",
                   command=self.process).pack(side="left")
        self.verdict = ttk.Label(bar, text="", style="Verdict.Neutral.TLabel")
        self.verdict.pack(side="left", padx=16)

        plain = labeled(self, "Восстановленный исходный текст")
        plain.grid(row=3, column=0, sticky="nsew", padx=(0, 4), pady=(6, 0))
        self.plain = OutputText(plain, height=10, wrap="word", font=("TkDefaultFont", 12))
        self.plain.pack(fill="both", expand=True)

        steps = labeled(self, "Ход расшифрования и проверки подписи")
        steps.grid(row=3, column=1, sticky="nsew", padx=(4, 0), pady=(6, 0))
        self.steps = OutputText(steps, height=10)
        self.steps.pack(fill="both", expand=True)

    def reset(self) -> None:
        self.info.set("Входящих пакетов нет.")
        for widget in (self.packet, self.plain, self.steps):
            widget.clear()
        self.verdict.configure(text="", style="Verdict.Neutral.TLabel")

    def load(self, rec: Transmission) -> None:
        self.reset()
        self.info.set(f"Получатель: {rec.recipient}. Пакет от: {rec.sender}.")
        self.packet.show([(ln, None) for ln in (rec.delivered or "").splitlines()])

    def process(self) -> None:
        rec = self.app.delivered
        if rec is None or rec.delivered is None:
            messagebox.showinfo(APP_TITLE, "Нет доставленного пакета.")
            return
        recipient = self.app.participants.get(rec.recipient)
        if recipient is None:
            messagebox.showerror(APP_TITLE, f"Неизвестный получатель «{rec.recipient}».")
            return
        text = rec.delivered

        def work() -> ReceiveReport:
            return receive_message(recipient, text)

        def done(rep: ReceiveReport, elapsed: float) -> None:
            self._show(recipient, rep, elapsed)

        self.app.run_task("Расшифрование и проверка ЭЦП", work, done)

    def _show(self, recipient: Participant, rep: ReceiveReport, elapsed: float) -> None:
        lines: list[tuple[str, str | None]] = []
        if rep.plain_blocks:
            lines.append((f"1. Расшифрование секретным ключом x_enc абонента "
                          f"{recipient.name}: m = b·a^(p−1−x) mod p", "h"))
            lines += [(f"Блок {i}: m = {m}", None) for i, m in enumerate(rep.plain_blocks, 1)]
        if rep.damaged_blocks:
            lines.append((f"Блоки {', '.join(map(str, rep.damaged_blocks))} без маркера 0x01 — "
                          "шифртекст искажён, текст восстановлен с ошибками", "bad"))
        if rep.text is not None:
            plain: list[tuple[str, str | None]] = [(rep.text, None)]
            if rep.damaged_blocks:
                plain = [("[текст восстановлен с искажениями]", "bad")] + plain
            self.plain.show(plain)
        else:
            self.plain.show([("Текст восстановить не удалось.", "bad")])

        ver = rep.verification
        if ver is not None and rep.packet is not None:
            sender_key = recipient.keyring[rep.packet.sender].signature
            prm = sender_key.params
            lines += [
                (f"2. Проверка ЭЦП открытым ключом подписи y_sig абонента "
                 f"{rep.packet.sender}", "h"),
                (f"H(M') = SHA-256(восстановленный текст) = {ver.digest.hex()}", None),
                (f"h' = H(M') mod (p−1) = {ver.h}", None),
                (f"r = {rep.packet.signature.r}", None),
                (f"s = {rep.packet.signature.s}", None),
                (f"y_sig = {sender_key.y}", "dim"),
                (f"p = {prm.p}", "dim"),
            ]
            if ver.lhs is not None:
                lines += [(f"y^r · r^s mod p = {ver.lhs}", None),
                          (f"g^h'       mod p = {ver.rhs}", None)]
            lines.append((("✔ " if ver.valid else "✘ ") + ver.reason,
                          "ok" if ver.valid else "bad"))
        if rep.error:
            lines.append((f"Ошибка: {rep.error}", "bad"))
        lines.append((f"Время: {elapsed * 1000:.1f} мс", "dim"))
        self.steps.show(lines)
        self.steps.see("end")  # итоговое равенство проверки подписи — в поле зрения

        sender = rep.packet.sender if rep.packet else "?"
        if rep.ok:
            self.verdict.configure(text=f"✔ ПОДПИСЬ ВЕРНА — документ подлинный, автор: {sender}",
                                   style="Verdict.Ok.TLabel")
            self.app.log(f"{recipient.name}: сообщение расшифровано, ЭЦП абонента {sender} "
                         "верна.", "ok")
        else:
            self.verdict.configure(text="✘ ПОДПИСЬ НЕВЕРНА — документ искажён или подделан",
                                   style="Verdict.Bad.TLabel")
            self.app.log(f"{recipient.name}: проверка ЭЦП не пройдена"
                         + (f" ({rep.error})" if rep.error else "") + ".", "bad")


def main() -> None:
    App().mainloop()
