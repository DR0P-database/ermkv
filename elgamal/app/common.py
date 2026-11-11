"""Общие элементы интерфейса: базовое окно, виджеты, оформление результатов."""

import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from collections.abc import Callable
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from ..protocol import Participant, ReceiveReport, SendReport
from ..rng import SecureRandom
from ..scheme import block_payload_size

APP_TITLE = "Протокол ЭЦП Эль-Гамаля — практическая работа № 5"
NAMES = ("Алиса", "Боб")
DEFAULT_MESSAGE = ("Боб, привет! Передаю договор № 42 от 11.11.2026. "
                   "Сумма: 1 000 000 руб. Подпись Алисы прилагается.")

GREEN = "#1b7f3b"
RED = "#b3261e"
BLUE = "#1a4fa0"
ORANGE = "#a35200"
GREY = "#6b6b6b"

type Lines = list[tuple[str, str | None]]


def fmt_time(timestamp: int) -> str:
    if timestamp <= 0:
        return "не указано"
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(timestamp))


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

    def show(self, lines: Lines) -> None:
        self.clear()
        for text, tag in lines:
            self.write(text, tag)
        self.see("1.0")


def labeled(master: tk.Misc, text: str) -> ttk.LabelFrame:
    return ttk.LabelFrame(master, text=text, padding=8)


# --------------------------------------------------------------------------- #
#                               Базовое окно                                   #
# --------------------------------------------------------------------------- #

class BaseApp(tk.Tk):
    """Окно с вкладками, журналом и строкой состояния; фоновое выполнение задач."""

    def __init__(self, title: str, geometry: str, minsize: tuple[int, int]) -> None:
        super().__init__()
        self.title(title)
        self.geometry(geometry)
        self.minsize(*minsize)
        self.rng = SecureRandom()
        self.busy = False
        self._init_style()

        self.outer = outer = ttk.PanedWindow(self, orient="vertical")
        outer.pack(fill="both", expand=True, padx=6, pady=(6, 0))
        self.notebook = ttk.Notebook(outer)
        outer.add(self.notebook, weight=5)

        log_frame = labeled(outer, "Журнал протокола")
        self.log_text = OutputText(log_frame, height=6, wrap="word")
        self.log_text.pack(fill="both", expand=True)
        outer.add(log_frame, weight=1)

        status = ttk.Frame(self, padding=(8, 4))
        status.pack(fill="x")
        self.status_var = tk.StringVar(value="Готово")
        ttk.Label(status, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=160)
        self.progress.pack(side="right")

    def _init_style(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(size=10)
        tkfont.nametofont("TkFixedFont").configure(size=10)
        family = base.actual("family")
        style.configure("TNotebook.Tab", padding=(10, 5))
        style.configure("Accent.TButton", font=(family, 10, "bold"))
        for name, color in (("Ok", GREEN), ("Bad", RED), ("Neutral", GREY)):
            style.configure(f"Verdict.{name}.TLabel", foreground=color, font=(family, 13, "bold"))
            style.configure(f"Status.{name}.TLabel", foreground=color, font=(family, 10, "bold"))

    def add_tab(self, tab: tk.Widget, title: str) -> None:
        self.notebook.add(tab, text=title)

    def log(self, message: str, tag: str | None = None) -> None:
        self.log_text.write(f"[{time.strftime('%H:%M:%S')}] {message}", tag)
        self.log_text.see("end")

    def run_task[T](self, title: str, work: Callable[[], T],
                    on_done: Callable[[T, float], None]) -> None:
        """Выполнить work() в фоне (окно не «зависает»), затем on_done(результат, секунды)."""
        if self.busy:
            messagebox.showinfo(APP_TITLE, "Дождитесь завершения текущей операции.", parent=self)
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
            except Exception as exc:  # noqa: BLE001 — любую ошибку показываем пользователю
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
                messagebox.showerror(APP_TITLE, str(err), parent=self)
            else:
                self.status_var.set(f"{title}: выполнено за {elapsed:.3f} с")
                on_done(box["value"], elapsed)  # type: ignore[arg-type]

        poll()


# --------------------------------------------------------------------------- #
#                     Оформление результатов (общие для режимов)              #
# --------------------------------------------------------------------------- #

def describe_keys(part: Participant, show_secret: bool) -> Lines:
    if not part.has_keys or part.params is None or part.enc is None or part.sig is None:
        return [("Ключи ещё не сгенерированы.", "dim")]

    def secret(value: int) -> str:
        return str(value) if show_secret else "•••••••• (скрыто)"

    prm = part.params
    lines: Lines = [
        ("Параметры домена (открытые)", "h"),
        (f"p = {prm.p}", None),
        (f"q = (p−1)/2 = {prm.q}", None),
        (f"g = {prm.g}   (первообразный корень: g² ≠ 1, g^q ≠ 1 mod p)", None),
        (f"длина p: {prm.bits} бит; блок шифрования: {block_payload_size(prm.p)} байт данных",
         "dim"),
        ("Ключи ШИФРОВАНИЯ", "h"),
        (f"секретный x_enc = {secret(part.enc.private.x)}", "secret"),
        (f"открытый  y_enc = g^x_enc mod p = {part.enc.public.y}", None),
        ("Ключи ПОДПИСИ", "h"),
        (f"секретный x_sig = {secret(part.sig.private.x)}", "secret"),
        (f"открытый  y_sig = g^x_sig mod p = {part.sig.public.y}", None),
        ("", None),
        (f"Отпечаток открытых ключей: {part.public_bundle().fingerprint()}", "dim"),
    ]
    if part.stats is not None:
        lines += [("", None)] + [(ln, "dim") for ln in part.stats.lines()]
    return lines


def describe_send(rep: SendReport, elapsed: float) -> Lines:
    sg, pkt = rep.signing, rep.packet
    prm, rk = rep.sender_key.private.params, rep.recipient_key
    header = rep.signed[:len(rep.signed) - len(rep.data)].decode("utf-8").strip()
    lines: Lines = [
        (f"Отправитель: {pkt.sender}; получатель: {pkt.recipient}; документ: "
         f"{len(rep.data.decode('utf-8'))} символов = {len(rep.data)} байт UTF-8", "dim"),
        ("1. Подписываемые данные M = заголовок ‖ текст документа", "h"),
        *[(f"   {ln}", None) for ln in header.splitlines()],
        (f"   (№ {pkt.seq} — защита от повтора; время отправки: {fmt_time(pkt.timestamp)})",
         "dim"),
        ("2. Электронная подпись (секретный ключ подписи отправителя x_sig)", "h"),
        (f"H(M) = SHA-256(M) = {sg.digest.hex()}", None),
        (f"h = H(M) mod (p−1) = {sg.h}", None),
        (f"k (случайное, НОД(k, p−1) = 1) = {sg.k}", "secret"),
        (f"k⁻¹ mod (p−1) = {sg.k_inv}", "secret"),
        (f"r = g^k mod p = {sg.signature.r}", None),
        (f"s = (h − x_sig·r)·k⁻¹ mod (p−1) = {sg.signature.s}", None),
        (f"(модуль p отправителя: {prm.bits} бит)", "dim"),
        ("3. Шифрование текста (открытый ключ шифрования получателя y_enc)", "h"),
        (f"y_enc получателя = {rk.y}", "dim"),
        (f"блоков: {len(rep.encryption)} по ≤ {block_payload_size(rk.params.p)} байт "
         "(+ маркер 0x01)", None),
    ]
    for i, st in enumerate(rep.encryption, 1):
        lines += [
            (f"Блок {i}: m = {st.m}", None),
            (f"   k = {st.k}", "secret"),
            (f"   a = g^k mod p   = {st.a}", None),
            (f"   b = y^k·m mod p = {st.b}", None),
        ]
    lines += [("4. Зашифрованный текст с подписью (пакет для пересылки)", "h")]
    lines += [(ln, None) for ln in pkt.serialize().splitlines()]
    lines += [(f"Готово за {elapsed * 1000:.1f} мс.", "ok")]
    return lines


def describe_receive(recipient: Participant, rep: ReceiveReport,
                     elapsed: float) -> tuple[Lines, Lines, str, str]:
    """Возвращает (текст, ход проверки, вердикт, стиль вердикта)."""
    steps: Lines = []
    pkt = rep.packet
    if pkt is not None:
        steps.append((f"Пакет № {pkt.seq} от {pkt.sender}, отправлен {fmt_time(pkt.timestamp)}",
                      "dim"))
    if rep.plain_blocks:
        steps.append((f"1. Расшифрование секретным ключом x_enc абонента {recipient.name}: "
                      "m = b·a^(p−1−x) mod p", "h"))
        steps += [(f"Блок {i}: m = {m}", None) for i, m in enumerate(rep.plain_blocks, 1)]
    if rep.damaged_blocks:
        steps.append((f"Блоки {', '.join(map(str, rep.damaged_blocks))} без маркера 0x01 — "
                      "шифртекст искажён, текст восстановлен с ошибками", "bad"))

    if rep.text is not None:
        plain: Lines = [(rep.text, None)]
        if rep.damaged_blocks:
            plain = [("[текст восстановлен с искажениями]", "bad"), *plain]
    else:
        plain = [("Текст восстановить не удалось.", "bad")]

    ver = rep.verification
    if ver is not None and pkt is not None and pkt.sender in recipient.keyring:
        sender_key = recipient.keyring[pkt.sender].signature
        steps += [
            (f"2. Проверка ЭЦП открытым ключом подписи y_sig абонента {pkt.sender}", "h"),
            ("M' = заголовок (От, Кому, №, время) ‖ восстановленный текст", "dim"),
            (f"H(M') = SHA-256(M') = {ver.digest.hex()}", None),
            (f"h' = H(M') mod (p−1) = {ver.h}", None),
            (f"r = {pkt.signature.r}", None),
            (f"s = {pkt.signature.s}", None),
            (f"y_sig = {sender_key.y}", "dim"),
            (f"p = {sender_key.params.p}", "dim"),
        ]
        if ver.lhs is not None:
            steps += [(f"y^r · r^s mod p = {ver.lhs}", None),
                      (f"g^h'       mod p = {ver.rhs}", None)]
        steps.append((("✔ " if ver.valid else "✘ ") + ver.reason, "ok" if ver.valid else "bad"))
    if rep.error:
        steps.append((f"Отклонено: {rep.error}", "bad"))
    steps.append((f"Время обработки: {elapsed * 1000:.1f} мс", "dim"))

    sender = pkt.sender if pkt else "?"
    if rep.ok:
        verdict, style = f"✔ ПОДПИСЬ ВЕРНА — документ подлинный, автор: {sender}", "Ok"
    elif rep.replay:
        verdict, style = "✘ ОТКЛОНЕНО — повтор ранее принятого сообщения", "Bad"
    elif ver is not None:
        verdict, style = "✘ ПОДПИСЬ НЕВЕРНА — документ искажён или подделан", "Bad"
    else:
        verdict, style = "✘ ПАКЕТ ОТКЛОНЁН", "Bad"
    return plain, steps, verdict, f"Verdict.{style}.TLabel"
