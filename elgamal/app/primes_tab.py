"""Вкладка «Простые числа»: генерация и проверка на простоту (общая для всех режимов)."""

import time
import tkinter as tk
from tkinter import messagebox, ttk

from ..primes import (GenerationStats, PrimalityResult, fermat_test, generate_prime,
                      generate_safe_prime, miller_rabin_test, solovay_strassen_test,
                      trial_division_test)
from .common import APP_TITLE, GREEN, GREY, RED, BaseApp, OutputText, labeled

EXAMPLES = (
    ("2¹²⁷ − 1 (простое Мерсенна)", str((1 << 127) - 1)),
    ("число Кармайкла", "1296005097246682578520326409"),
    ("2¹²⁸ + 1 (составное)", str((1 << 128) + 1)),
    ("561 (Кармайкл)", "561"),
)


class PrimesTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: BaseApp) -> None:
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
                        variable=self.kind_var).pack(anchor="w")
        ttk.Radiobutton(kinds, text="Безопасное простое p = 2q + 1 (для Эль-Гамаля)",
                        value="safe", variable=self.kind_var).pack(anchor="w")

        ttk.Button(frame, text="Сгенерировать", style="Accent.TButton",
                   command=self.generate).grid(row=2, column=0, sticky="w", pady=4)
        ttk.Button(frame, text="Передать на проверку →",
                   command=self.send_to_tester).grid(row=2, column=1, sticky="e", pady=4)

        ttk.Label(frame, text="Алгоритм: случайное нечётное n → решето по простым ≤ 10 000 "
                  "на окне из 4096 кандидатов → Ферма (осн. 2) → Миллер — Рабин → "
                  "итоговая проверка тремя тестами.",
                  foreground=GREY, wraplength=420).grid(row=3, column=0, columnspan=2,
                                                        sticky="w")
        self.gen_out = OutputText(frame, height=20)
        self.gen_out.grid(row=4, column=0, columnspan=2, sticky="nsew", pady=(6, 0))

    def generate(self) -> None:
        try:
            bits = int(self.bits_var.get())
            if not 8 <= bits <= 4096:
                raise ValueError
        except ValueError:
            messagebox.showerror(APP_TITLE, "Разрядность — целое число от 8 до 4096.",
                                 parent=self)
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
            messagebox.showinfo(APP_TITLE, "Сначала сгенерируйте число.", parent=self)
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
        ttk.Label(tests_row, text="Тесты:").grid(row=0, column=0, rowspan=2, sticky="nw")
        for i, (key, title) in enumerate((("trial", "Пробное деление"), ("fermat", "Ферма"),
                                          ("mr", "Миллер — Рабин"),
                                          ("ss", "Соловей — Штрассен"))):
            ttk.Checkbutton(tests_row, text=title, variable=self.test_vars[key]
                            ).grid(row=i // 2, column=1 + i % 2, sticky="w", padx=(6, 0))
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
        for col, title, width in (("test", "Тест", 170), ("verdict", "Результат", 120),
                                  ("rounds", "Раундов", 60), ("error", "Вер. ошибки", 90)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, minwidth=50, anchor="w")
        self.tree.tag_configure("ok", foreground=GREEN)
        self.tree.tag_configure("bad", foreground=RED)
        self.tree.grid(row=4, column=0, sticky="ew")

        self.check_out = OutputText(frame, height=8)
        self.check_out.grid(row=5, column=0, sticky="nsew", pady=(6, 0))
        self.verdict = ttk.Label(frame, text="", style="Verdict.Neutral.TLabel",
                                 wraplength=440)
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
                                            "и положительное число раундов.", parent=self)
            return
        selected = [k for k, v in self.test_vars.items() if v.get()]
        if not selected:
            messagebox.showerror(APP_TITLE, "Выберите хотя бы один тест.", parent=self)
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
