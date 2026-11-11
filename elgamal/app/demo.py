"""Демонстрационный режим: оба абонента и канал связи — в одном окне.

Удобен для показа всех промежуточных значений и атак в канале
(искажение пакета, повтор ранее отправленного пакета).
"""

import time
import tkinter as tk
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from ..protocol import (Channel, Participant, ReceiveReport, SendReport, Transmission,
                        distribute_keys, receive_message, send_message)
from .common import (APP_TITLE, DEFAULT_MESSAGE, GREY, NAMES, RED, BaseApp, OutputText,
                     describe_keys, describe_receive, describe_send, labeled)
from .primes_tab import PrimesTab


class DemoApp(BaseApp):
    def __init__(self) -> None:
        super().__init__(f"{APP_TITLE} — демонстрация в одном окне", "1320x900", (1100, 720))
        self.channel = Channel()
        self.participants = {name: Participant(name) for name in NAMES}
        self.keys_distributed = False
        self.last_send: SendReport | None = None
        self.in_transit: Transmission | None = None
        self.delivered: Transmission | None = None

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
            self.add_tab(tab, title)

        self.log("Демонстрационный режим: оба абонента и канал — в одном окне. Криптоядро: "
                 "собственные SHA-256, ГПСЧ (Hash_DRBG), модульная арифметика, тесты простоты.")

    def reset_exchange(self) -> None:
        self.last_send = None
        self.in_transit = None
        self.delivered = None
        self.sender_tab.reset()
        self.channel_tab.refresh()
        self.receiver_tab.reset()


# --------------------------------------------------------------------------- #
#               Вкладка 2. Генерация и распространение ключей                  #
# --------------------------------------------------------------------------- #

class KeysTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: DemoApp) -> None:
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

    def render(self) -> None:
        for name, out in self.outputs.items():
            out.show(describe_keys(self.app.participants[name], self.show_secret.get()))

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
            messagebox.showinfo(APP_TITLE, "Сначала сгенерируйте ключи абонентов.", parent=self)
            return
        rng = self.app.rng
        start = len(self.app.channel.history)

        def work() -> list[str]:
            return distribute_keys(parts, self.app.channel, rng)

        def done(log: list[str], _elapsed: float) -> None:
            self.app.keys_distributed = True
            lines = []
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
    def __init__(self, master: tk.Misc, app: DemoApp) -> None:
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
                                           "(вкладка 2).", parent=self)
            return
        rng = self.app.rng
        now = int(time.time())

        def work() -> SendReport:
            return send_message(sender, recipient.name, text, rng, now)

        def done(rep: SendReport, elapsed: float) -> None:
            self.app.last_send = rep
            self.out.show(describe_send(rep, elapsed))
            self.send_button.configure(state="normal")
            self.app.log(f"{sender.name}: документ № {rep.packet.seq} подписан (r, s) и "
                         f"зашифрован {len(rep.encryption)} блок(ами) для {recipient.name}.",
                         "ok")

        self.app.run_task("Подписание и шифрование", work, done)

    def send(self) -> None:
        rep = self.app.last_send
        if rep is None:
            return
        pkt = rep.packet
        self.app.in_transit = self.app.channel.send("сообщение", pkt.sender, pkt.recipient,
                                                    pkt.serialize())
        self.app.last_send = None
        self.send_button.configure(state="disabled")  # каждый пакет — новая подпись и номер
        self.app.delivered = None
        self.app.receiver_tab.reset()
        self.app.channel_tab.refresh()
        self.app.notebook.select(self.app.channel_tab)
        self.app.log(f"Пакет № {pkt.seq} {pkt.sender} → {pkt.recipient} передан в открытый "
                     "канал.")


# --------------------------------------------------------------------------- #
#                         Вкладка 4. Канал связи                               #
# --------------------------------------------------------------------------- #

class ChannelTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: DemoApp) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=3)
        self.rowconfigure(4, weight=1)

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
        ttk.Button(bar, text="Доставить получателю →", style="Accent.TButton",
                   command=self.deliver).pack(side="right")

        attacks = ttk.Frame(self)
        attacks.grid(row=3, column=0, sticky="ew", pady=(6, 0))
        ttk.Label(attacks, text="Атаки:").pack(side="left")
        ttk.Button(attacks, text="Исказить 1 символ", command=self.tamper).pack(side="left",
                                                                               padx=6)
        ttk.Button(attacks, text="Повторить ранее доставленный пакет",
                   command=self.replay).pack(side="left")
        ttk.Button(attacks, text="Отменить изменения", command=self.restore).pack(side="left",
                                                                                 padx=6)

        hist = labeled(self, "Журнал передач по каналу")
        hist.grid(row=4, column=0, sticky="nsew", pady=(6, 0))
        self.tree = ttk.Treeview(hist, columns=("n", "kind", "from", "to", "size", "state"),
                                 show="headings", height=6)
        for col, title, width in (("n", "№", 40), ("kind", "Тип", 150), ("from", "От", 90),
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
            bad = r.tampered or "повтор" in r.kind
            self.tree.insert("", "end", values=(i, r.kind, r.sender, r.recipient,
                                                len(r.original), state),
                             tags=("bad",) if bad else ())

    def tamper(self) -> None:
        if self.app.in_transit is None:
            messagebox.showinfo(APP_TITLE, "В канале нет пакета.", parent=self)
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

    def replay(self) -> None:
        """Злоумышленник повторно отправляет записанный ранее пакет без изменений."""
        old = next((r for r in reversed(self.app.channel.history)
                    if r.kind == "сообщение" and r.delivered is not None), None)
        if old is None:
            messagebox.showinfo(APP_TITLE, "Ещё не было доставленных сообщений, которые "
                                           "можно повторить.", parent=self)
            return
        self.app.in_transit = self.app.channel.send("сообщение (повтор)", old.sender,
                                                    old.recipient, old.original)
        self.app.delivered = None
        self.app.receiver_tab.reset()
        self.refresh()
        self.app.log(f"Злоумышленник повторно отправил записанный пакет {old.sender} → "
                     f"{old.recipient} (атака повтором).", "bad")

    def restore(self) -> None:
        if self.app.in_transit is not None:
            self._set_packet(self.app.in_transit.original)
            self.app.log("Пакет в канале восстановлен в исходном виде.")

    def deliver(self) -> None:
        rec = self.app.in_transit
        if rec is None:
            messagebox.showinfo(APP_TITLE, "В канале нет пакета для доставки.", parent=self)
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
    def __init__(self, master: tk.Misc, app: DemoApp) -> None:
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
            messagebox.showinfo(APP_TITLE, "Нет доставленного пакета.", parent=self)
            return
        recipient = self.app.participants.get(rec.recipient)
        if recipient is None:
            messagebox.showerror(APP_TITLE, f"Неизвестный получатель «{rec.recipient}».",
                                 parent=self)
            return
        text = rec.delivered

        def work() -> ReceiveReport:
            return receive_message(recipient, text)

        def done(rep: ReceiveReport, elapsed: float) -> None:
            plain, steps, verdict, style = describe_receive(recipient, rep, elapsed)
            self.plain.show(plain)
            self.steps.show(steps)
            self.steps.see("end")  # итоговое равенство проверки подписи — в поле зрения
            self.verdict.configure(text=verdict, style=style)
            self.app.log(f"{recipient.name}: {verdict.lstrip('✔✘ ')}"
                         + (f" ({rep.error})" if rep.error and not rep.replay else ""),
                         "ok" if rep.ok else "bad")

        self.app.run_task("Расшифрование и проверка ЭЦП", work, done)
