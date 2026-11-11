"""Сетевой режим: одно окно = один абонент.

Два экземпляра программы соединяются по TCP — на одном компьютере
(два окна, адрес 127.0.0.1) или на разных (два устройства в одной сети).
Секретные ключи абонента не покидают его окно: по сети передаются только
блок открытых ключей и подписанные зашифрованные пакеты.
"""

import queue
import time
import tkinter as tk
from tkinter import messagebox, ttk

from ..protocol import (Packet, Participant, ProtocolError, PublicBundle, ReceiveReport,
                        SendReport, message_kind, receive_message, send_message)
from .common import (APP_TITLE, DEFAULT_MESSAGE, GREY, BaseApp, Lines, OutputText,
                     describe_keys, describe_receive, describe_send, labeled)
from .primes_tab import PrimesTab
from .transport import DEFAULT_PORT, PeerLink, local_addresses

BANNER_COLORS = {"Алиса": "#e3ecfa", "Боб": "#e6f4ea"}


class PeerApp(BaseApp):
    def __init__(self, name: str, *, listen: tuple[str, int] | None = None,
                 connect: tuple[str, int] | None = None, place: str | None = None) -> None:
        super().__init__(f"{APP_TITLE} — абонент «{name}»", "1000x880", (760, 600))
        self._place(place)
        self.me = Participant(name)
        self.link = PeerLink()
        self.trusted: str | None = None      # подтверждённый отпечаток ключа собеседника
        self.last_send: SendReport | None = None

        banner = tk.Label(self, text=f"Абонент: {name}", anchor="w", padx=12, pady=4,
                          font=("TkDefaultFont", 12, "bold"),
                          background=BANNER_COLORS.get(name, "#f3e8fd"))
        banner.pack(fill="x", before=self.outer)

        self.primes_tab = PrimesTab(self.notebook, self)
        self.conn_tab = ConnectionTab(self.notebook, self)
        self.send_tab = SendTab(self.notebook, self)
        self.inbox_tab = InboxTab(self.notebook, self)
        self.add_tab(self.primes_tab, "1. Простые числа")
        self.add_tab(self.conn_tab, "2. Ключи и соединение")
        self.add_tab(self.send_tab, "3. Подпись, шифрование, отправка")
        self.add_tab(self.inbox_tab, "4. Входящие")
        self.notebook.select(self.conn_tab)

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.log(f"Сетевой режим, абонент «{name}». Секретные ключи хранятся только в этом "
                 "окне; по сети передаются открытые ключи и подписанные зашифрованные пакеты.")
        self.after(100, self._poll_link)
        if listen is not None:
            self.conn_tab.start_listen(*listen)
        elif connect is not None:
            self.conn_tab.start_connect(*connect, attempts=40)

    def _place(self, place: str | None) -> None:
        if place not in ("left", "right"):
            return
        self.update_idletasks()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(sw // 2 - 12, 1000), min(sh - 90, 900)
        x = 4 if place == "left" else sw - w - 8
        self.geometry(f"{w}x{h}+{x}+20")

    # ------------------------------------------------------------------ состояние
    @property
    def peer_bundle(self) -> PublicBundle | None:
        return next(iter(self.me.keyring.values()), None)

    @property
    def peer_trusted(self) -> bool:
        bundle = self.peer_bundle
        return bundle is not None and bundle.fingerprint() == self.trusted

    def refresh_peer(self) -> None:
        self.conn_tab.render_peer()
        self.send_tab.render_recipient()

    # ------------------------------------------------------------------ сеть
    def send_text(self, text: str, what: str) -> bool:
        try:
            size = self.link.send(text)
        except (OSError, ValueError) as exc:
            self.log(f"Не удалось отправить {what}: {exc}", "bad")
            messagebox.showerror(APP_TITLE, f"Не удалось отправить {what}: {exc}", parent=self)
            return False
        self.log(f"→ {self.link.peer}: отправлены {what} ({size} байт).")
        return True

    def _poll_link(self) -> None:
        # входящие обрабатываются, когда окно свободно: ГПСЧ не используется из двух потоков
        while not self.busy:
            try:
                kind, payload = self.link.events.get_nowait()
            except queue.Empty:
                break
            self._on_event(kind, payload)
        self.after(100, self._poll_link)

    def _on_event(self, kind: str, payload: str) -> None:
        match kind:
            case "connected":
                self.conn_tab.set_status(f"Соединено с {payload}", "Ok")
                self.log(f"Соединение установлено: {payload}.", "ok")
            case "disconnected":
                self.conn_tab.set_status(f"Нет соединения ({payload})", "Bad")
                self.log(f"Соединение разорвано: {payload}.", "bad")
            case "error":
                self.conn_tab.set_status(payload, "Bad")
                self.log(payload, "bad")
            case "message":
                self._on_message(payload)

    def _on_message(self, text: str) -> None:
        match message_kind(text):
            case "keys":
                self.conn_tab.accept_keys(text)
            case "message":
                self.inbox_tab.add(text)
            case _:
                self.log(f"← получены данные неизвестного формата ({len(text)} симв.), "
                         "отброшены.", "bad")

    def _on_close(self) -> None:
        self.link.close()
        self.destroy()


# --------------------------------------------------------------------------- #
#                     Вкладка 2. Ключи и соединение                            #
# --------------------------------------------------------------------------- #

class ConnectionTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: PeerApp) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.received_text = ""
        self.columnconfigure(0, weight=1, uniform="col")
        self.columnconfigure(1, weight=1, uniform="col")
        self.rowconfigure(1, weight=1)
        self._build_keys(labeled(self, f"Мои ключи (абонент «{app.me.name}»)"))
        self._build_connection(labeled(self, "Соединение с собеседником"))
        self._build_exchange(labeled(self, "Обмен открытыми ключами"))
        self.render_keys()
        self.render_peer()

    # ---------------------------------------------------------------- мои ключи
    def _build_keys(self, frame: ttk.LabelFrame) -> None:
        frame.grid(row=0, column=0, rowspan=2, sticky="nsew", padx=(0, 4))
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(2, weight=1)
        bar = ttk.Frame(frame)
        bar.grid(row=0, column=0, sticky="ew")
        ttk.Label(bar, text="p, бит:").pack(side="left")
        self.bits_var = tk.StringVar(value="256")
        ttk.Combobox(bar, textvariable=self.bits_var, width=5, state="readonly",
                     values=("64", "128", "256", "512", "768", "1024")).pack(side="left", padx=4)
        ttk.Button(bar, text="Сгенерировать мои ключи", style="Accent.TButton",
                   command=self.generate).pack(side="left", padx=4)
        self.show_secret = tk.BooleanVar(value=True)
        ttk.Checkbutton(frame, text="Показывать секретные ключи", variable=self.show_secret,
                        command=self.render_keys).grid(row=1, column=0, sticky="w", pady=4)
        self.keys_out = OutputText(frame, height=20)
        self.keys_out.grid(row=2, column=0, sticky="nsew")

    def render_keys(self) -> None:
        self.keys_out.show(describe_keys(self.app.me, self.show_secret.get()))
        fp = self.app.me.public_bundle().fingerprint() if self.app.me.has_keys else "—"
        self.my_fp.set(fp)

    def generate(self) -> None:
        bits = int(self.bits_var.get())
        me, rng = self.app.me, self.app.rng

        def work() -> None:
            me.generate_keys(bits, rng, keep_keyring=True)

        def done(_: None, elapsed: float) -> None:
            self.app.last_send = None
            self.app.send_tab.reset()
            self.render_keys()
            self.app.log(f"Сгенерированы параметры ({bits} бит) и две ключевые пары "
                         f"(шифрование, подпись); {elapsed:.2f} с.", "ok")
            if self.app.link.connected:
                self.app.log("Отправьте собеседнику новые открытые ключи.", None)

        self.app.run_task("Генерация ключей", work, done)

    # ---------------------------------------------------------------- соединение
    def _build_connection(self, frame: ttk.LabelFrame) -> None:
        frame.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        frame.columnconfigure(1, weight=1)
        self.mode = tk.StringVar(value="listen")
        ttk.Radiobutton(frame, text="Ждать подключения собеседника", value="listen",
                        variable=self.mode).grid(row=0, column=0, columnspan=4, sticky="w")
        ttk.Radiobutton(frame, text="Подключиться к собеседнику", value="connect",
                        variable=self.mode).grid(row=1, column=0, columnspan=4, sticky="w")
        ttk.Label(frame, text="Адрес:").grid(row=2, column=0, sticky="w", pady=4)
        self.host_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(frame, textvariable=self.host_var, width=16).grid(row=2, column=1,
                                                                    sticky="ew", padx=4)
        ttk.Label(frame, text="Порт:").grid(row=2, column=2, sticky="w")
        self.port_var = tk.StringVar(value=str(DEFAULT_PORT))
        ttk.Entry(frame, textvariable=self.port_var, width=7).grid(row=2, column=3, sticky="w",
                                                                   padx=(4, 0))
        buttons = ttk.Frame(frame)
        buttons.grid(row=3, column=0, columnspan=4, sticky="ew", pady=4)
        ttk.Button(buttons, text="Запустить", style="Accent.TButton",
                   command=self.start).pack(side="left")
        ttk.Button(buttons, text="Разорвать", command=self.stop).pack(side="left", padx=6)
        self.status = ttk.Label(frame, text="Нет соединения", style="Status.Neutral.TLabel",
                                wraplength=420)
        self.status.grid(row=4, column=0, columnspan=4, sticky="w")
        ttk.Label(frame, text="Адреса этого компьютера: " + ", ".join(local_addresses()),
                  foreground=GREY, wraplength=420).grid(row=5, column=0, columnspan=4,
                                                        sticky="w", pady=(4, 0))

    def set_status(self, text: str, kind: str) -> None:
        self.status.configure(text=text, style=f"Status.{kind}.TLabel")

    def _port(self) -> int | None:
        try:
            port = int(self.port_var.get())
            if not 0 < port < 65536:
                raise ValueError
            return port
        except ValueError:
            messagebox.showerror(APP_TITLE, "Порт — целое число от 1 до 65535.", parent=self)
            return None

    def start(self) -> None:
        if (port := self._port()) is None:
            return
        if self.mode.get() == "listen":
            self.start_listen("0.0.0.0", port)
        else:
            self.start_connect(self.host_var.get().strip(), port)

    def start_listen(self, host: str, port: int) -> None:
        self.mode.set("listen")
        self.port_var.set(str(port))
        try:
            actual = self.app.link.listen(port, host)
        except OSError as exc:
            self.set_status(f"Не удалось открыть порт {port}: {exc}", "Bad")
            messagebox.showerror(APP_TITLE, f"Не удалось открыть порт {port}: {exc}", parent=self)
            return
        self.set_status(f"Ожидание подключения на порту {actual}…", "Neutral")
        self.app.log(f"Ожидание подключения собеседника: {host}:{actual}.")

    def start_connect(self, host: str, port: int, attempts: int = 3) -> None:
        self.mode.set("connect")
        self.host_var.set(host)
        self.port_var.set(str(port))
        self.app.link.connect(host, port, attempts=attempts)
        self.set_status(f"Подключение к {host}:{port}…", "Neutral")
        self.app.log(f"Подключение к собеседнику {host}:{port}…")

    def stop(self) -> None:
        self.app.link.close()
        self.set_status("Нет соединения", "Neutral")
        self.app.log("Соединение закрыто пользователем.")

    # ---------------------------------------------------------------- обмен ключами
    def _build_exchange(self, frame: ttk.LabelFrame) -> None:
        frame.grid(row=1, column=1, sticky="nsew", padx=(4, 0), pady=(6, 0))
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(3, weight=1)
        ttk.Button(frame, text="Отправить мои открытые ключи собеседнику →",
                   style="Accent.TButton", command=self.send_keys).grid(row=0, column=0,
                                                                        sticky="w")
        self.my_fp = tk.StringVar()
        self.peer_fp = tk.StringVar()
        self.peer_title = tk.StringVar(value="Собеседника:")
        fps = ttk.Frame(frame)
        fps.grid(row=1, column=0, rowspan=2, sticky="w", pady=(6, 0))
        ttk.Label(fps, text="Отпечатки ключей:", foreground=GREY).grid(row=0, column=0,
                                                                      columnspan=2, sticky="w")
        ttk.Label(fps, text="Мой:").grid(row=1, column=0, sticky="w")
        ttk.Label(fps, textvariable=self.my_fp, font="TkFixedFont").grid(row=1, column=1,
                                                                         sticky="w", padx=4)
        ttk.Label(fps, textvariable=self.peer_title).grid(row=2, column=0, sticky="w")
        ttk.Label(fps, textvariable=self.peer_fp, font="TkFixedFont").grid(row=2, column=1,
                                                                           sticky="w", padx=4)
        self.peer_out = OutputText(frame, height=8)
        self.peer_out.grid(row=3, column=0, sticky="nsew", pady=4)
        ttk.Button(frame, text="Отпечатки сверены — доверять ключу",
                   command=self.confirm).grid(row=4, column=0, sticky="w")
        self.trust_label = ttk.Label(frame, text="", style="Status.Neutral.TLabel")
        self.trust_label.grid(row=5, column=0, sticky="w", pady=(4, 0))

    def send_keys(self) -> None:
        if not self.app.me.has_keys:
            messagebox.showinfo(APP_TITLE, "Сначала сгенерируйте свои ключи.", parent=self)
            return
        if not self.app.link.connected:
            messagebox.showinfo(APP_TITLE, "Нет соединения с собеседником.", parent=self)
            return
        self.app.send_text(self.app.me.public_bundle().serialize(), "открытые ключи")

    def accept_keys(self, text: str) -> None:
        me, rng = self.app.me, self.app.rng

        def work() -> PublicBundle:
            bundle = PublicBundle.parse(text)
            for other in list(me.keyring):
                if other != bundle.owner:
                    del me.keyring[other]  # в сетевом режиме собеседник один
            return me.accept_bundle(text, rng)

        def done(bundle: PublicBundle, _elapsed: float) -> None:
            self.received_text = text
            self.app.refresh_peer()
            self.app.log(f"← получены открытые ключи абонента «{bundle.owner}»: проверка "
                         f"пройдена, отпечаток {bundle.fingerprint()}. Сверьте его с "
                         "собеседником.", "ok")

        self.app.run_task("Проверка полученных ключей", work, done)

    def render_peer(self) -> None:
        bundle = self.app.peer_bundle
        if bundle is None:
            self.peer_title.set("Собеседника:")
            self.peer_fp.set("—")
            self.peer_out.show([("Открытые ключи собеседника ещё не получены.", "dim")])
            self.trust_label.configure(text="", style="Status.Neutral.TLabel")
            return
        self.peer_title.set(f"«{bundle.owner}»:")
        self.peer_fp.set(bundle.fingerprint())
        lines: Lines = [(f"Получено от «{bundle.owner}» по сети:", "h")]
        lines += [(ln, None) for ln in self.received_text.splitlines()]
        lines += [("Проверено: p и q = (p−1)/2 простые, 1 < g, y < p−1.", "ok"),
                  ("y_enc — для шифрования документов собеседнику, y_sig — для проверки "
                   "его подписи.", "dim")]
        self.peer_out.show(lines)
        if self.app.peer_trusted:
            self.trust_label.configure(text=f"✔ ключ «{bundle.owner}» подтверждён сверкой "
                                            "отпечатков", style="Status.Ok.TLabel")
        else:
            self.trust_label.configure(text="Ключ не подтверждён: сверьте отпечатки с "
                                            "собеседником", style="Status.Bad.TLabel")

    def confirm(self) -> None:
        bundle = self.app.peer_bundle
        if bundle is None:
            messagebox.showinfo(APP_TITLE, "Ключи собеседника ещё не получены.", parent=self)
            return
        ok = messagebox.askyesno(
            APP_TITLE,
            f"Сверьте отпечаток по независимому каналу (лично или по телефону).\n\n"
            f"Отпечаток «{bundle.owner}» у вас:\n{bundle.fingerprint()}\n\n"
            "Совпадает с тем, что видит собеседник в своём окне?", parent=self)
        if ok:
            self.app.trusted = bundle.fingerprint()
            self.app.log(f"Отпечаток ключа «{bundle.owner}» подтверждён.", "ok")
        self.app.refresh_peer()


# --------------------------------------------------------------------------- #
#                 Вкладка 3. Подпись, шифрование, отправка                     #
# --------------------------------------------------------------------------- #

class SendTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: PeerApp) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        self.recipient = ttk.Label(self, text="", style="Status.Neutral.TLabel")
        self.recipient.grid(row=0, column=0, sticky="w")

        src = labeled(self, "Исходный документ (введите текст)")
        src.grid(row=1, column=0, sticky="ew", pady=6)
        self.message = tk.Text(src, height=4, wrap="word", font=("TkDefaultFont", 11))
        self.message.pack(fill="both", expand=True)
        self.message.insert("1.0", _default_message(app.me.name))

        buttons = ttk.Frame(self)
        buttons.grid(row=2, column=0, sticky="ew")
        ttk.Button(buttons, text="Подписать и зашифровать", style="Accent.TButton",
                   command=self.sign_and_encrypt).pack(side="left")
        self.send_button = ttk.Button(buttons, text="Отправить собеседнику →",
                                      style="Accent.TButton", command=self.send,
                                      state="disabled")
        self.send_button.pack(side="left", padx=8)

        res = labeled(self, "Результат: ЭЦП и зашифрованный текст")
        res.grid(row=3, column=0, sticky="nsew", pady=(6, 0))
        self.out = OutputText(res, height=16)
        self.out.pack(fill="both", expand=True)
        self.render_recipient()

    def render_recipient(self) -> None:
        bundle = self.app.peer_bundle
        if bundle is None:
            self.recipient.configure(text="Получатель не определён — получите открытые ключи "
                                          "собеседника (вкладка 2).",
                                     style="Status.Bad.TLabel")
        elif self.app.peer_trusted:
            self.recipient.configure(text=f"Получатель: {bundle.owner} — ключ подтверждён ✔",
                                     style="Status.Ok.TLabel")
        else:
            self.recipient.configure(text=f"Получатель: {bundle.owner} — отпечаток ключа ещё "
                                          "не сверен", style="Status.Neutral.TLabel")

    def reset(self) -> None:
        self.send_button.configure(state="disabled")
        self.out.clear()

    def sign_and_encrypt(self) -> None:
        me, bundle = self.app.me, self.app.peer_bundle
        if not me.has_keys:
            messagebox.showinfo(APP_TITLE, "Сначала сгенерируйте свои ключи (вкладка 2).",
                                parent=self)
            return
        if bundle is None:
            messagebox.showinfo(APP_TITLE, "Нет открытых ключей собеседника (вкладка 2).",
                                parent=self)
            return
        if not self.app.peer_trusted and not messagebox.askyesno(
                APP_TITLE, "Отпечаток ключа собеседника не сверен — ключ может быть подменён "
                           "(атака «человек посередине»). Всё равно продолжить?", parent=self):
            return
        text = self.message.get("1.0", "end-1c")
        rng, now = self.app.rng, int(time.time())

        def work() -> SendReport:
            return send_message(me, bundle.owner, text, rng, now)

        def done(rep: SendReport, elapsed: float) -> None:
            self.app.last_send = rep
            self.out.show(describe_send(rep, elapsed))
            self.send_button.configure(state="normal")
            self.app.log(f"Документ № {rep.packet.seq} подписан и зашифрован для "
                         f"{bundle.owner} ({len(rep.encryption)} блок(ов)).", "ok")

        self.app.run_task("Подписание и шифрование", work, done)

    def send(self) -> None:
        rep = self.app.last_send
        if rep is None:
            return
        if self.app.send_text(rep.packet.serialize(),
                              f"подписанный зашифрованный пакет № {rep.packet.seq}"):
            self.app.last_send = None
            self.send_button.configure(state="disabled")


def _default_message(name: str) -> str:
    match name:
        case "Алиса":
            return DEFAULT_MESSAGE
        case "Боб":
            return "Алиса, привет! Договор № 42 получил, условия подтверждаю. Боб."
        case _:
            return f"Здравствуйте! Направляю подписанный документ. Отправитель: {name}."


# --------------------------------------------------------------------------- #
#                 Вкладка 4. Входящие: расшифрование и проверка ЭЦП            #
# --------------------------------------------------------------------------- #

class InboxItem:
    __slots__ = ("received", "text", "sender", "seq", "result")

    def __init__(self, text: str) -> None:
        self.received = time.strftime("%H:%M:%S")
        self.text = text
        try:
            pkt = Packet.parse(text)
            self.sender, self.seq = pkt.sender, str(pkt.seq)
        except ProtocolError:
            self.sender, self.seq = "?", "?"
        self.result: tuple[ReceiveReport, float] | None = None


class InboxTab(ttk.Frame):
    def __init__(self, master: tk.Misc, app: PeerApp) -> None:
        super().__init__(master, padding=8)
        self.app = app
        self.items: list[InboxItem] = []
        self.columnconfigure(0, weight=2, uniform="col")
        self.columnconfigure(1, weight=3, uniform="col")
        self.rowconfigure(4, weight=1)

        self.tree = ttk.Treeview(self, columns=("n", "time", "from", "seq", "state"),
                                 show="headings", height=4, selectmode="browse")
        for col, title, width in (("n", "№", 40), ("time", "Получено", 90),
                                  ("from", "От", 90), ("seq", "№ сообщения", 100),
                                  ("state", "Статус", 260)):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, minwidth=40, anchor="w")
        self.tree.tag_configure("ok", foreground="#1b7f3b")
        self.tree.tag_configure("bad", foreground="#b3261e")
        self.tree.grid(row=0, column=0, columnspan=2, sticky="ew")
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._show_selected())

        pkt = labeled(self, "Полученный пакет (зашифрованный текст с подписью)")
        pkt.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=6)
        self.packet = OutputText(pkt, height=5)
        self.packet.pack(fill="both", expand=True)

        bar = ttk.Frame(self)
        bar.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Button(bar, text="Расшифровать и проверить ЭЦП", style="Accent.TButton",
                   command=self.process).pack(side="left")
        self.verdict = ttk.Label(self, text="", style="Verdict.Neutral.TLabel", wraplength=900)
        self.verdict.grid(row=3, column=0, columnspan=2, sticky="w", pady=(6, 0))

        plain = labeled(self, "Восстановленный исходный текст")
        plain.grid(row=4, column=0, sticky="nsew", padx=(0, 4), pady=(6, 0))
        self.plain = OutputText(plain, height=8, wrap="word", font=("TkDefaultFont", 12))
        self.plain.pack(fill="both", expand=True)
        steps = labeled(self, "Ход расшифрования и проверки подписи")
        steps.grid(row=4, column=1, sticky="nsew", padx=(4, 0), pady=(6, 0))
        self.steps = OutputText(steps, height=8)
        self.steps.pack(fill="both", expand=True)

    def add(self, text: str) -> None:
        item = InboxItem(text)
        self.items.append(item)
        iid = str(len(self.items) - 1)
        self.tree.insert("", "end", iid=iid, values=(len(self.items), item.received,
                                                     item.sender, item.seq, "не проверено"))
        self.app.notebook.tab(self, text=f"4. Входящие ({len(self.items)})")
        self.app.log(f"← получен пакет № {item.seq} от «{item.sender}» "
                     f"({len(text)} симв.).", None)
        self.app.notebook.select(self)
        self.tree.selection_set(iid)
        self.tree.see(iid)

    def _selected(self) -> InboxItem | None:
        sel = self.tree.selection()
        return self.items[int(sel[0])] if sel else None

    def _show_selected(self) -> None:
        item = self._selected()
        if item is None:
            return
        self.packet.show([(ln, None) for ln in item.text.splitlines()])
        if item.result is None:
            self.plain.clear()
            self.steps.clear()
            self.verdict.configure(text="", style="Verdict.Neutral.TLabel")
        else:
            self._render(*item.result)

    def _render(self, rep: ReceiveReport, elapsed: float) -> None:
        plain, steps, verdict, style = describe_receive(self.app.me, rep, elapsed)
        self.plain.show(plain)
        self.steps.show(steps)
        self.steps.see("end")
        self.verdict.configure(text=verdict, style=style)

    def process(self) -> None:
        item = self._selected()
        if item is None:
            messagebox.showinfo(APP_TITLE, "Выберите полученный пакет.", parent=self)
            return
        if item.result is not None:   # повторная проверка не должна считаться «повтором»
            self._render(*item.result)
            return
        me, text = self.app.me, item.text

        def work() -> ReceiveReport:
            return receive_message(me, text)

        def done(rep: ReceiveReport, elapsed: float) -> None:
            item.result = (rep, elapsed)
            self._render(rep, elapsed)
            if rep.ok:
                state, tag = "подпись верна", "ok"
            elif rep.replay:
                state, tag = "ОТКЛОНЁН: повтор", "bad"
            elif rep.verification is not None:
                state, tag = "ПОДПИСЬ НЕВЕРНА", "bad"
            else:
                state, tag = f"отклонён: {rep.error}", "bad"
            iid = str(self.items.index(item))
            self.tree.item(iid, values=(*self.tree.item(iid, "values")[:4], state), tags=(tag,))
            self.app.log(f"Пакет № {item.seq} от «{item.sender}»: {state}"
                         + (f" ({rep.error})" if rep.error and not rep.replay else ""),
                         "ok" if rep.ok else "bad")

        self.app.run_task("Расшифрование и проверка ЭЦП", work, done)
