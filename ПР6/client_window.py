"""
Окна клиента удостоверяющего центра (ПР № 6):
  PeerWindow   — окно клиента УЦ (Алиса, Боб): регистрация в УЦ, обмен сертификатами,
                 подпись + шифрование, проверка сертификата + расшифрование + проверка подписи;
  KeysWindow   — ключи, выданные УЦ, и ключи собеседника из его сертификата (меню «Ключи»);
  AttackWindow — атаки отправителя и получателя, в том числе на сертификат (меню «Атаки»);
  EveWindow    — Ева посередине: перехватывает, меняет сообщения, подделывает сертификат.
Окно удостоверяющего центра — в ca_window.py.

Из ПР5 без изменений берутся: криптография (elgamal, primes), канал между клиентами (net),
общие элементы окон и окно «Простые числа» (gui).
"""

import queue
import threading
import time
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import ca
import elgamal                                               # из ПР5
import journal
from journal import cut
import primes                                                # из ПР5
from ca_net import best_lan_ip, request
from gui import GREY, MONO, PrimesWindow, field, get_text, set_text, tamper, text_box   # из ПР5
from net import Connection                                   # из ПР5

GREEN = "#1a7f37"
RED = "#c62828"
DEFAULT_ROLE = "подпись и шифрование сообщений"


def append_text(box, text):
    state = box.cget("state")
    box.configure(state="normal")
    box.insert("end", text)
    box.see("end")
    box.configure(state=state)


def net_record(direction, address, kind, text):
    """Запись сетевого журнала: что, кому/от кого, сколько байт и весь текст пакета."""
    size = len(text.encode("utf-8"))
    head = f"[{time.strftime('%H:%M:%S')}] {direction} {address}   тип {kind}, {size} байт"
    return head + "\n" + (text if text else "(пусто)") + "\n" + "-" * 72 + "\n"


TIME_FORMAT = "%Y-%m-%d %H:%M:%S"     # такие строки сравниваются как обычные строки


def now_text():
    return datetime.now().strftime(TIME_FORMAT)


def validity(days):
    """Срок действия сертификата: (с, до) строками «ГГГГ-ММ-ДД чч:мм:сс»."""
    start = datetime.now()
    return start.strftime(TIME_FORMAT), (start + timedelta(days=days)).strftime(TIME_FORMAT)


def close_window(window):
    """Закрыть окно; если это было последнее главное окно (клиент, УЦ, Ева) — выйти."""
    master = window.master
    window.destroy()
    if not any(getattr(w, "main_window", False) for w in master.winfo_children()):
        master.destroy()


def parse_address(text):
    """«УЦ-1 — 127.0.0.1:6000» или «127.0.0.1:6000» → (хост, порт)."""
    address = text.split("—")[-1].strip()
    host, _, port = address.rpartition(":")
    if not host:
        raise ValueError("адрес УЦ: хост:порт")
    return host, int(port)


def verdict(label, ok, text):
    label.configure(text=("✔ " if ok else "✘ ") + text, fg=GREEN if ok else RED)


# ===========================================================================
# Окно клиента УЦ
# ===========================================================================

class PeerWindow(tk.Toplevel):
    main_window = True

    def __init__(self, master, name, authorities=(), ca_index=0, peers=()):
        """authorities — известные УЦ: [(название, хост, порт), ...];
        peers — известные собеседники: [(название, хост, порт), ...]."""
        super().__init__(master)
        self.name = name
        self.partner_name = "собеседник"
        self.my_cert = None           # свой сертификат (C_A) s/k_Y
        self.my_root_cert = None      # сертификат Корневого УЦ (якорь доверия), если мой УЦ — дочерний
        self.my_keys = None           # свои ключи, выданные УЦ (с закрытыми)
        self.my_ca_address = None     # (хост, порт) своего УЦ
        self.registration_log = []
        self.partner_cert = None      # сертификат собеседника, присланный им
        self.partner_check = None     # результат его проверки (ca.CheckResult)
        self.partner_keys = None      # K собеседника из его сертификата (для шифрования)
        self.msg_cert = None          # сертификат, приложенный к последнему сообщению
        self.msg_check = None
        self.msg_check_log = []
        self.sender_keys = None       # K отправителя последнего сообщения (из msg_cert)
        self.packet = None            # пакет, готовый к отправке
        self.keys_window = None
        self.auto_listen_port = None  # если задан — при разрыве снова ждём подключения на этом порту
        self.peers = list(peers)
        self._closing = False

        self.my_ip = best_lan_ip()
        self.listening_port = None
        self.peer_endpoint = None
        self.title(f"{name} ({self.my_ip}) — клиент удостоверяющего центра")
        self.protocol("WM_DELETE_WINDOW", self.close)
        menu = tk.Menu(self)
        menu.add_command(label="Ключи", command=self.show_keys)
        menu.add_command(label="Простые числа", command=lambda: PrimesWindow(self))
        menu.add_command(label="Атаки", command=lambda: AttackWindow(self))
        self.configure(menu=menu)

        # Сеть работает в фоновых потоках, а окно можно менять только из главного.
        # Поэтому события из сети кладём в очередь и забираем по таймеру.
        self.events = queue.Queue()
        self.conn = Connection(on_message=lambda kind, text: self.events.put(("message", kind, text)),
                               on_status=lambda text: self.events.put(("status", text)))

        self.build_identity()
        self.build_connection(self.my_ip)
        self.build_ca(authorities, ca_index)
        self.build_tabs()
        self.log_box = ScrolledText(self, height=5, state="disabled")
        self.log_box.pack(fill="x", padx=8, pady=(0, 8))
        if primes.seed_info:
            self.log("Генератор случайных чисел: " + primes.seed_info)
        self.log("Шаг 1: зарегистрируйтесь в УЦ. Шаг 2: отправьте сертификат собеседнику. "
                 "Шаг 3: подпишите, зашифруйте и отправьте сообщение.")
        self.refresh_identity()
        self.after(100, self.poll_events)

    # ---------------------------------------------------------------- вид

    def build_identity(self):
        bar = ttk.Frame(self, padding=(8, 6, 8, 0))
        bar.pack(fill="x")
        self.identity_label = tk.Label(bar, font=("TkDefaultFont", 10, "bold"), fg="#1a4e8a", anchor="w")
        self.identity_label.pack(side="left", fill="x", expand=True)

    def refresh_identity(self):
        port_part = f":{self.listening_port}" if self.listening_port else ""
        addr_text = f"{self.my_ip}{port_part}"
        ca_text = self.my_cert.issuer if self.my_cert else "не зарегистрирован"
        if self.conn.sock is not None:
            peer_addr = f" ({self.peer_endpoint})" if self.peer_endpoint else ""
            conn_text = f"связь с «{self.partner_name}»{peer_addr}"
        elif self.listening_port:
            conn_text = f"жду подключения на порту {self.listening_port}"
        else:
            conn_text = "нет связи"
        self.identity_label.configure(text=f"Я: {self.name}   |   Мой адрес: {addr_text}   |   УЦ: {ca_text}   |   {conn_text}")
        self.title(f"{self.name} ({addr_text}) — клиент УЦ")

    def build_connection(self, ip):
        bar = ttk.LabelFrame(self, text="Сеть: мой порт (ждать) и подключение к собеседнику (IP:порт)", padding=6)
        bar.pack(fill="x", padx=8, pady=(4, 4))
        row1 = ttk.Frame(bar)
        row1.pack(fill="x")
        self.my_port = tk.StringVar(value="5001")
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value="5002")
        ttk.Label(row1, text="Мой порт").pack(side="left")
        ttk.Entry(row1, textvariable=self.my_port, width=6).pack(side="left", padx=(4, 2))
        ttk.Button(row1, text="Ждать", command=self.on_listen).pack(side="left", padx=(2, 8))

        ttk.Separator(row1, orient="vertical").pack(side="left", fill="y", padx=4)
        ttk.Label(row1, text="К кому: IP").pack(side="left", padx=(4, 0))
        ttk.Entry(row1, textvariable=self.host, width=14).pack(side="left", padx=4)
        ttk.Label(row1, text="Порт").pack(side="left")
        ttk.Entry(row1, textvariable=self.port, width=6).pack(side="left", padx=4)
        ttk.Button(row1, text="Подключиться", command=self.on_connect).pack(side="left", padx=4)
        ttk.Button(row1, text="Отключиться", command=self.on_disconnect).pack(side="left")
        self.status = ttk.Label(row1, text="● нет связи", foreground="red")
        self.status.pack(side="left", padx=8)

        self.peer_row = ttk.Frame(bar)
        ttk.Label(self.peer_row, text="Собеседник").pack(side="left")
        self.peer_choice = ttk.Combobox(self.peer_row, state="readonly", width=34)
        self.peer_choice.pack(side="left", padx=4)
        self.peer_choice.bind("<<ComboboxSelected>>", self.on_peer_selected)
        ttk.Button(self.peer_row, text="Переключиться", command=self.on_switch_peer).pack(side="left")
        if self.peers:
            self.set_peers(self.peers)

    def set_peers(self, peers):
        """Заполнить список известных собеседников [(имя, хост, порт), ...]."""
        self.peers = list(peers)
        values = [f"{title} — {host}:{port}" for title, host, port in self.peers]
        self.peer_choice.configure(values=values)
        if values:
            self.peer_choice.set(values[0])
            if len(values) > 1:
                self.peer_row.pack(fill="x", pady=(4, 0))

    def on_peer_selected(self, _event=None):
        try:
            host, port = parse_address(self.peer_choice.get())
            self.host.set(host)
            self.port.set(str(port))
        except ValueError:
            pass

    def on_switch_peer(self):
        self.on_peer_selected()
        if self.conn.sock is not None:
            self.conn.close()
        self.reset_partner()
        self.after(150, self.on_connect)

    def reset_partner(self):
        """Сбросить сертификат предыдущего собеседника при смене подключения."""
        self.partner_cert = None
        self.partner_check = None
        self.partner_keys = None
        self.msg_cert = None
        self.msg_check = None
        self.msg_check_log = []
        self.sender_keys = None
        self.packet = None
        set_text(self.partner_cert_box, "")
        set_text(self.partner_check_box, "")
        self.partner_verdict.configure(text="Сертификат ещё не получен", fg=GREY)
        self.update_cert_status()

    def build_ca(self, authorities, ca_index):
        bar = ttk.LabelFrame(self, text="Удостоверяющий центр", padding=6)
        bar.pack(fill="x", padx=8, pady=4)
        bar.columnconfigure(1, weight=1)
        ttk.Label(bar, text="УЦ").grid(row=0, column=0, sticky="w")
        values = [f"{title} — {host}:{port}" for title, host, port in authorities]
        self.ca_choice = ttk.Combobox(bar, values=values)
        self.ca_choice.set(values[ca_index] if values else "127.0.0.1:6000")
        self.ca_choice.grid(row=0, column=1, sticky="ew", padx=4)
        ttk.Label(bar, text="Полномочия").grid(row=0, column=2, padx=(8, 0))
        self.role = tk.StringVar(value=DEFAULT_ROLE)
        ttk.Entry(bar, textvariable=self.role, width=28).grid(row=0, column=3, padx=4)
        ttk.Button(bar, text="Зарегистрироваться", command=self.on_register).grid(row=0, column=4)

        self.my_cert_status = tk.Label(bar, text="Мой сертификат: нет (не зарегистрирован)", fg=GREY, anchor="w")
        self.my_cert_status.grid(row=1, column=0, columnspan=4, sticky="w", pady=(4, 0))
        ttk.Button(bar, text="Отправить свой сертификат", command=self.on_send_cert).grid(
            row=1, column=4, pady=(4, 0), sticky="ew")
        self.partner_cert_status = tk.Label(bar, text="Сертификат собеседника: не получен", fg=GREY, anchor="w")
        self.partner_cert_status.grid(row=2, column=0, columnspan=5, sticky="w")
        ttk.Label(bar, foreground=GREY, wraplength=900, justify="left", text="Обозначения: K — открытый ключ (K̄ в методичке), k — закрытый (K̿); "
                  "C — сертификат; (C) s/k_Y — подписан закрытым ключом УЦ; V = 0 — проверка выполнена, "
                  "V = 1 — нет").grid(row=3, column=0, columnspan=5, sticky="w")

    def build_tabs(self):
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=8, pady=4)

        # 1. Регистрация
        reg = ttk.PanedWindow(self.tabs, orient="horizontal")
        self.tabs.add(reg, text="1. Регистрация в УЦ")
        left = ttk.LabelFrame(reg, text="Мой сертификат (C) s/k_Y — выдан УЦ", padding=4)
        self.my_cert_box = text_box(left, 10, readonly=True, mono=True)
        self.my_cert_box.pack(fill="both", expand=True)
        right = ttk.LabelFrame(reg, text="Ход регистрации и проверка (v)", padding=4)
        self.reg_box = text_box(right, 10, readonly=True, mono=True)
        self.reg_box.pack(fill="both", expand=True)
        reg.add(left, weight=1)
        reg.add(right, weight=1)
        self.tab_reg = reg

        # 2. Сертификат собеседника
        partner = ttk.Frame(self.tabs)
        self.tabs.add(partner, text="2. Сертификат собеседника")
        top = ttk.Frame(partner)
        top.pack(fill="x", pady=4)
        # кнопку размещаем первой: иначе длинный вердикт вытесняет её за край окна
        ttk.Button(top, text="Проверить заново", command=self.on_recheck).pack(side="right")
        self.partner_verdict = tk.Label(top, text="Сертификат ещё не получен", fg=GREY,
                                        font=("TkDefaultFont", 11, "bold"), anchor="w",
                                        wraplength=600, justify="left")
        self.partner_verdict.pack(side="left", fill="x", expand=True)
        pane = ttk.PanedWindow(partner, orient="horizontal")
        pane.pack(fill="both", expand=True)
        left = ttk.LabelFrame(pane, text="Полученный сертификат", padding=4)
        self.partner_cert_box = text_box(left, 10, readonly=True, mono=True)
        self.partner_cert_box.pack(fill="both", expand=True)
        right = ttk.LabelFrame(pane, text="Ход проверки: тот же УЦ? срок? извлечение K", padding=4)
        self.partner_check_box = text_box(right, 10, readonly=True, mono=True)
        self.partner_check_box.pack(fill="both", expand=True)
        pane.add(left, weight=1)
        pane.add(right, weight=1)
        self.tab_partner = partner

        # 3. Сообщения
        self.tab_messages = ttk.Frame(self.tabs)
        self.tabs.add(self.tab_messages, text="3. Сообщения")
        self.build_exchange(self.tab_messages)

        # 4. Сетевой журнал
        self.net_box = text_box(self.tabs, 10, readonly=True, mono=True)
        self.tabs.add(self.net_box.frame, text="4. Сетевой журнал (всё, что передано)")

    def build_exchange(self, parent):
        area = ttk.Frame(parent)
        area.pack(fill="both", expand=True, pady=4)
        area.columnconfigure((0, 1), weight=1, uniform="half")
        area.rowconfigure(0, weight=1)

        send = ttk.LabelFrame(area, text="Отправка: (m, k_A) —G→ (m) s/k_A  +  (C_A) s/k_Y", padding=6)
        send.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        send.columnconfigure(1, weight=1)
        send.rowconfigure(9, weight=1)
        ttk.Label(send, text="Сообщение m").grid(row=0, column=0, columnspan=2, sticky="w")
        self.message_input = text_box(send, 2)
        self.message_input.grid(row=1, column=0, columnspan=2, sticky="ew")
        self.message_input.insert("1.0", "Перевести 100 рублей на счёт 4276")
        ttk.Button(send, text="Подписать своим k_A и зашифровать ключом получателя",
                   command=self.on_sign_encrypt).grid(row=2, column=0, columnspan=2, sticky="ew", pady=4)
        self.sent_hash = field(send, 3, "Хеш (256 бит)", readonly=True)
        self.sent_r = field(send, 4, "Подпись r", readonly=True)
        self.sent_s = field(send, 5, "Подпись s", readonly=True)
        ttk.Label(send, text="Зашифрованный текст (a b — блок на строку)").grid(
            row=6, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.encrypted_output = text_box(send, 2, readonly=True, mono=True)
        self.encrypted_output.grid(row=7, column=0, columnspan=2, sticky="ew")
        ttk.Label(send, text="Как считалось", foreground=GREY).grid(
            row=8, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.sign_steps = text_box(send, 5, readonly=True, mono=True)
        self.sign_steps.grid(row=9, column=0, columnspan=2, sticky="nsew")
        ttk.Button(send, text="Отправить: сообщение + подпись + мой сертификат",
                   command=self.on_send_packet).grid(row=10, column=0, columnspan=2, sticky="ew", pady=(6, 0))

        receive = ttk.LabelFrame(area, text="Приём: сертификат → расшифрование → подпись", padding=6)
        receive.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        receive.columnconfigure(1, weight=1)
        receive.rowconfigure(11, weight=1)
        self.sender_info = field(receive, 0, "Сертификат отпр.", readonly=True)
        ttk.Label(receive, text="Зашифрованный текст").grid(row=1, column=0, columnspan=2, sticky="w")
        self.encrypted_input = text_box(receive, 2, mono=True)      # можно править — проверка подделки
        self.encrypted_input.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Button(receive, text="Расшифровать и проверить", command=self.on_decrypt_verify).grid(
            row=3, column=0, columnspan=2, sticky="ew", pady=4)
        ttk.Label(receive, text="Восстановленный текст").grid(row=4, column=0, columnspan=2, sticky="w")
        self.restored_text = text_box(receive, 2, readonly=True)
        self.restored_text.grid(row=5, column=0, columnspan=2, sticky="ew")
        self.recv_hash = field(receive, 6, "Хеш передан")
        self.calc_hash = field(receive, 7, "Хеш вычислен", readonly=True)
        self.recv_r = field(receive, 8, "Подпись r")
        self.recv_s = field(receive, 9, "Подпись s")
        ttk.Label(receive, text="Как проверялось (сертификат → расшифрование → подпись)",
                  foreground=GREY).grid(row=10, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.verify_steps = text_box(receive, 5, readonly=True, mono=True)
        self.verify_steps.grid(row=11, column=0, columnspan=2, sticky="nsew")
        verdicts = ttk.Frame(receive)
        verdicts.grid(row=12, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.verdict_author = tk.Label(verdicts, text=" ", anchor="w")
        self.verdict_intact = tk.Label(verdicts, text=" ", anchor="w")
        self.verdict_ca = tk.Label(verdicts, text=" ", anchor="w")
        self.verdict_final = tk.Label(verdicts, text=" ", anchor="w", font=("TkDefaultFont", 11, "bold"))
        for label in (self.verdict_author, self.verdict_intact, self.verdict_ca, self.verdict_final):
            label.configure(justify="left", wraplength=420)
            label.pack(anchor="w")
        receive.bind("<Configure>", lambda e: [lbl.configure(wraplength=max(200, e.width - 20)) for lbl in (
            self.verdict_author, self.verdict_intact, self.verdict_ca, self.verdict_final)])

    def log(self, message):
        append_text(self.log_box, time.strftime("%H:%M:%S  ") + message + "\n")

    def net_log(self, direction, address, kind, text):
        append_text(self.net_box, net_record(direction, address, kind, text))

    def update_cert_status(self):
        if self.my_cert is None:
            self.my_cert_status.configure(text="Мой сертификат: нет (не зарегистрирован)", fg=GREY)
        else:
            self.my_cert_status.configure(
                fg=GREEN, text=f"Мой сертификат: {self.my_cert.describe()}, действует до "
                               f"{self.my_cert.get(ca.F_TO)}, p — {self.my_keys.p.bit_length()} бит")
        if self.partner_cert is None:
            text, color = "Сертификат собеседника: не получен", GREY
        elif self.partner_check is None:
            text, color = f"Сертификат собеседника: {self.partner_cert.describe()} — не проверен", "orange"
        elif self.partner_check.ok:
            text, color = (f"Сертификат собеседника: ✔ {self.partner_cert.describe()} — "
                           f"{self.partner_check.summary()}"), GREEN
        else:
            text, color = f"Сертификат собеседника: ✘ {self.partner_check.summary()}", RED
        self.partner_cert_status.configure(text=text, fg=color)
        if self.keys_window is not None and self.keys_window.winfo_exists():
            self.keys_window.refresh()

    def show_keys(self):
        if self.keys_window is not None and self.keys_window.winfo_exists():
            self.keys_window.refresh()
            self.keys_window.lift()
        else:
            self.keys_window = KeysWindow(self)

    # ------------------------------------------------------- события

    def poll_events(self):
        while not self.events.empty():
            event = self.events.get()
            getattr(self, "on_" + event[0])(*event[1:])
        self.after(100, self.poll_events)

    def on_status(self, text):
        connected = self.conn.sock is not None
        self.status.configure(text="● " + ("связь есть" if connected else "нет связи"),
                              foreground="green" if connected else "red")
        self.log(text)
        if connected:
            try:
                peer_ip, peer_port = self.conn.sock.getpeername()
                self.peer_endpoint = f"{peer_ip}:{peer_port}"
            except OSError:
                self.peer_endpoint = None
            journal.log(self.name, "подключились к собеседнику")
            self.send("HELLO", self.name)
        else:
            self.peer_endpoint = None
            if self.auto_listen_port is not None and not self._closing:
                self.after(200, self._relisten)
        self.refresh_identity()

    def _relisten(self):
        if self._closing or self.conn.sock is not None or self.auto_listen_port is None:
            return
        try:
            self.start_listen(self.auto_listen_port, auto_relisten=True)
        except OSError:
            self.after(400, self._relisten)

    def on_log(self, text):
        self.log(text)

    def on_net(self, direction, address, kind, text):
        self.net_log(direction, address, kind, text)

    def on_message(self, kind, text):
        self.net_log("←", self.partner_name, kind, text)
        if kind == "HELLO":
            old_partner = self.partner_name
            self.partner_name = text
            self.status.configure(text=f"● {text}")
            self.refresh_identity()
            if old_partner != "собеседник" and old_partner != text:
                self.reset_partner()
        elif kind == "CERT":
            try:
                cert = ca.Certificate.from_text(text)
            except ValueError as e:
                self.log(f"Присланный сертификат не читается: {e}")
                return
            self.partner_cert, self.partner_check, self.partner_keys = cert, None, None
            set_text(self.partner_cert_box, cert.to_text())
            set_text(self.partner_check_box, "")
            self.update_cert_status()
            self.log(f"Получен сертификат {cert.describe()} от {self.partner_name} — проверяем")
            self.tabs.select(self.tab_partner)
            self.check_certificate(cert, "cert")
        elif kind == "MSG":
            try:
                cert, _, packet, attached_sub, _ = ca.unpack_message_full(text)
                encrypted, hash_text, (r, s) = elgamal.packet_from_text(packet)
            except ValueError as e:
                self.log(f"Пакет отклонён: {e}")
                return
            self.msg_cert, self.msg_check, self.msg_check_log, self.sender_keys = cert, None, [], None
            set_text(self.encrypted_input, encrypted)
            set_text(self.restored_text, "")
            set_text(self.verify_steps, "")
            self.recv_hash.set(hash_text)
            self.recv_r.set(str(r))
            self.recv_s.set(str(s))
            self.calc_hash.set("")
            self.sender_info.set(f"{cert.describe()} — проверяется…")
            for label in (self.verdict_author, self.verdict_intact, self.verdict_ca, self.verdict_final):
                label.configure(text=" ")
            extra = f" + приложен {attached_sub.describe()}" if attached_sub else ""
            self.log(f"Получено от {self.partner_name}: (m) s/k (зашифр. текст + хеш + подпись) "
                     f"и сертификат {cert.describe()}{extra}")
            self.tabs.select(self.tab_messages)
            journal.log(self.partner_name + " -> " + self.name, "MSG, пришло сообщение: шифротекст + H + r, s + сертификат №"
                + cert.serial + " (" + cert.owner + ", выдал " + cert.issuer + ")" + extra)
            self.check_certificate(cert, "msg", attached_sub_cert=attached_sub)

    # ------------------------------------------------------- соединение

    def start_listen(self, port, auto_relisten=False):
        port = self.conn.listen(port)
        self.listening_port = port
        self.my_port.set(str(port))
        if auto_relisten:
            self.auto_listen_port = port
        self.status.configure(text=f"● ждём на порту {port}", foreground="orange")
        self.refresh_identity()
        return port

    def start_connect(self, host, port):
        self.auto_listen_port = None
        self.host.set(host)
        self.port.set(str(port))
        self.conn.connect(host, port)
        self.refresh_identity()

    def on_listen(self):
        self.try_network(lambda: self.start_listen(int(self.my_port.get()), auto_relisten=True))

    def on_connect(self):
        self.try_network(lambda: self.start_connect(self.host.get().strip(), int(self.port.get())))

    def on_disconnect(self):
        self.auto_listen_port = None
        self.listening_port = None
        self.peer_endpoint = None
        if self.conn.sock is not None:
            self.conn.close()
        self.reset_partner()
        self.status.configure(text="● нет связи", foreground="red")
        self.refresh_identity()
        self.log("Соединение разорвано")

    def try_network(self, action):
        if self.conn.sock is not None:
            messagebox.showinfo("Соединение", "Уже соединены.", parent=self)
            return
        try:
            action()
        except (OSError, ValueError) as e:
            messagebox.showerror("Соединение", str(e), parent=self)

    def send(self, kind, text):
        try:
            self.conn.send(kind, text)
        except OSError as e:
            messagebox.showerror("Отправка", str(e), parent=self)
            return False
        self.net_log("→", self.partner_name, kind, text)
        return True

    # ------------------------------------------------------- регистрация в УЦ

    def on_register(self):
        try:
            host, port = parse_address(self.ca_choice.get())
        except ValueError as e:
            messagebox.showerror("УЦ", str(e), parent=self)
            return
        role = self.role.get().strip() or DEFAULT_ROLE
        name = self.name
        address = f"УЦ {host}:{port}"
        self.my_cert_status.configure(text=f"Регистрация в {address}…", fg="orange")
        self.log(f"Регистрация в {address}: запрашиваем сертификат УЦ")

        def ask(kind, text):
            self.events.put(("net", "→", address, kind, text))
            answer_kind, answer = request(host, port, kind, text)
            self.events.put(("net", "←", address, answer_kind, answer))
            if answer_kind == "ERR":
                raise ValueError(f"УЦ ответил ошибкой: {answer}")
            return answer

        def work():   # сеть и вычисления — в фоне, окно не зависает
            log = [f"===== Регистрация «{name}» в {address} =====",
                   "1) Запрос INFO: получаем сертификат УЦ с его открытым ключом K_Y"]
            try:
                ca_cert = ca.Certificate.from_text(ask("INFO", ""))
                ca_pub = ca_cert.subject_keys()
                journal.log(name + " -> " + ca_cert.owner, "INFO, получили сертификат УЦ (" + ca_cert.kind
                    + "), ключ УЦ y = " + cut(ca_pub.y_sign))
                log.append(f"   получен {ca_cert.describe()} ({ca_cert.kind}), K_Y: y = {ca_pub.y_sign}")
                log.append("2) Закрытый ключ нельзя присылать открытым текстом — готовим временный ключ:")
                t, transport = ca.make_transport_key(ca_pub, log)
                journal.log(name, "t = " + cut(t) + " (секрет), T = g^t mod p = " + cut(transport))
                journal.log(name + " -> " + ca_cert.owner, "REGISTER, имя = " + name + ", полномочия = " + role
                            + ", T = " + cut(transport))
                log.append(f"3) Запрос REGISTER: имя «{name}», полномочия «{role}», T")
                log.append("   УЦ выполняет (i) I → (k_A, K_A), (ii) формирует C_A(K_A, K_Y),")
                log.append("   (iii) подписывает его: (C_A, k_Y) —G→ (C_A) s/k_Y, (iv) присылает всё нам")
                log.append("   (подробности — в журнале окна УЦ)")
                reply = ask("REGISTER", ca.registration_request(name, role, transport))
                cert, blocks = ca.parse_registration_reply(reply)
                log.append(f"   получены сертификат и {len(blocks)} зашифрованных блоков с k_A")
                keys = ca.accept_registration(cert, blocks, t, name, log)
                root_cert = None
                try:
                    rk, rtext = request(host, port, "ROOT", "")
                    if rk == "ROOT":
                        root_cert = ca.Certificate.from_text(rtext)
                        log.append(f"   якорь доверия: Корневой УЦ «{root_cert.owner}» (y = {root_cert.get(ca.F_CA_Y)})")
                except (OSError, ValueError):
                    pass
                journal.log(name, "получили сертификат №" + cert.serial + ", расшифровали своим t: x_sign = "
                            + cut(keys.x_sign) + ", x_enc = " + cut(keys.x_enc))
                journal.log(name, "проверка: g^x_sign = y_sign ok, g^x_enc = y_enc ok, подпись УЦ V = 0")
                journal.log(name, "регистрация ок")
                self.events.put(("registered", cert, keys, log, (host, port), root_cert))
            except (OSError, ValueError) as e:
                log.append(f"ОШИБКА: {e}")
                self.events.put(("register_failed", str(e), log))

        threading.Thread(target=work, daemon=True).start()

    def on_registered(self, cert, keys, log, address, root_cert=None):
        had_cert = self.my_cert is not None
        self.my_cert, self.my_keys, self.registration_log, self.my_ca_address = cert, keys, log, address
        self.my_root_cert = root_cert
        set_text(self.my_cert_box, cert.to_text())
        set_text(self.reg_box, "\n".join(log))
        self.tabs.select(self.tab_reg)
        self.update_cert_status()
        self.refresh_identity()
        self.log(f"Зарегистрирован: {cert.describe()}. Проверка (v): V = 0 — регистрация правильная")
        if self.partner_cert is not None:
            self.log("Мой УЦ изменился — проверяю сертификат собеседника заново")
            self.check_certificate(self.partner_cert, "cert")
        if had_cert and self.conn.sock is not None:
            self.on_send_cert()
            self.log("Новый сертификат автоматически отправлен собеседнику")

    def on_register_failed(self, error, log):
        set_text(self.reg_box, "\n".join(log))
        self.update_cert_status()
        self.log(f"Регистрация не удалась: {error}")
        journal.log(self.name, "ошибка регистрации: " + error)
        messagebox.showerror("Регистрация", error, parent=self)

    def on_send_cert(self):
        if self.my_cert is None:
            messagebox.showwarning("Сертификат", "Сначала зарегистрируйтесь в УЦ.", parent=self)
        elif self.send("CERT", self.my_cert.to_text()):
            c = self.my_cert
            journal.log(self.name + " -> " + self.partner_name, "CERT, отправили свой сертификат №" + c.serial
                + " (выдал " + c.issuer + ", y_sign = " + cut(c.get(ca.F_Y_SIGN)) + ", y_enc = "
                + cut(c.get(ca.F_Y_ENC)) + ", подпись УЦ r = " + cut(c.signature[1]) + ")")
            self.log(f"Отправлен свой сертификат {self.my_cert.describe()}: (C) s/k_Y → {self.partner_name}")

    # ------------------------------------------------------- проверка сертификата

    def check_certificate(self, cert, purpose, attached_sub_cert=None):
        """purpose = "cert" — присланный сертификат собеседника, "msg" — приложенный к сообщению."""
        if self.my_cert is None:
            self.log("Я ещё не зарегистрирован в УЦ — нечем проверить сертификат (нет K_Y1 своего УЦ). "
                     "Проверю после регистрации.")
            if purpose == "msg":
                self.sender_info.set(f"{cert.describe()} — не проверен (я не зарегистрирован)")
            return
        host, port = self.my_ca_address
        my_cert = self.my_cert
        known_root = self.my_root_cert

        def work():
            trust_cache = {}
            my_root = known_root
            if my_root is None:
                try:
                    rk, rtext = request(host, port, "ROOT", "")
                    if rk == "ROOT":
                        my_root = ca.Certificate.from_text(rtext)
                except (OSError, ValueError):
                    pass

            def query_trust(key):
                if "done" in trust_cache:
                    return trust_cache["done"]
                address = f"мой УЦ {host}:{port}"
                self.events.put(("net", "→", address, "TRUST", ca.key_to_text(key)))
                try:
                    kind, text = request(host, port, "TRUST", ca.key_to_text(key))
                    if kind == "CROSS":
                        answer = "да, есть кросс-сертификат"
                    elif kind == "CHAIN":
                        answer = "да, цепочка через Корневой УЦ"
                    else:
                        answer = "нет (" + text + ")"
                    journal.log(self.name + " -> " + my_cert.issuer, "TRUST, доверяешь УЦ с y = " + cut(key.y_sign)
                        + "? ответ: " + answer)
                except OSError as e:
                    self.events.put(("log", f"Мой УЦ недоступен: {e}"))
                    trust_cache["done"] = ("NONE", "")
                    return trust_cache["done"]
                self.events.put(("net", "←", address, kind, text))
                trust_cache["done"] = (kind, text)
                return kind, text

            def find_cross(key):
                kind, text = query_trust(key)
                return ca.Certificate.from_text(text) if kind == "CROSS" else None

            def find_hierarchy(key):
                kind, text = query_trust(key)
                if kind == "CHAIN":
                    certs = ca.unpack_certs(text)
                    if len(certs) >= 3:
                        return certs[0], certs[1], certs[2]
                return None

            log = []
            result = ca.check_certificate(
                cert, my_cert, now_text(),
                find_cross=find_cross, log=log,
                find_hierarchy=find_hierarchy,
                my_root_cert=my_root,
                attached_sub_cert=attached_sub_cert,
            )
            discovered_root = result.chain[0] if result.chain else my_root
            self.events.put(("checked", purpose, cert, result, log, discovered_root))

        threading.Thread(target=work, daemon=True).start()

    def print_check(self, cert, result):
        # проверка сертификата в консоль
        journal.log(self.name, "проверяем сертификат " + cert.owner + " (выдал " + cert.issuer + ")")
        if result.same_ca:
            journal.log(self.name, "проверили ключом своего УЦ: V = 0 -> тот же УЦ")
        elif result.cross is not None:
            journal.log(self.name, "ключом своего УЦ: V = 1 -> другой УЦ (" + cert.issuer + ")")
            journal.log(self.name, "кросс-сертификат №" + result.cross.serial + " проверили ключом своего УЦ: V = 0")
            journal.log(self.name, "сертификат " + cert.owner + " проверили ключом " + cert.issuer + ": V = 0")
            journal.log(self.name, "цепочка (кросс): " + self.my_cert.issuer + " -> " + cert.issuer + " -> " + cert.owner)
        elif result.chain is not None:
            root_cert, _, their_sub = result.chain
            journal.log(self.name, "ключом своего УЦ: V = 1 -> другой дочерний УЦ (" + cert.issuer + ")")
            journal.log(self.name, "проверили сертификат дочернего УЦ №" + their_sub.serial + " ключом Корневого УЦ «"
                        + root_cert.owner + "»: V = 0")
            journal.log(self.name, "сертификат " + cert.owner + " проверили ключом " + cert.issuer + ": V = 0")
            journal.log(self.name, "цепочка (иерархия): " + root_cert.owner + " -> " + their_sub.owner + " -> " + cert.owner)
        else:
            journal.log(self.name, "ключом своего УЦ: V = 1")
        journal.log(self.name, "срок действия: " + ("ok" if result.date_ok else "истек"))
        if result.ok:
            journal.log(self.name, "сертификат принят, взяли из него ключ " + cert.owner + ": y_enc = "
                + cut(result.keys.y_enc))
        else:
            journal.log(self.name, "сертификат НЕ принят: " + result.reason)

    def on_checked(self, purpose, cert, result, log, discovered_root=None):
        if discovered_root is not None and self.my_root_cert is None:
            self.my_root_cert = discovered_root
        self.print_check(cert, result)
        if purpose == "cert":
            if cert is not self.partner_cert:
                return                  # пока проверяли, пришёл другой сертификат
            self.partner_check = result
            self.partner_keys = result.keys
            set_text(self.partner_check_box, "\n".join(log))
            if result.ok:
                verdict(self.partner_verdict, True, f"{cert.owner}: сертификат принят — {result.summary()}")
            else:
                verdict(self.partner_verdict, False, f"{cert.owner}: сертификат отклонён — {result.reason}")
            self.update_cert_status()
            self.log(f"Сертификат {cert.describe()}: " + ("ПРИНЯТ — " + result.summary() if result.ok
                                                          else "ОТКЛОНЁН — " + result.reason))
        else:
            if cert is not self.msg_cert:
                return
            self.msg_check, self.msg_check_log, self.sender_keys = result, log, result.keys
            self.sender_info.set(f"{cert.describe()} — " + ("✔ " + result.summary() if result.ok
                                                             else "✘ " + result.reason))
            if self.my_keys is None:
                self.log("Нет своих ключей — расшифровать нельзя")
            else:
                self.on_decrypt_verify()

    def on_recheck(self):
        if self.partner_cert is None:
            messagebox.showinfo("Сертификат", "Сертификат собеседника ещё не получен.", parent=self)
        else:
            self.log("Повторная проверка сертификата собеседника")
            self.check_certificate(self.partner_cert, "cert")

    # ------------------------------------------------------- отправка

    def message_to_send(self):
        if self.my_keys is None:
            messagebox.showwarning("Ключи", "Сначала зарегистрируйтесь в УЦ — он выдаст ключи.", parent=self)
            return None
        if self.partner_keys is None:
            messagebox.showwarning("Ключи", "Нужен проверенный сертификат собеседника: из него берётся "
                                            "его открытый ключ для шифрования.", parent=self)
            return None
        if not self.partner_check.ok and not messagebox.askyesno(
                "Сертификат не подтверждён",
                f"Сертификат собеседника отклонён: {self.partner_check.reason}.\n\n"
                "Всё равно отправить (чтобы увидеть, как получатель отклонит МОЙ сертификат)?", parent=self):
            return None
        return get_text(self.message_input).strip() or None

    def sign_and_encrypt(self, text, sign_keys, sent_text=None, warning=None, cert=None):
        """Подписать text ключом sign_keys, зашифровать ключом собеседника, подготовить пакет.
        sent_text — для атаки «подписать одно, отправить другое»."""
        steps = [warning, ""] if warning else []
        steps.append("(i) (m, k_A) —G→ (m) s/k_A — подпись своим закрытым ключом, выданным УЦ")
        H, signature = elgamal.sign(text, sign_keys, steps)
        steps += ["", f"Шифрование открытым ключом y_enc получателя «{self.partner_cert.owner}» "
                      f"(взят из его сертификата {self.partner_cert.describe()})"]
        blocks = elgamal.encrypt(sent_text or text, self.partner_keys, steps)
        encrypted = elgamal.blocks_to_text(blocks)
        cert = cert or self.my_cert
        steps += ["", "(ii) (m) s/k_A → получателю", f"(iii) (C_A) s/k_Y → получателю: {cert.describe()}"]
        self.sent_hash.set(elgamal.hash_hex(H))
        self.sent_r.set(str(signature[0]))
        self.sent_s.set(str(signature[1]))
        set_text(self.encrypted_output, encrypted)
        set_text(self.sign_steps, "\n".join(steps))
        if warning:
            journal.log(self.name, warning)
        journal.log(self.name, "подписали \"" + text + "\" своим x_sign: H = " + elgamal.hash_hex(H)[:12]
                    + "..., r = " + cut(signature[0]) + ", s = " + cut(signature[1]))
        if sent_text:
            journal.log(self.name, "а шифруем другой текст: \"" + sent_text + "\"")
        journal.log(self.name, "зашифровали ключом y_enc получателя (" + self.partner_cert.owner + "), блоков: "
                    + str(len(blocks)))
        self.packet = ca.pack_message(cert.to_text(),
                                      elgamal.packet_to_text(encrypted, elgamal.hash_hex(H), signature))
        return len(blocks)

    def on_sign_encrypt(self):
        text = self.message_to_send()
        if text:
            count = self.sign_and_encrypt(text, self.my_keys)
            self.log(f"Подписано и зашифровано: {count} блок(ов)")

    def on_send_packet(self):
        if self.packet is None:
            messagebox.showwarning("Отправка", "Сначала подпишите и зашифруйте.", parent=self)
        elif self.send("MSG", self.packet):
            journal.log(self.name + " -> " + self.partner_name, "MSG, отправили шифротекст + H + подпись + свой сертификат")
            self.log("Отправлено: (m) s/k_A (зашифр. текст + хеш + подпись) и свой сертификат (C_A) s/k_Y")

    # ------------------------------------------------------- приём

    def on_decrypt_verify(self):
        if self.my_keys is None:
            messagebox.showwarning("Ключи", "Сначала зарегистрируйтесь в УЦ.", parent=self)
            return
        if self.sender_keys is None and self.partner_keys is None:
            messagebox.showwarning("Ключи", "Нет сертификата отправителя — нечем проверить подпись.", parent=self)
            return
        try:
            blocks = elgamal.blocks_from_text(get_text(self.encrypted_input))
        except ValueError as e:
            messagebox.showerror("Зашифрованный текст", str(e), parent=self)
            return
        steps = []
        if self.msg_check_log:
            steps += ["===== (ii) Проверка сертификата отправителя =====", *self.msg_check_log, ""]
        steps.append("===== Расшифрование своим закрытым ключом x_enc =====")
        text = elgamal.decrypt(blocks, self.my_keys, steps)
        set_text(self.restored_text, text)
        steps.append("")
        self.check_signature(text, steps)

    def check_signature(self, text, steps):
        """(iii) Проверка подписи ключом K_A из сертификата отправителя + итог по трём условиям."""
        try:
            signature = (int(self.recv_r.get()), int(self.recv_s.get()))
        except ValueError:
            messagebox.showerror("Подпись", "r и s должны быть целыми числами.", parent=self)
            return
        sender = self.sender_keys or self.partner_keys
        cert = self.msg_cert or self.partner_cert
        check = self.msg_check if self.msg_cert is not None else self.partner_check
        owner = cert.owner if cert else self.partner_name
        computed = elgamal.hash_hex(elgamal.hash_message(text))
        self.calc_hash.set(computed)
        hash_ok = computed == self.recv_hash.get().strip().lower()

        steps.append(f"===== (iii) ((m) s/k_A, K_A) —V→ ?  K_A — из сертификата «{owner}» =====")
        sign_ok = elgamal.verify(text, signature, sender, steps)
        steps.append(f"V = {0 if sign_ok else 1}")
        steps.append("Хеш: переданный " + ("=" if hash_ok else "≠") + " вычисленному")
        cert_ok = check is not None and check.ok
        accepted = cert_ok and sign_ok and hash_ok
        steps += ["", "===== ИТОГ: три условия =====",
                  f"  сообщение подписано именно «{owner}»: {'да' if sign_ok and cert_ok else 'НЕТ'}"
                  + ("" if cert_ok or not sign_ok else " (подпись сходится с ключом из сертификата, "
                                                       "но сертификат не подтверждён УЦ)"),
                  f"  сообщение дошло без искажений: {'да' if sign_ok and hash_ok else 'НЕТ'}",
                  f"  отправитель из того же (или доверенного) УЦ: {'да' if cert_ok else 'НЕТ'}",
                  "  → СООБЩЕНИЕ ПРИНЯТО" if accepted else "  → СООБЩЕНИЕ ОТКЛОНЕНО"]
        set_text(self.verify_steps, "\n".join(steps))
        self.verify_steps.see("end")

        if sign_ok and cert_ok:
            verdict(self.verdict_author, True, f"Подписано именно «{owner}» (V = 0 ключом K_A из сертификата)")
        elif sign_ok:
            verdict(self.verdict_author, False, f"Подпись сходится с ключом из сертификата «{owner}», "
                                                "но сертификат не подтверждён — автор неизвестен")
        else:
            verdict(self.verdict_author, False, f"Подпись неверна (V = 1): подписал не «{owner}» "
                                                "или текст изменён")
        verdict(self.verdict_intact, sign_ok and hash_ok,
                "Дошло без искажений (хеш " + ("совпадает" if hash_ok else "НЕ совпадает") + ")")
        if check is None:
            verdict(self.verdict_ca, False, "Сертификат отправителя не проверен")
        elif check.ok:
            verdict(self.verdict_ca, True, f"«{owner}» — клиент УЦ: {check.summary()}")
        else:
            verdict(self.verdict_ca, False, f"Сертификат: {check.reason}")
        verdict(self.verdict_final, accepted, "СООБЩЕНИЕ ПРИНЯТО" if accepted else "СООБЩЕНИЕ ОТКЛОНЕНО")
        yes = lambda ok: "да" if ok else "нет"
        journal.log(self.name, "расшифровали своим x_enc: \"" + text + "\"")
        journal.log(self.name, "проверка подписи ключом " + owner + ": V = " + ("0" if sign_ok else "1"))
        journal.log(self.name, "хеш " + ("совпал" if hash_ok else "НЕ совпал"))
        journal.log(self.name, "подписал " + owner + ": " + yes(sign_ok and cert_ok) + ", без искажений: "
                    + yes(sign_ok and hash_ok) + ", УЦ свой/доверенный: " + yes(cert_ok))
        journal.log(self.name, "=> сообщение " + ("ПРИНЯТО" if accepted else "ОТКЛОНЕНО"))
        self.log(f"Проверка: подпись {'верна' if sign_ok else 'НЕВЕРНА'}, хеш {'совпал' if hash_ok else 'НЕ совпал'}, "
                 f"сертификат {'принят' if cert_ok else 'НЕ принят'} → "
                 + ("сообщение принято" if accepted else "сообщение ОТКЛОНЕНО"))

    # ------------------------------------------------------- атаки

    def attack_foreign_key(self):
        """Отправитель подписывает НЕ своим ключом, чтобы потом сказать «это не моя подпись»."""
        text = self.message_to_send()
        if not text:
            return
        k = self.my_keys
        fake_x = primes.random_range(2, k.p - 2)
        fake = elgamal.Keys(k.p, None, k.g, None, None, x_sign=fake_x)
        self.sign_and_encrypt(text, fake, warning=f"АТАКА: подпись чужим ключом x' = {primes.short(fake_x)}")
        self.log("Атака отправителя: подпись чужим ключом")
        self.on_send_packet()

    def attack_sign_other(self):
        """Отправитель подписывает один текст, а шифрует и отправляет другой."""
        text = self.message_to_send()
        if not text:
            return
        other = tamper(text)
        self.sign_and_encrypt(text, self.my_keys, sent_text=other,
                              warning=f"АТАКА: подписано «{text}», зашифровано «{other}»")
        self.log("Атака отправителя: подписан один текст, отправлен другой")
        self.on_send_packet()

    def attack_tamper_cert(self):
        """Отправитель сам «расширяет» себе полномочия и срок в сертификате и отправляет его."""
        if self.my_cert is None:
            messagebox.showwarning("Атака", "Сначала зарегистрируйтесь в УЦ.", parent=self)
            return
        fake = ca.Certificate(self.my_cert.fields, self.my_cert.signature)
        fake.fields[ca.F_ROLE] = "неограниченные полномочия"
        fake.fields[ca.F_TO] = "2099-12-31 23:59:59"
        if self.send("CERT", fake.to_text()):
            journal.log(self.name + " -> " + self.partner_name, "АТАКА: поменяли в своем сертификате полномочия и срок "
                "(до 2099), подпись УЦ оставили старую, отправили")
            self.log("Атака: в свой сертификат вписаны «неограниченные полномочия» до 2099 года, "
                     "подпись УЦ оставлена старая — сертификат отправлен")

    def received_message(self):
        text = get_text(self.restored_text)
        if not text or (self.sender_keys or self.partner_keys) is None:
            messagebox.showwarning("Атака", "Сначала получите и расшифруйте сообщение.", parent=self)
            return None
        return text

    def attack_modify(self):
        """Получатель меняет расшифрованный текст и сам пересчитывает хеш (это может любой)."""
        text = self.received_message()
        if text:
            new = tamper(text)
            set_text(self.restored_text, new)
            self.recv_hash.set(elgamal.hash_hex(elgamal.hash_message(new)))
            self.log("Атака получателя: текст изменён, хеш пересчитан")
            journal.log(self.name, "АТАКА: поменяли полученный текст на \"" + new + "\" и пересчитали хеш")
            self.check_signature(new, [f"АТАКА: текст заменён на «{new}»"])

    def attack_forge(self):
        """Получатель сочиняет письмо «от собеседника» и подписывает его, не зная его x_sign."""
        text = self.received_message()
        if text:
            new = tamper(text)
            partner = self.sender_keys or self.partner_keys
            guess_x = primes.random_range(2, partner.p - 2)          # настоящий x_sign он не знает
            fake = elgamal.Keys(partner.p, None, partner.g, None, None, x_sign=guess_x)
            H, (r, s) = elgamal.sign(new, fake)
            set_text(self.restored_text, new)
            self.recv_hash.set(elgamal.hash_hex(H))
            self.recv_r.set(str(r))
            self.recv_s.set(str(s))
            self.log("Атака получателя: подделана подпись собеседника")
            journal.log(self.name, "АТАКА: написали \"" + new + "\" и подписали случайным x' = " + cut(guess_x)
                + " (настоящий x_sign собеседника не знаем)")
            self.check_signature(new, [f"АТАКА: «{new}» подписано угаданным x' = {primes.short(guess_x)}"])

    def close(self):
        self._closing = True
        self.auto_listen_port = None
        self.conn.close()
        close_window(self)


# ===========================================================================
# Окно «Ключи»
# ===========================================================================

class KeysWindow(tk.Toplevel):
    MY_FIELDS = [("p", "p"), ("g", "g"), ("y_sign", "y_sign — открытый"), ("x_sign", "x_sign — закрытый"),
                 ("y_enc", "y_enc — открытый"), ("x_enc", "x_enc — закрытый")]
    CA_FIELDS = [("p", "p"), ("g", "g"), ("y_sign", "y — открытый K_Y1")]
    ROOT_FIELDS = [("p", "p"), ("g", "g"), ("y_sign", "y — открытый K_Root")]
    PARTNER_FIELDS = [("p", "p"), ("g", "g"), ("y_sign", "y_sign — открытый"), ("y_enc", "y_enc — открытый")]

    def __init__(self, peer):
        super().__init__(peer)
        self.peer = peer
        self.title(f"Ключи — {peer.name}")
        self.geometry("900x840")
        self.groups = [self.build_group(fields) for fields in
                       (self.MY_FIELDS, self.CA_FIELDS, self.ROOT_FIELDS, self.PARTNER_FIELDS)]
        ttk.Label(self, text="Как получены мои ключи (регистрация в УЦ)").pack(anchor="w", padx=8)
        self.trace = text_box(self, 9, readonly=True, mono=True)
        self.trace.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.refresh()

    def build_group(self, fields):
        frame = ttk.LabelFrame(self, padding=6)
        frame.pack(fill="x", padx=8, pady=4)
        frame.columnconfigure(0, minsize=160)
        frame.columnconfigure(1, weight=1)
        variables = {key: field(frame, row, label, readonly=True) for row, (key, label) in enumerate(fields)}
        return frame, variables

    def refresh(self):
        peer = self.peer
        ca_key = peer.my_cert.ca_key() if peer.my_cert else None
        root_key = peer.my_root_cert.ca_key() if peer.my_root_cert else None
        partner = peer.partner_cert.owner if peer.partner_cert else "собеседника"
        root_name = peer.my_root_cert.owner if peer.my_root_cert else "нет (не в иерархии)"
        titles = ["Мои — выданы УЦ при регистрации",
                  "Открытый ключ моего УЦ (из моего сертификата)",
                  f"Открытый ключ Корневого УЦ (якорь доверия: {root_name})",
                  f"Открытые ключи «{partner}» — из его сертификата"]
        for (frame, fields), keys, title in zip(self.groups, (peer.my_keys, ca_key, root_key, peer.partner_keys), titles):
            frame.configure(text=f"{title}: p — {keys.p.bit_length()} бит" if keys else title)
            for key, var in fields.items():
                var.set(str(getattr(keys, key)) if keys else "")
        set_text(self.trace, "\n".join(peer.registration_log) or "Ещё не зарегистрирован в УЦ.")


# ===========================================================================
# Окно «Атаки»
# ===========================================================================

class AttackWindow(tk.Toplevel):
    def __init__(self, peer):
        super().__init__(peer)
        self.title(f"Атаки — {peer.name}")
        self.resizable(False, False)
        groups = [
            ("Я отправитель (атакую получателя)", [
                ("Подписать чужим ключом и отправить", peer.attack_foreign_key,
                 "цель — потом сказать «подпись не моя»"),
                ("Подписать одно, отправить другое", peer.attack_sign_other,
                 "цель — потом сказать «я подписывал другое»"),
                ("Расширить себе полномочия в сертификате", peer.attack_tamper_cert,
                 "меняю поля сертификата, подпись УЦ — старая"),
            ]),
            ("Я получатель (атакую отправителя)", [
                ("Изменить полученный текст", peer.attack_modify,
                 "цель — выдать изменённый текст за присланный"),
                ("Подделать подпись собеседника", peer.attack_forge,
                 "цель — сочинить письмо от его имени"),
            ]),
        ]
        for title, buttons in groups:
            frame = ttk.LabelFrame(self, text=title, padding=8)
            frame.pack(fill="x", padx=8, pady=4)
            for row, (text, command, goal) in enumerate(buttons):
                ttk.Button(frame, text=text, width=40, command=command).grid(row=row, column=0, pady=2, sticky="w")
                ttk.Label(frame, text=goal, foreground=GREY).grid(row=row, column=1, padx=8, sticky="w")
        frame = ttk.LabelFrame(self, text="Посередине (Ева)", padding=8)
        frame.pack(fill="x", padx=8, pady=(4, 8))
        ttk.Label(frame, text="Режимы «Алиса — Ева — Боб» и «Иерархия + Ева» в окне запуска: "
                              "подмена текста, поддельный УЦ и поддельный дочерний УЦ").pack(anchor="w")


# ===========================================================================
# Окно «Ева» — злоумышленник посередине канала
# ===========================================================================

class EveWindow(tk.Toplevel):
    """Ева подключена и к Алисе, и к Бобу и пересылает всё между ними.
    Алиса и Боб думают, что связаны напрямую. Сообщения Ева может задержать и изменить."""

    main_window = True

    def __init__(self, master, bits=256):
        super().__init__(master)
        self.title("Ева — посередине")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.names = {"A": "Алиса", "B": "Боб"}
        self.certs = {"A": None, "B": None}  # сертификаты, подсмотренные при обмене
        self.waiting = {"A": [], "B": []}    # что ещё не доставлено (нет связи)
        self.held = []                       # перехваченные сообщения: (откуда, пакет)
        self.fake_ca = None                  # «свой» УЦ Евы — для поддельных сертификатов
        self.fake_root_ca = None             # «поддельный Корневой УЦ» Евы — для поддельного дочернего УЦ
        self.attached_sub_cert_text = None   # приложенный поддельный сертификат дочернего УЦ
        self.auto_listen = {}                # {side: port} для авто-перезапуска прослушивания
        self._closing = False
        self.events = queue.Queue()
        self.links = {side: Connection(
            on_message=lambda kind, text, side=side: self.events.put(("message", side, kind, text)),
            on_status=lambda text, side=side: self.events.put(("status", side, text)))
            for side in ("A", "B")}

        top = ttk.Frame(self, padding=(8, 8, 8, 0))
        top.pack(fill="x")
        self.intercept = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="Перехватывать сообщения", variable=self.intercept).pack(side="left")
        self.queue_label = ttk.Label(top, foreground=GREY)
        self.queue_label.pack(side="right")

        box = ttk.LabelFrame(self, text="Перехвачено", padding=6)
        self.box = box
        box.pack(fill="both", expand=True, padx=8, pady=4)
        box.columnconfigure(1, weight=1)
        box.rowconfigure(1, weight=1)
        ttk.Label(box, text="Сертификат отправителя (можно править)").grid(row=0, column=0, columnspan=2, sticky="w")
        self.cert_box = text_box(box, 5, mono=True)
        self.cert_box.grid(row=1, column=0, columnspan=2, sticky="nsew")
        ttk.Label(box, text="Зашифрованный текст (прочитать Ева не может)").grid(
            row=2, column=0, columnspan=2, sticky="w")
        self.encrypted = text_box(box, 2, mono=True)
        self.encrypted.grid(row=3, column=0, columnspan=2, sticky="ew")
        self.hash = field(box, 4, "Хеш")
        self.r = field(box, 5, "Подпись r")
        self.s = field(box, 6, "Подпись s")
        self.own_text = field(box, 7, "Свой текст")
        self.own_text.set("Перевести 900 рублей на счёт 6666")
        buttons = ttk.Frame(box)
        buttons.grid(row=8, column=0, columnspan=2, sticky="ew", pady=(4, 0))
        ttk.Button(buttons, text="Подставить свой текст", command=self.on_substitute).pack(side="left")
        ttk.Button(buttons, text="Поддельный УЦ + своя подпись",
                   command=self.on_fake_cert).pack(side="left", padx=4)
        ttk.Button(buttons, text="Поддельный дочерний УЦ + своя подпись",
                   command=self.on_fake_sub_ca).pack(side="left", padx=4)
        ttk.Button(buttons, text="Переслать", command=self.on_forward).pack(side="right")

        self.log_box = ScrolledText(self, height=6, state="disabled")
        self.log_box.pack(fill="both", padx=8, pady=(0, 8))
        self.show_held()
        self.after(100, self.poll_events)

        def create():        # «свои» поддельные УЦ Евы: настоящий по устройству, но им никто не доверяет
            fake_root = ca.CertificationAuthority("Корневой УЦ", bits, *validity(3650))
            fake_sub = ca.CertificationAuthority("УЦ Евы", bits, *validity(3650), role="sub")
            self.events.put(("fake_ca", fake_sub, fake_root))

        threading.Thread(target=create, daemon=True).start()

    # ---------------------------------------------------- соединения

    def connect_left(self, host, port):
        """Подключиться к тому, кто ждёт (Алиса)."""
        self.links["A"].connect(host, port)

    def listen_left(self, port):
        """Ждать подключения слева (Алиса). Возвращает порт."""
        p = self.links["A"].listen(port)
        self.auto_listen["A"] = p
        return p

    def connect_right(self, host, port):
        """Подключиться справа (например, к Карлу)."""
        self.links["B"].connect(host, port)

    def listen_right(self, port):
        """Ждать второго (Боба). Возвращает порт."""
        p = self.links["B"].listen(port)
        self.auto_listen["B"] = p
        return p

    def log(self, message):
        append_text(self.log_box, time.strftime("%H:%M:%S  ") + message + "\n")

    def poll_events(self):
        while not self.events.empty():
            event = self.events.get()
            if event[0] == "status":
                side = event[1]
                if self.links[side].sock is not None:
                    self.deliver(side)        # связь появилась — доставляем накопленное
                elif side in self.auto_listen and not self._closing:
                    self.after(200, lambda s=side: self._relisten(s))
            elif event[0] == "fake_ca":
                self.fake_ca, self.fake_root_ca = event[1], event[2]
                self.log("Ева создала свой поддельный УЦ и поддельный «Корневой УЦ» — для подделки сертификатов")
                journal.log("Ева", "сделали свой поддельный УЦ и поддельный «Корневой УЦ»")
            else:
                self.on_message(*event[1:])
        if self.winfo_exists():
            self.after(100, self.poll_events)

    def _relisten(self, side):
        if self._closing or self.links[side].sock is not None or side not in self.auto_listen:
            return
        try:
            self.links[side].listen(self.auto_listen[side])
        except OSError:
            self.after(400, lambda s=side: self._relisten(s))

    def other(self, side):
        return "B" if side == "A" else "A"

    def deliver(self, to, kind=None, text=None):
        """Отправить стороне to (или подождать, пока она подключится)."""
        if kind is not None:
            self.waiting[to].append((kind, text))
        try:
            while self.waiting[to] and self.links[to].sock is not None:
                self.links[to].send(*self.waiting[to][0])
                self.waiting[to].pop(0)
        except OSError:
            self.log(f"{self.names[to]}: связь потеряна")

    def on_message(self, side, kind, text):
        to = self.other(side)
        route = f"{self.names[side]} → {self.names[to]}"
        if kind == "HELLO":
            self.names[side] = text
        if kind == "CERT":
            try:
                self.certs[side] = ca.Certificate.from_text(text)    # сертификаты открыты — их видят все
            except ValueError:
                pass
        if kind == "MSG" and self.intercept.get():
            self.held.append((side, text))
            self.log(f"{route}: сообщение перехвачено")
            journal.log("Ева", "перехватили сообщение " + self.names[side] + " -> " + self.names[to]
                + " (прочитать не можем, оно зашифровано)")
            if len(self.held) == 1:
                self.show_held()
            self.update_queue()
            return
        self.deliver(to, kind, text)
        self.log(f"{route}: {kind} пропущено без изменений")
        if kind != "HELLO":
            journal.log("Ева", "пропустили " + kind + " " + self.names[side] + " -> " + self.names[to] + " без изменений")

    def close(self):
        self._closing = True
        self.auto_listen.clear()
        for link in self.links.values():
            link.close()
        close_window(self)

    # ---------------------------------------------------- перехват

    def update_queue(self):
        self.queue_label.configure(text=f"в очереди: {len(self.held)}" if self.held else "")

    def show_held(self):
        self.attached_sub_cert_text = None
        if not self.held:
            self.box.configure(text="Перехвачено: пока ничего")
            for box in (self.cert_box, self.encrypted):
                set_text(box, "")
            for var in (self.hash, self.r, self.s):
                var.set("")
            return
        side, message = self.held[0]
        try:
            _, cert_text, packet, _, sub_text = ca.unpack_message_full(message)
            encrypted, hash_text, (r, s) = elgamal.packet_from_text(packet)
            self.attached_sub_cert_text = sub_text
        except ValueError as e:
            self.log(f"Перехваченный пакет не разобран: {e}")
            cert_text, encrypted, hash_text, r, s = "", message, "", "", ""
        self.box.configure(text=f"Перехвачено: {self.names[side]} → {self.names[self.other(side)]}")
        set_text(self.cert_box, cert_text)
        set_text(self.encrypted, encrypted)
        self.hash.set(hash_text)
        self.r.set(str(r))
        self.s.set(str(s))

    def receiver(self):
        to = self.other(self.held[0][0])
        cert = self.certs[to]
        if cert is None:
            messagebox.showwarning("Ева", f"Ева ещё не видела сертификата {self.names[to]} — "
                                          "не знает его открытого ключа.", parent=self)
        return cert

    def on_substitute(self):
        """Ева зашифровывает СВОЙ текст открытым ключом получателя (из его сертификата) и считает хеш.
        Подпись и сертификат она оставляет чужие."""
        if not self.held or self.receiver() is None:
            return
        receiver = self.receiver()
        text = self.own_text.get()
        blocks = elgamal.encrypt(text, receiver.subject_keys())
        set_text(self.encrypted, elgamal.blocks_to_text(blocks))
        self.hash.set(elgamal.hash_hex(elgamal.hash_message(text)))
        self.log(f"Подставлен свой текст «{text}» (зашифрован ключом {receiver.owner}, хеш пересчитан)")
        journal.log("Ева", "АТАКА: подставили свой текст \"" + text + "\", зашифровали ключом " + receiver.owner
            + ", хеш пересчитали, подпись оставили старую")

    def on_fake_cert(self):
        """Ева выпускает себе сертификат на имя отправителя от «своего» УЦ с тем же названием,
        подписывает свой текст своим ключом. Подпись сходится с ключом из сертификата,
        но сам сертификат подписан не настоящим УЦ."""
        if not self.held or self.receiver() is None:
            return
        if self.fake_ca is None:
            messagebox.showinfo("Ева", "УЦ Евы ещё создаётся, повторите через секунду.", parent=self)
            return
        receiver = self.receiver()
        try:
            original, _, _ = ca.unpack_message(self.held[0][1])
            owner, issuer = original.owner, original.issuer
        except ValueError:
            owner, issuer = self.names[self.held[0][0]], "УЦ-1"
        fake = self.fake_ca
        fake.name = issuer                               # выдаёт себя за настоящий УЦ
        p, g = fake.keys.p, fake.keys.g
        x_sign, x_enc = primes.random_range(2, p - 2), primes.random_range(2, p - 2)
        eve = elgamal.Keys(p, None, g, primes.mod_pow(g, x_sign, p), primes.mod_pow(g, x_enc, p), x_sign, x_enc)
        cert = fake.issue(ca.KIND_CLIENT, owner, DEFAULT_ROLE, eve, *validity(365))
        text = self.own_text.get()
        H, (r, s) = elgamal.sign(text, eve)
        blocks = elgamal.encrypt(text, receiver.subject_keys())
        self.attached_sub_cert_text = None
        set_text(self.cert_box, cert.to_text())
        set_text(self.encrypted, elgamal.blocks_to_text(blocks))
        self.hash.set(elgamal.hash_hex(H))
        self.r.set(str(r))
        self.s.set(str(s))
        self.log(f"Поддельный сертификат «{owner}» от «{issuer}» (на самом деле УЦ Евы) + свой текст "
                 "с подписью своим ключом")
        journal.log("Ева", "АТАКА: назвали свой УЦ \"" + issuer + "\" и выписали сертификат на \"" + owner
            + "\" со своим ключом y_sign = " + cut(eve.y_sign))
        journal.log("Ева", "подписали свой текст \"" + text + "\" своим ключом, зашифровали ключом " + receiver.owner)

    def on_fake_sub_ca(self):
        """Атака «поддельный дочерний УЦ»: Ева создаёт поддельный дочерний УЦ с именем настоящего,
        подписывает его своим поддельным «Корневым УЦ», выпускает себе клиентский сертификат и
        прикладывает к сообщению поддельный сертификат дочернего УЦ."""
        if not self.held or self.receiver() is None:
            return
        if self.fake_ca is None or self.fake_root_ca is None:
            messagebox.showinfo("Ева", "Поддельные УЦ Евы ещё создаются, повторите через секунду.", parent=self)
            return
        receiver = self.receiver()
        try:
            original, _, _ = ca.unpack_message(self.held[0][1])
            owner, issuer = original.owner, original.issuer
        except ValueError:
            owner, issuer = self.names[self.held[0][0]], "Дочерний УЦ-1"
        fake_sub = self.fake_ca
        fake_root = self.fake_root_ca
        fake_sub.name = issuer
        fake_root.name = "Корневой УЦ"
        # Поддельный «Корневой УЦ» подписывает поддельный «Дочерний УЦ»
        sub_self = fake_sub.issue(ca.KIND_ROOT, issuer, "дочерний УЦ", fake_sub.public_key(), *validity(3650))
        fake_sub_cert = fake_root.certify_sub_ca(sub_self, *validity(365))
        p, g = fake_sub.keys.p, fake_sub.keys.g
        x_sign, x_enc = primes.random_range(2, p - 2), primes.random_range(2, p - 2)
        eve = elgamal.Keys(p, None, g, primes.mod_pow(g, x_sign, p), primes.mod_pow(g, x_enc, p), x_sign, x_enc)
        cert = fake_sub.issue(ca.KIND_CLIENT, owner, DEFAULT_ROLE, eve, *validity(365))
        text = self.own_text.get()
        H, (r, s) = elgamal.sign(text, eve)
        blocks = elgamal.encrypt(text, receiver.subject_keys())
        self.attached_sub_cert_text = fake_sub_cert.to_text()
        set_text(self.cert_box, cert.to_text())
        set_text(self.encrypted, elgamal.blocks_to_text(blocks))
        self.hash.set(elgamal.hash_hex(H))
        self.r.set(str(r))
        self.s.set(str(s))
        self.log(f"АТАКА (поддельный дочерний УЦ): поддельный «Корневой УЦ» → поддельный «{issuer}» → «{owner}» "
                 "+ свой текст с подписью своим ключом")
        journal.log("Ева", f"АТАКА: поддельный «Корневой УЦ» подписал поддельный дочерний УЦ «{issuer}», "
                           f"а тот выписал сертификат на «{owner}» (y_sign = {cut(eve.y_sign)})")
        journal.log("Ева", f"подписали текст \"{text}\" своим ключом, приложили поддельный сертификат дочернего УЦ")

    def on_forward(self):
        if not self.held:
            return
        side, original = self.held[0]
        try:
            signature = (int(self.r.get()), int(self.s.get()))
        except ValueError:
            messagebox.showerror("Ева", "r и s должны быть целыми числами.", parent=self)
            return
        packet = elgamal.packet_to_text(get_text(self.encrypted).strip(), self.hash.get().strip(), signature)
        message = ca.pack_message(get_text(self.cert_box).strip(), packet, self.attached_sub_cert_text)
        self.held.pop(0)
        to = self.other(side)
        self.deliver(to, "MSG", message)
        changed = "ИЗМЕНЁННЫМ" if message != original else "без изменений"
        self.log(f"{self.names[side]} → {self.names[to]}: сообщение переслано {changed}")
        journal.log("Ева", "переслали сообщение " + self.names[side] + " -> " + self.names[to]
            + (" с изменениями" if message != original else " без изменений"))
        self.show_held()
        self.update_queue()
