"""
Окно удостоверяющего центра (УЦ).

УЦ — сервер: клиенты (окна Алисы, Боба) и другие УЦ подключаются к нему по TCP
и присылают запросы:
  INFO      — выдать сертификат УЦ (в нём открытый ключ K_Y);
  REGISTER  — зарегистрировать клиента (ответ: сертификат + зашифрованные закрытые ключи);
  TRUST     — «доверяешь ли ты УЦ с таким ключом?» (ответ: кросс-сертификат или NONE);
  CROSS     — другой УЦ просит выпустить для него кросс-сертификат.

Запрос приходит в фоновом потоке сервера, а обрабатывается в главном потоке окна
(через очередь) — так всё, что делает УЦ, сразу видно в его журналах.
"""

import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

import ca
import journal
from journal import cut
import primes                                              # из ПР5
from ca_net import RequestServer, request
from client_window import append_text, close_window, net_record, validity
from gui import GREY, field, set_text, text_box          # из ПР5
from net import my_ip                                    # из ПР5

class CAWindow(tk.Toplevel):
    main_window = True          # закрытие последнего такого окна завершает программу

    def __init__(self, master, name, bits=256, days=365):
        super().__init__(master)
        self.name = name
        self.ca = None
        self.port = None
        self.ip = my_ip()
        self.events = queue.Queue()
        self.server = RequestServer(self.handle_request)
        self.title(f"{name} — удостоверяющий центр")
        self.protocol("WM_DELETE_WINDOW", self.close)

        self.build_top(days)
        self.build_keys()
        self.build_trust()
        self.build_tabs()
        self.after(100, self.poll_events)

        def create():                 # генерация ключей — в фоне, окно не зависает
            log = [f"Генератор случайных чисел: {primes.seed_info}", ""] if primes.seed_info else []
            start = time.time()
            authority = ca.CertificationAuthority(name, bits, *validity(3650), log)
            self.events.put(("created", authority, log, time.time() - start))

        threading.Thread(target=create, daemon=True).start()

    # ------------------------------------------------------------------ вид

    def build_top(self, days):
        bar = ttk.Frame(self, padding=(8, 8, 8, 0))
        bar.pack(fill="x")
        self.address_label = ttk.Label(bar, text="сервер не запущен", font=("TkDefaultFont", 10, "bold"))
        self.address_label.pack(side="left")
        self.status = ttk.Label(bar, text="● создаём ключи УЦ…", foreground="orange")
        self.status.pack(side="left", padx=12)
        self.days = tk.StringVar(value=str(days))
        ttk.Spinbox(bar, from_=0, to=3650, width=5, textvariable=self.days).pack(side="right")
        ttk.Label(bar, text="Срок сертификата, дней (0 — истёк)").pack(side="right", padx=4)

    def build_keys(self):
        frame = ttk.LabelFrame(self, text="Ключи УЦ:  I → (k_Y, K_Y)", padding=6)
        frame.pack(fill="x", padx=8, pady=4)
        frame.columnconfigure(1, weight=1)
        self.key_vars = {}
        rows = [("p", "p (простое, 2q + 1)"), ("g", "g (первообразный корень)"),
                ("y", "y = g^x mod p — K_Y открытый"), ("x", "x — k_Y ЗАКРЫТЫЙ (только у УЦ)")]
        for row, (key, label) in enumerate(rows):
            self.key_vars[key] = field(frame, row, label, readonly=True)

    def build_trust(self):
        frame = ttk.LabelFrame(self, text="Доверие к другим УЦ (кросс-сертификация)", padding=6)
        frame.pack(fill="x", padx=8, pady=4)
        ttk.Label(frame, text="Адрес другого УЦ").pack(side="left")
        self.other_address = tk.StringVar(value="127.0.0.1:6001")
        ttk.Entry(frame, textvariable=self.other_address, width=22).pack(side="left", padx=4)
        ttk.Button(frame, text="Кросс-сертифицировать (взаимно)", command=self.on_cross).pack(side="left")
        self.trust_label = ttk.Label(frame, text="доверяем: только себе", foreground=GREY)
        self.trust_label.pack(side="left", padx=10)

    def build_tabs(self):
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        self.tabs = tabs

        registry = ttk.Frame(tabs, padding=4)
        tabs.add(registry, text="Реестр выданных сертификатов")
        columns = ("kind", "owner", "role", "to", "key")
        self.table = ttk.Treeview(registry, columns=columns, height=5)
        for column, title, width in (("#0", "№", 40), ("kind", "Тип", 190), ("owner", "Владелец", 100),
                                     ("role", "Полномочия", 190), ("to", "Действует до", 140),
                                     ("key", "Открытый ключ y_sign", 160)):
            self.table.heading(column, text=title)
            self.table.column(column, width=width, stretch=column in ("role", "key"))
        self.table.pack(fill="x")
        self.table.bind("<<TreeviewSelect>>", self.on_select)
        ttk.Label(registry, text="Выбранный сертификат (как он хранится и пересылается)",
                  foreground=GREY).pack(anchor="w", pady=(4, 0))
        self.cert_text = text_box(registry, 8, readonly=True, mono=True)
        self.cert_text.pack(fill="both", expand=True)

        self.operations = text_box(tabs, 10, readonly=True, mono=True)
        tabs.add(self.operations.frame, text="Журнал операций УЦ")
        self.network = text_box(tabs, 10, readonly=True, mono=True)
        tabs.add(self.network.frame, text="Сетевой журнал (запросы и ответы)")
        self.creation = text_box(tabs, 10, readonly=True, mono=True)
        tabs.add(self.creation.frame, text="Создание УЦ")
        tabs.select(self.creation.frame)

    def log(self, text):
        stamp = time.strftime("%H:%M:%S")
        append_text(self.operations, f"[{stamp}] {text}\n")

    def log_lines(self, lines):
        append_text(self.operations, "\n".join(lines) + "\n\n")

    # ------------------------------------------------------------------ сервер

    def start(self, port):
        """Запустить сервер УЦ. Возвращает порт (0 — выбрать свободный)."""
        self.port = self.server.listen(port)
        self.address_label.configure(text=f"{self.name}:  {self.ip}:{self.port}")
        self.title(f"{self.name} — удостоверяющий центр, порт {self.port}")
        return self.port

    def handle_request(self, kind, text, address):
        """Фоновый поток сервера: передаём запрос окну и ждём ответа."""
        reply = queue.Queue(maxsize=1)
        self.events.put(("request", kind, text, address, reply))
        try:
            return reply.get(timeout=120)
        except queue.Empty:
            return "ERR", "УЦ не ответил"

    def poll_events(self):
        while not self.events.empty():
            event = self.events.get()
            handler = getattr(self, "on_" + event[0])
            handler(*event[1:])
        if self.winfo_exists():
            self.after(100, self.poll_events)

    def on_created(self, authority, log, seconds):
        self.ca = authority
        self.status.configure(text=f"● работает ({authority.keys.p.bit_length()} бит, ключи за {seconds:.2f} с)",
                              foreground="green")
        for key, value in (("p", authority.keys.p), ("g", authority.keys.g),
                           ("y", authority.keys.y_sign), ("x", authority.keys.x_sign)):
            self.key_vars[key].set(str(value))
        set_text(self.creation, "\n".join(log))
        self.log(f"УЦ «{self.name}» создан, выпущен самоподписанный сертификат №1")
        k = authority.keys
        journal.log(self.name, "УЦ создан, p = " + cut(k.p) + ", g = " + cut(k.g) + ", y = " + cut(k.y_sign))
        journal.log(self.name, "закрытый ключ УЦ x = " + cut(k.x_sign) + " (его никому не отправляем)")
        journal.log(self.name, "выпустили самоподписанный сертификат №1")
        self.refresh_registry()

    def on_request(self, kind, text, address, reply):
        append_text(self.network, net_record("←", address, kind, text))
        try:
            answer = self.process(kind, text, address)
        except (ValueError, KeyError) as e:
            answer = ("ERR", str(e))
            self.log(f"Запрос {kind} от {address} отклонён: {e}")
        append_text(self.network, net_record("→", address, *answer))
        reply.put(answer)

    def process(self, kind, text, address):
        if self.ca is None:
            return "ERR", "УЦ ещё создаёт ключи — повторите через секунду"
        if kind == "INFO":
            self.log(f"{address} запросил сертификат УЦ (открытый ключ K_Y) — выдан")
            return "CA", self.ca.certificate.to_text()
        if kind == "REGISTER":
            owner, role, transport = ca.parse_registration_request(text)
            log = []
            cert, blocks = self.ca.register(owner, role, transport, *self.client_validity(), log)
            self.log(f"Запрос на регистрацию от {address}: «{owner}», полномочия «{role}»")
            keys = cert.subject_keys()
            journal.log(self.name, "пришел REGISTER от " + owner + ", T = " + cut(transport))
            journal.log(self.name, "сгенерировали ключи для " + owner + ": y_sign = " + cut(keys.y_sign)
                + ", y_enc = " + cut(keys.y_enc))
            journal.log(self.name, "сделали сертификат №" + cert.serial + " для " + owner + " и подписали своим x: r = "
                + cut(cert.signature[1]) + ", s = " + cut(cert.signature[2]))
            journal.log(self.name, "отправили " + owner + " сертификат и закрытые ключи (зашифрованы через T, блоков: "
                + str(len(blocks)) + ")")
            self.log_lines(log)
            self.refresh_registry(select=cert)
            self.tabs.select(self.operations.frame)
            return "CERT", ca.registration_reply(cert, blocks)
        if kind == "TRUST":
            key = ca.key_from_text(text)
            cross = self.ca.find_cross(key)
            if ca.same_key(key, self.ca.public_key()):
                self.log(f"{address} спрашивает о ключе УЦ y = {primes.short(key.y_sign)}: это наш собственный ключ")
                return "NONE", "это ключ нашего УЦ"
            if cross is None:
                self.log(f"{address} спрашивает: доверяем ли УЦ с ключом y = {primes.short(key.y_sign)}? "
                         "→ НЕТ (кросс-сертификата нет)")
                return "NONE", "кросс-сертификата на этот ключ нет"
            self.log(f"{address} спрашивает: доверяем ли УЦ с ключом y = {primes.short(key.y_sign)}? "
                     f"→ ДА, выдан кросс-сертификат {cross.describe()}")
            return "CROSS", cross.to_text()
        if kind == "CROSS":
            other = ca.Certificate.from_text(text)
            log = []
            cross = self.ca.cross_certify(other, *validity(3650), log)
            self.log(f"УЦ «{other.owner}» ({address}) просит кросс-сертификат")
            journal.log(self.name, other.owner + " просит кросс-сертификат, проверили его сертификат его же ключом: V = 0")
            journal.log(self.name, "выпустили кросс-сертификат №" + cross.serial + " для " + other.owner
                + " (y = " + cut(other.ca_key().y_sign) + "), подписали своим x")
            self.log_lines(log)
            self.refresh_registry(select=cross)
            return "CROSS", cross.to_text()
        return "ERR", f"неизвестный запрос {kind}"

    def client_validity(self):
        try:
            days = max(0, int(self.days.get()))
        except ValueError:
            days = 365
        return validity(days)

    # ------------------------------------------------------------------ реестр

    def refresh_registry(self, select=None):
        self.table.delete(*self.table.get_children())
        for index, cert in enumerate(self.ca.issued):
            self.table.insert("", "end", iid=str(index), text=cert.serial,
                              values=(cert.kind, cert.owner, cert.get(ca.F_ROLE), cert.get(ca.F_TO),
                                      primes.short(cert.get(ca.F_Y_SIGN))))
        chosen = self.ca.issued.index(select) if select in self.ca.issued else 0
        self.table.selection_set(str(chosen))
        self.table.see(str(chosen))
        trusted = [cert.owner for cert in self.ca.cross]
        self.trust_label.configure(text="доверяем: себе" + "".join(f", «{n}»" for n in trusted),
                                   foreground="green" if trusted else GREY)

    def on_select(self, _event=None):
        selection = self.table.selection()
        if selection and self.ca is not None:
            set_text(self.cert_text, self.ca.issued[int(selection[0])].to_text())

    # ------------------------------------------------------------------ кросс-сертификация

    def on_cross(self):
        if self.ca is None:
            messagebox.showwarning("УЦ", "Ключи УЦ ещё создаются.", parent=self)
            return
        host, _, port = self.other_address.get().strip().rpartition(":")
        try:
            port = int(port)
        except ValueError:
            messagebox.showerror("Адрес", "Адрес другого УЦ: хост:порт", parent=self)
            return
        my_cert = self.ca.certificate.to_text()

        def work():        # сеть — в фоне (другой УЦ может быть в этой же программе)
            try:
                self.events.put(("net", "→", f"{host}:{port}", "INFO", ""))
                kind, text = request(host, port, "INFO", "")
                self.events.put(("net", "←", f"{host}:{port}", kind, text))
                if kind != "CA":
                    raise ValueError(text)
                self.events.put(("cross_info", ca.Certificate.from_text(text)))
                self.events.put(("net", "→", f"{host}:{port}", "CROSS", my_cert))
                kind, text = request(host, port, "CROSS", my_cert)
                self.events.put(("net", "←", f"{host}:{port}", kind, text))
                if kind != "CROSS":
                    raise ValueError(text)
                self.events.put(("cross_done", ca.Certificate.from_text(text)))
            except (OSError, ValueError) as e:
                self.events.put(("cross_failed", str(e)))

        threading.Thread(target=work, daemon=True).start()

    def on_net(self, direction, address, kind, text):
        append_text(self.network, net_record(direction, address, kind, text))

    def on_cross_info(self, other):
        log = []
        try:
            cross = self.ca.cross_certify(other, *validity(3650), log)
        except ValueError as e:
            self.log(f"Кросс-сертификация отклонена: {e}")
            journal.log(self.name, "кросс-сертификация не прошла: " + str(e))
            self.log_lines(log)
            return
        self.log(f"Получен сертификат УЦ «{other.owner}» — выпускаем для него кросс-сертификат")
        journal.log(self.name, "получили сертификат " + other.owner + " (INFO), проверили его же ключом: V = 0")
        journal.log(self.name, "выпустили кросс-сертификат №" + cross.serial + " для " + other.owner
            + " (y = " + cut(other.ca_key().y_sign) + "), подписали своим x")
        journal.log(self.name + " -> " + other.owner, "CROSS, отправили свой сертификат, просим кросс-сертификат в ответ")
        self.log_lines(log)
        self.refresh_registry(select=cross)
        self.tabs.select(self.operations.frame)

    def on_cross_done(self, theirs):
        self.log(f"УЦ «{theirs.issuer}» в ответ выпустил кросс-сертификат на наш ключ: {theirs.describe()}")
        self.log_lines(["   " + line for line in theirs.to_text().splitlines()])
        self.log("Взаимное доверие установлено: клиенты обоих УЦ могут проверять сертификаты друг друга.")
        journal.log(self.name, theirs.issuer + " тоже выпустил кросс-сертификат на нас, теперь доверяем друг другу")

    def on_cross_failed(self, error):
        self.log(f"Кросс-сертификация не удалась: {error}")
        journal.log(self.name, "кросс-сертификация не удалась: " + error)
        messagebox.showerror("Кросс-сертификация", error, parent=self)

    def close(self):
        self.server.close()
        close_window(self)
