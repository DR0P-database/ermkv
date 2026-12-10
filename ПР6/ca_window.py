"""
Окна удостоверяющих центров (УЦ):
  CAPanel           — панель одного УЦ (сервер + ключи + реестр + журналы + иерархия/кросс);
  CAWindow          — отдельное окно одного УЦ (для --one-ca, --two-ca, --ca, --sub-ca);
  HierarchyCAWindow — одно окно с 3 вкладками: Корневой УЦ + Дочерний УЦ-1 + Дочерний УЦ-2
                      (три независимых TCP-сервера на разных портах — можно подключаться
                      и локально, и с других физических компьютеров).

Запросы сервера УЦ:
  INFO        — выдать действующий сертификат УЦ (KIND_ROOT или KIND_SUB_CA);
  SELF_CERT   — выдать исходный самоподписанный сертификат (для сертификации у Корня);
  ROOT        — выдать сертификат Корневого УЦ (якорь доверия), если УЦ в иерархии;
  REGISTER    — зарегистрировать клиента (сертификат + зашифрованные закрытые ключи);
  TRUST       — «доверяешь ли ты УЦ с таким ключом?» (ответ: CROSS, CHAIN или NONE);
  CROSS       — взаимная кросс-сертификация между двумя УЦ;
  CERTIFY_SUB — дочерний УЦ просит Корневой УЦ подписать свой открытый ключ (KIND_SUB_CA);
  INSTALL_SUB — Корневой УЦ передаёт дочернему подписанный сертификат дочернего УЦ + корень;
  FIND_SUB    — дочерний УЦ спрашивает у Корневого сертификат другого дочернего УЦ.
"""

import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk

import ca
import gost_rng
import journal
from journal import cut
import primes                                              # из ПР5
from ca_net import RequestServer, request
from client_window import append_text, close_window, net_record, validity
from gui import GREY, field, set_text, text_box          # из ПР5
from net import my_ip                                    # из ПР5


def parse_host_port(text):
    host, _, port = text.strip().rpartition(":")
    if not host:
        raise ValueError("адрес УЦ: хост:порт")
    return host, int(port)


class CAPanel(ttk.Frame):
    """Полноценная панель одного удостоверяющего центра (может жить в CAWindow или во вкладке)."""

    def __init__(self, master, name, bits=256, days=365, role="root",
                 parent_address=None, sub_addresses=(), on_title_change=None):
        super().__init__(master)
        self.name = name
        self.role = role
        self.bits = bits
        self.ca = None
        self.port = None
        self.ip = my_ip()
        self.on_title_change = on_title_change
        self.parent_host_port = None
        if parent_address:
            try:
                self.parent_host_port = parse_host_port(parent_address)
            except ValueError:
                self.parent_host_port = None
        self.sub_addresses = list(sub_addresses)
        self.events = queue.Queue()
        self.server = RequestServer(self.handle_request)

        self.build_top(days)
        self.build_keys()
        if role == "sub":
            self.build_hierarchy_sub(parent_address or "127.0.0.1:6000")
        elif sub_addresses or role == "root_hierarchy":
            self.build_hierarchy_root()
        self.build_trust()
        self.build_tabs()
        self.after(100, self.poll_events)

        def create():                 # генерация ключей — в фоне, окно не зависает
            log = [*gost_rng.diagnostic_lines(bits), ""]
            start = time.time()
            ca_role = "sub" if role == "sub" else "root"
            authority = ca.CertificationAuthority(name, bits, *validity(3650), log, role=ca_role)
            self.events.put(("created", authority, log, time.time() - start))

        threading.Thread(target=create, daemon=True).start()

    def dialog_parent(self):
        return self.winfo_toplevel()

    # ------------------------------------------------------------------ вид

    def build_top(self, days):
        bar = ttk.Frame(self, padding=(8, 6, 8, 0))
        bar.pack(fill="x")
        self.address_label = ttk.Label(bar, text="сервер не запущен", font=("TkDefaultFont", 10, "bold"))
        self.address_label.pack(side="left")
        self.status = ttk.Label(bar, text="● создаём ключи УЦ…", foreground="orange")
        self.status.pack(side="left", padx=12)
        self.days = tk.StringVar(value=str(days))
        ttk.Spinbox(bar, from_=0, to=3650, width=5, textvariable=self.days).pack(side="right")
        ttk.Label(bar, text="Срок серт., дн. (0 — истёк)").pack(side="right", padx=4)

    def build_keys(self):
        frame = ttk.LabelFrame(self, text="Ключи УЦ:  I → (k_Y, K_Y)", padding=5)
        frame.pack(fill="x", padx=8, pady=3)
        frame.columnconfigure(1, weight=1)
        self.key_vars = {}
        rows = [("p", "p (простое, 2q + 1)"), ("g", "g (первообразный корень)"),
                ("y", "y = g^x mod p — K_Y открытый"), ("x", "x — k_Y ЗАКРЫТЫЙ (только у УЦ)")]
        for row, (key, label) in enumerate(rows):
            self.key_vars[key] = field(frame, row, label, readonly=True)

    def build_hierarchy_sub(self, default_parent):
        frame = ttk.LabelFrame(self, text="Иерархия: подчинение Корневому УЦ", padding=5)
        frame.pack(fill="x", padx=8, pady=3)
        ttk.Label(frame, text="Адрес Корневого УЦ").pack(side="left")
        self.parent_address = tk.StringVar(value=default_parent)
        ttk.Entry(frame, textvariable=self.parent_address, width=20).pack(side="left", padx=4)
        ttk.Button(frame, text="Сертифицироваться в Корневом УЦ",
                   command=self.on_certify_at_root).pack(side="left")
        self.hierarchy_label = ttk.Label(frame, text="не подписан Корневым УЦ (временный самоподписанный)",
                                         foreground="orange")
        self.hierarchy_label.pack(side="left", padx=10)

    def build_hierarchy_root(self):
        frame = ttk.LabelFrame(self, text="Иерархия: Корневой УЦ → дочерние УЦ", padding=5)
        frame.pack(fill="x", padx=8, pady=3)
        ttk.Button(frame, text="Сертифицировать оба дочерних УЦ",
                   command=self.on_certify_all_subs).pack(side="left")
        self.root_subs_label = ttk.Label(frame, text="подписано дочерних УЦ: 0", foreground=GREY)
        self.root_subs_label.pack(side="left", padx=10)

    def build_trust(self):
        frame = ttk.LabelFrame(self, text="Доверие к другим УЦ (кросс-сертификация — опционально)", padding=5)
        frame.pack(fill="x", padx=8, pady=3)
        ttk.Label(frame, text="Адрес другого УЦ").pack(side="left")
        self.other_address = tk.StringVar(value="127.0.0.1:6001")
        ttk.Entry(frame, textvariable=self.other_address, width=20).pack(side="left", padx=4)
        ttk.Button(frame, text="Кросс-сертифицировать (взаимно)", command=self.on_cross).pack(side="left")
        self.trust_label = ttk.Label(frame, text="доверяем: только себе", foreground=GREY)
        self.trust_label.pack(side="left", padx=10)

    def build_tabs(self):
        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=8, pady=(3, 6))
        self.tabs = tabs

        registry = ttk.Frame(tabs, padding=4)
        tabs.add(registry, text="Реестр сертификатов")
        columns = ("kind", "owner", "issuer", "role", "to", "key")
        self.table = ttk.Treeview(registry, columns=columns, height=5)
        for column, title, width in (("#0", "№", 36), ("kind", "Тип", 180), ("owner", "Владелец", 110),
                                     ("issuer", "Издатель", 110), ("role", "Полномочия", 160),
                                     ("to", "Действует до", 130), ("key", "Открытый ключ y_sign", 140)):
            self.table.heading(column, text=title)
            self.table.column(column, width=width, stretch=column in ("role", "key"))
        self.table.pack(fill="x")
        self.table.bind("<<TreeviewSelect>>", self.on_select)
        ttk.Label(registry, text="Выбранный сертификат (как он хранится и пересылается)",
                  foreground=GREY).pack(anchor="w", pady=(4, 0))
        self.cert_text = text_box(registry, 7, readonly=True, mono=True)
        self.cert_text.pack(fill="both", expand=True)

        self.operations = text_box(tabs, 8, readonly=True, mono=True)
        tabs.add(self.operations.frame, text="Журнал операций УЦ")
        self.network = text_box(tabs, 8, readonly=True, mono=True)
        tabs.add(self.network.frame, text="Сетевой журнал")
        self.creation = text_box(tabs, 8, readonly=True, mono=True)
        tabs.add(self.creation.frame, text="Создание УЦ")
        tabs.select(registry)

    def log(self, text):
        stamp = time.strftime("%H:%M:%S")
        append_text(self.operations, f"[{stamp}] {text}\n")

    def log_lines(self, lines):
        append_text(self.operations, "\n".join(lines) + "\n\n")

    # ------------------------------------------------------------------ сервер

    def start(self, port):
        """Запустить сервер УЦ. Возвращает фактический порт."""
        self.port = self.server.listen(port)
        self.address_label.configure(text=f"{self.name}  —  {self.ip}:{self.port}  (локально 127.0.0.1:{self.port})")
        if self.on_title_change:
            self.on_title_change(self)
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
        rng_tag = "ГОСТ-ГСЧ" if gost_rng.current_mode() == gost_rng.MODE_GOST else "ЛКГ"
        self.status.configure(
            text=f"● работает ({authority.keys.p.bit_length()} бит, {rng_tag}, {seconds:.2f} с)",
            foreground="green")
        for key, value in (("p", authority.keys.p), ("g", authority.keys.g),
                           ("y", authority.keys.y_sign), ("x", authority.keys.x_sign)):
            self.key_vars[key].set(str(value))
        set_text(self.creation, "\n".join(log))
        self.log(f"УЦ «{self.name}» создан ({gost_rng.mode_title()}), выпущен стартовый самоподписанный сертификат №1")
        k = authority.keys
        journal.log(self.name, f"УЦ создан ({rng_tag}), p = " + cut(k.p) + ", g = " + cut(k.g) + ", y = " + cut(k.y_sign))
        journal.log(self.name, "закрытый ключ УЦ x = " + cut(k.x_sign) + " (его никому не отправляем)")
        self.refresh_registry()

    def on_request(self, kind, text, address, reply):
        append_text(self.network, net_record("←", address, kind, text))
        try:
            answer = self.process(kind, text, address, reply)
        except (ValueError, KeyError) as e:
            answer = ("ERR", str(e))
            self.log(f"Запрос {kind} от {address} отклонён: {e}")
        if answer is None:
            return                  # отложенный ответ (фоновый запрос к Корневому УЦ)
        append_text(self.network, net_record("→", address, *answer))
        reply.put(answer)

    def on_deferred_reply(self, address, answer, reply, log_msg=None):
        if log_msg:
            self.log(log_msg)
        append_text(self.network, net_record("→", address, *answer))
        reply.put(answer)

    def process(self, kind, text, address, reply):
        if self.ca is None:
            return "ERR", "УЦ ещё создаёт ключи — повторите через секунду"
        if kind == "INFO":
            self.log(f"{address} запросил сертификат УЦ ({self.ca.certificate.kind}) — выдан")
            return "CA", self.ca.certificate.to_text()
        if kind == "SELF_CERT":
            return "CA", self.ca.self_signed.to_text()
        if kind == "ROOT":
            if self.ca.root_cert is not None:
                return "ROOT", self.ca.root_cert.to_text()
            return "NONE", "нет вышестоящего Корневого УЦ"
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
            return "CERT", ca.registration_reply(cert, blocks)
        if kind == "TRUST":
            key = ca.key_from_text(text)
            cross = self.ca.find_cross(key)
            if ca.same_key(key, self.ca.public_key()):
                self.log(f"{address} спрашивает о ключе УЦ y = {primes.short(key.y_sign)}: это наш собственный ключ")
                return "NONE", "это ключ нашего УЦ"
            if cross is not None:
                self.log(f"{address} спрашивает: доверяем ли УЦ с ключом y = {primes.short(key.y_sign)}? "
                         f"→ ДА, выдан кросс-сертификат {cross.describe()}")
                return "CROSS", cross.to_text()
            if self.ca.parent_cert is not None and self.ca.root_cert is not None and self.parent_host_port:
                rhost, rport = self.parent_host_port
                root_cert = self.ca.root_cert
                my_sub = self.ca.parent_cert
                my_name = self.name

                def ask_root():
                    try:
                        self.events.put(("net", "→", f"{rhost}:{rport}", "FIND_SUB", text))
                        rk, rtext = request(rhost, rport, "FIND_SUB", text)
                        self.events.put(("net", "←", f"{rhost}:{rport}", rk, rtext))
                        if rk == "SUB_CA":
                            their_sub = ca.Certificate.from_text(rtext)
                            chain_text = ca.pack_certs([root_cert, my_sub, their_sub])
                            journal.log(my_name + " -> " + root_cert.owner,
                                        f"FIND_SUB (y = {cut(key.y_sign)}) → подтверждён дочерний УЦ «{their_sub.owner}» №{their_sub.serial}")
                            self.events.put(("deferred_reply", address, ("CHAIN", chain_text), reply,
                                             f"Корневой УЦ подтвердил дочерний УЦ «{their_sub.owner}» ({their_sub.describe()}) → отдаём цепочку клиенту"))
                        else:
                            journal.log(my_name + " -> " + root_cert.owner,
                                        f"FIND_SUB (y = {cut(key.y_sign)}) → НЕТ ({rtext})")
                            self.events.put(("deferred_reply", address, ("NONE", rtext), reply,
                                             f"Корневой УЦ не подтвердил ключ y = {primes.short(key.y_sign)}: {rtext}"))
                    except (OSError, ValueError) as e:
                        self.events.put(("deferred_reply", address, ("NONE", f"Корневой УЦ недоступен: {e}"), reply,
                                         f"Ошибка запроса к Корневому УЦ: {e}"))

                threading.Thread(target=ask_root, daemon=True).start()
                return None
            self.log(f"{address} спрашивает: доверяем ли УЦ с ключом y = {primes.short(key.y_sign)}? "
                     "→ НЕТ (нет ни кросс-сертификата, ни общего Корневого УЦ)")
            return "NONE", "кросс-сертификата на этот ключ нет"
        if kind == "CROSS":
            other = ca.Certificate.from_text(text)
            log = []
            cross = self.ca.cross_certify(other, *validity(3650), log)
            self.log(f"УЦ «{other.owner}» ({address}) просит кросс-сертификат")
            journal.log(self.name, other.owner + " просит кросс-сертификат, проверка подписи V = 0")
            journal.log(self.name, "выпустили кросс-сертификат №" + cross.serial + " для " + other.owner
                + " (y = " + cut(other.subject_keys().y_sign) + "), подписали своим x")
            self.log_lines(log)
            self.refresh_registry(select=cross)
            return "CROSS", cross.to_text()
        if kind == "CERTIFY_SUB":
            other = ca.Certificate.from_text(text)
            log = []
            sub_cert = self.ca.certify_sub_ca(other, *self.client_validity(), log)
            self.log(f"Дочерний УЦ «{other.owner}» ({address}) запросил подпись у Корневого УЦ")
            journal.log(self.name, f"CERTIFY_SUB от «{other.owner}»: проверили его самоподпись V = 0, "
                                   f"выпустили сертификат дочернего УЦ №{sub_cert.serial}")
            self.log_lines(log)
            self.refresh_registry(select=sub_cert)
            return "SUB_CA", ca.pack_certs([sub_cert, self.ca.certificate])
        if kind == "INSTALL_SUB":
            first_line, _sep, rest = text.partition("\n")
            if first_line.startswith("ROOT_ADDR="):
                try:
                    self.parent_host_port = parse_host_port(first_line.split("=", 1)[1])
                    if hasattr(self, "parent_address"):
                        self.parent_address.set(f"{self.parent_host_port[0]}:{self.parent_host_port[1]}")
                except ValueError:
                    pass
                certs = ca.unpack_certs(rest)
            else:
                certs = ca.unpack_certs(text)
            sub_cert, root_cert = certs[0], certs[1]
            log = []
            self.ca.install_parent_cert(sub_cert, root_cert, log)
            self.log(f"Получен сертификат дочернего УЦ {sub_cert.describe()} от «{root_cert.owner}» — "
                     "самоподписанный заменён на сертификат от Корня")
            journal.log(self.name, f"установили сертификат дочернего УЦ №{sub_cert.serial} от «{root_cert.owner}» (V = 0) ✔")
            self.log_lines(log)
            self.refresh_registry(select=sub_cert)
            return "OK", "установлен"
        if kind == "FIND_SUB":
            key = ca.key_from_text(text)
            sub_cert = self.ca.find_sub_ca(key)
            if sub_cert is None:
                self.log(f"{address} спрашивает у Корневого УЦ дочерний ключ y = {primes.short(key.y_sign)}: НЕ НАЙДЕН")
                return "NONE", "дочерний УЦ с таким ключом не сертифицирован Корневым УЦ"
            self.log(f"{address} спрашивает у Корневого УЦ дочерний ключ y = {primes.short(key.y_sign)}: "
                     f"подтверждён ({sub_cert.describe()})")
            return "SUB_CA", sub_cert.to_text()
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
                              values=(cert.kind, cert.owner, cert.issuer, cert.get(ca.F_ROLE), cert.get(ca.F_TO),
                                      primes.short(cert.get(ca.F_Y_SIGN))))
        chosen = self.ca.issued.index(select) if select in self.ca.issued else 0
        self.table.selection_set(str(chosen))
        self.table.see(str(chosen))
        self.on_select()
        trusted = [cert.owner for cert in self.ca.cross]
        self.trust_label.configure(text="кросс-доверие: " + (", ".join(f"«{n}»" for n in trusted) if trusted else "нет"),
                                   foreground="green" if trusted else GREY)
        if hasattr(self, "hierarchy_label"):
            if self.ca.parent_cert is not None:
                self.hierarchy_label.configure(
                    text=f"✔ подписан «{self.ca.root_cert.owner}» (сертификат №{self.ca.parent_cert.serial})",
                    foreground="green")
            else:
                self.hierarchy_label.configure(
                    text="не подписан Корневым УЦ (временный самоподписанный)", foreground="orange")
        if hasattr(self, "root_subs_label"):
            names = [c.owner for c in self.ca.sub_certs]
            text = (f"✔ подписаны: {', '.join(names)}" if names else "подписано дочерних УЦ: 0")
            self.root_subs_label.configure(text=text, foreground="green" if names else GREY)
        if self.on_title_change:
            self.on_title_change(self)

    def on_select(self, _event=None):
        selection = self.table.selection()
        if selection and self.ca is not None:
            set_text(self.cert_text, self.ca.issued[int(selection[0])].to_text())

    # ------------------------------------------------------------------ иерархия (кнопки)

    def on_certify_at_root(self):
        """Дочерний УЦ отправляет свой исходный самоподписанный сертификат Корневому УЦ на подпись."""
        if self.ca is None:
            messagebox.showwarning("УЦ", "Ключи УЦ ещё создаются.", parent=self.dialog_parent())
            return
        try:
            host, port = parse_host_port(self.parent_address.get())
        except ValueError:
            messagebox.showerror("Адрес", "Адрес Корневого УЦ: хост:порт", parent=self.dialog_parent())
            return
        my_self = self.ca.self_signed.to_text()

        def work():
            try:
                self.events.put(("net", "→", f"{host}:{port}", "CERTIFY_SUB", my_self))
                kind, text = request(host, port, "CERTIFY_SUB", my_self)
                self.events.put(("net", "←", f"{host}:{port}", kind, text))
                if kind != "SUB_CA":
                    raise ValueError(text)
                certs = ca.unpack_certs(text)
                self.events.put(("sub_certified", certs[0], certs[1], (host, port)))
            except (OSError, ValueError) as e:
                self.events.put(("sub_failed", str(e)))

        threading.Thread(target=work, daemon=True).start()

    def on_sub_certified(self, sub_cert, root_cert, root_addr):
        log = []
        try:
            self.ca.install_parent_cert(sub_cert, root_cert, log)
        except ValueError as e:
            self.log(f"Ошибка установки сертификата от Корневого УЦ: {e}")
            self.log_lines(log)
            return
        self.parent_host_port = root_addr
        self.log(f"Сертификат дочернего УЦ {sub_cert.describe()} получен и проверен (V = 0) ✔ — "
                 "временный самоподписанный заменён")
        journal.log(self.name, f"сертифицировались у «{root_cert.owner}»: сертификат дочернего УЦ №{sub_cert.serial} (V = 0)")
        self.log_lines(log)
        self.refresh_registry(select=sub_cert)

    def on_sub_failed(self, error):
        self.log(f"Сертификация у Корневого УЦ не удалась: {error}")
        journal.log(self.name, "ошибка сертификации у Корневого УЦ: " + error)
        messagebox.showerror("Корневой УЦ", error, parent=self.dialog_parent())

    def on_certify_all_subs(self):
        """Корневой УЦ опрашивает известные дочерние УЦ и выдаёт им сертификаты KIND_SUB_CA."""
        if self.ca is None:
            messagebox.showwarning("УЦ", "Ключи Корневого УЦ ещё создаются.", parent=self.dialog_parent())
            return
        if not self.sub_addresses:
            messagebox.showinfo("Иерархия", "Дочерние УЦ могут подключиться к этому Корневому УЦ "
                                "по его адресу и нажать «Сертифицироваться в Корневом УЦ».",
                                parent=self.dialog_parent())
            return
        my_addr = f"127.0.0.1:{self.port}"
        targets = list(self.sub_addresses)

        def work():
            for sub_name, host, port in targets:
                try:
                    self.events.put(("net", "→", f"{host}:{port}", "SELF_CERT", ""))
                    kind, text = request(host, port, "SELF_CERT", "")
                    self.events.put(("net", "←", f"{host}:{port}", kind, text))
                    if kind != "CA":
                        raise ValueError(text)
                    other = ca.Certificate.from_text(text)
                    done = queue.Queue(maxsize=1)
                    self.events.put(("root_issue_sub", other, done))
                    sub_cert, root_cert = done.get(timeout=30)
                    payload = f"ROOT_ADDR={my_addr}\n" + ca.pack_certs([sub_cert, root_cert])
                    self.events.put(("net", "→", f"{host}:{port}", "INSTALL_SUB", payload))
                    ik, itext = request(host, port, "INSTALL_SUB", payload)
                    self.events.put(("net", "←", f"{host}:{port}", ik, itext))
                    if ik != "OK":
                        raise ValueError(itext)
                except (OSError, ValueError, queue.Empty) as e:
                    self.events.put(("sub_failed", f"{sub_name}: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def on_root_issue_sub(self, other, done):
        log = []
        sub_cert = self.ca.certify_sub_ca(other, *self.client_validity(), log)
        self.log(f"Выпущен сертификат дочернего УЦ {sub_cert.describe()}")
        journal.log(self.name, f"выпустили сертификат дочернего УЦ №{sub_cert.serial} для «{other.owner}»")
        self.log_lines(log)
        self.refresh_registry(select=sub_cert)
        done.put((sub_cert, self.ca.certificate))

    # ------------------------------------------------------------------ кросс-сертификация

    def on_cross(self):
        if self.ca is None:
            messagebox.showwarning("УЦ", "Ключи УЦ ещё создаются.", parent=self.dialog_parent())
            return
        try:
            host, port = parse_host_port(self.other_address.get())
        except ValueError:
            messagebox.showerror("Адрес", "Адрес другого УЦ: хост:порт", parent=self.dialog_parent())
            return
        my_cert = self.ca.certificate.to_text()

        def work():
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
        journal.log(self.name, "получили сертификат " + other.owner + " (INFO), проверка V = 0")
        journal.log(self.name, "выпустили кросс-сертификат №" + cross.serial + " для " + other.owner
            + " (y = " + cut(other.subject_keys().y_sign) + "), подписали своим x")
        journal.log(self.name + " -> " + other.owner, "CROSS, отправили свой сертификат, просим кросс-сертификат в ответ")
        self.log_lines(log)
        self.refresh_registry(select=cross)

    def on_cross_done(self, theirs):
        self.log(f"УЦ «{theirs.issuer}» в ответ выпустил кросс-сертификат на наш ключ: {theirs.describe()}")
        self.log_lines(["   " + line for line in theirs.to_text().splitlines()])
        self.log("Взаимное доверие установлено: клиенты обоих УЦ могут проверять сертификаты друг друга.")
        journal.log(self.name, theirs.issuer + " тоже выпустил кросс-сертификат на нас, теперь доверяем друг другу")

    def on_cross_failed(self, error):
        self.log(f"Кросс-сертификация не удалась: {error}")
        journal.log(self.name, "кросс-сертификация не удалась: " + error)
        messagebox.showerror("Кросс-сертификация", error, parent=self.dialog_parent())

    def close_server(self):
        self.server.close()


class CAWindow(tk.Toplevel):
    """Отдельное окно одного УЦ (обратно совместимо с --one-ca, --two-ca, --eve, --ca, --sub-ca)."""
    main_window = True

    def __init__(self, master, name, bits=256, days=365, role="root",
                 parent_address=None, sub_addresses=()):
        super().__init__(master)
        self.name = name
        self.panel = CAPanel(self, name, bits=bits, days=days, role=role,
                             parent_address=parent_address, sub_addresses=sub_addresses,
                             on_title_change=self._update_title)
        self.panel.pack(fill="both", expand=True)
        self.other_address = self.panel.other_address
        self._update_title(self.panel)
        self.protocol("WM_DELETE_WINDOW", self.close)

    @property
    def sub_addresses(self):
        return self.panel.sub_addresses

    @sub_addresses.setter
    def sub_addresses(self, value):
        self.panel.sub_addresses = list(value)

    def _update_title(self, panel):
        role_text = "дочерний УЦ" if panel.role == "sub" else "удостоверяющий центр"
        port_part = f", порт {panel.port}" if panel.port else ""
        self.title(f"{panel.name} — {role_text}{port_part}")

    def start(self, port):
        return self.panel.start(port)

    def close(self):
        self.panel.close_server()
        close_window(self)


class HierarchyCAWindow(tk.Toplevel):
    """Одно окно с тремя вкладками: Корневой УЦ + Дочерний УЦ-1 + Дочерний УЦ-2.
    Три независимых TCP-сервера на разных портах (для локальных окон и подключения с других ПК)."""
    main_window = True

    def __init__(self, master, bits=256, base_port=0):
        super().__init__(master)
        self.ip = my_ip()
        self.title("Удостоверяющие центры: Корневой УЦ + 2 дочерних")
        self.protocol("WM_DELETE_WINDOW", self.close)

        top = ttk.Frame(self, padding=(8, 6, 8, 2))
        top.pack(fill="x")
        self.banner = ttk.Label(top, text="Запускаем серверы УЦ…",
                                font=("TkDefaultFont", 10, "bold"), foreground="#1a4e8a")
        self.banner.pack(anchor="w")
        ttk.Label(top, foreground=GREY,
                  text="Все 3 УЦ — отдельные TCP-серверы: клиенты могут подключаться с этого или других компьютеров по IP:порт").pack(anchor="w")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=6, pady=(4, 6))

        p0 = base_port if base_port else 0
        p1 = base_port + 1 if base_port else 0
        p2 = base_port + 2 if base_port else 0

        self.root_panel = CAPanel(self.notebook, "Корневой УЦ", bits=bits, role="root_hierarchy",
                                  on_title_change=self._refresh_tabs)
        root_port = self.root_panel.start(p0)
        root_addr = f"127.0.0.1:{root_port}"

        self.sub1_panel = CAPanel(self.notebook, "Дочерний УЦ-1", bits=bits, role="sub",
                                  parent_address=root_addr, on_title_change=self._refresh_tabs)
        sub1_port = self.sub1_panel.start(p1)

        self.sub2_panel = CAPanel(self.notebook, "Дочерний УЦ-2", bits=bits, role="sub",
                                  parent_address=root_addr, on_title_change=self._refresh_tabs)
        sub2_port = self.sub2_panel.start(p2)

        self.sub1_panel.other_address.set(f"127.0.0.1:{sub2_port}")
        self.sub2_panel.other_address.set(f"127.0.0.1:{sub1_port}")
        self.root_panel.sub_addresses = [
            ("Дочерний УЦ-1", "127.0.0.1", sub1_port),
            ("Дочерний УЦ-2", "127.0.0.1", sub2_port),
        ]
        self.panels = [self.root_panel, self.sub1_panel, self.sub2_panel]
        for panel in self.panels:
            self.notebook.add(panel, text=f"{panel.name} (:{panel.port})")

        self.authorities = [
            ("Дочерний УЦ-1", "127.0.0.1", sub1_port),
            ("Дочерний УЦ-2", "127.0.0.1", sub2_port),
            ("Корневой УЦ", "127.0.0.1", root_port),
        ]
        self.banner.configure(
            text=(f"Корневой УЦ: {self.ip}:{root_port}   |   "
                  f"Дочерний УЦ-1: {self.ip}:{sub1_port}   |   "
                  f"Дочерний УЦ-2: {self.ip}:{sub2_port}")
        )
        self.title(f"УЦ ({self.ip}): Корень :{root_port}, УЦ-1 :{sub1_port}, УЦ-2 :{sub2_port}")

    def _refresh_tabs(self, panel):
        if not hasattr(self, "panels") or panel not in self.panels:
            return
        idx = self.panels.index(panel)
        mark = ""
        if panel.ca is not None:
            if panel.role == "sub":
                mark = " ✔" if panel.ca.parent_cert is not None else " ○"
            elif panel.role == "root_hierarchy" and panel.ca.sub_certs:
                mark = f" ✔({len(panel.ca.sub_certs)})"
        self.notebook.tab(idx, text=f"{panel.name} (:{panel.port}){mark}")

    def close(self):
        for panel in self.panels:
            panel.close_server()
        close_window(self)
