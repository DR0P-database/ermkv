"""
Окна программы:
  PeerWindow   — окно абонента: соединение, ключи, отправка и приём;
  KeysWindow   — просмотр ключей (меню «Ключи»);
  PrimesWindow — генерация и проверка простых чисел (меню «Простые числа»).
"""

import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import elgamal
import primes
from net import Connection, my_ip

MONO = "TkFixedFont"
# 600000787 · 1200001573 · 1800002359 — число Кармайкла, тест Ферма считает его простым
CARMICHAEL = 1296005097246682578520326409


def text_box(parent, height, readonly=False, mono=False):
    box = ScrolledText(parent, height=height, wrap="char" if mono else "word",
                       font=MONO if mono else None)
    if readonly:
        box.configure(state="disabled")
    box.pack(fill="both", expand=True)
    return box


def set_text(box, text):
    state = box.cget("state")
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", text)
    box.configure(state=state)


def get_text(box):
    return box.get("1.0", "end-1c").strip()


# ===========================================================================
# Окно абонента
# ===========================================================================

class PeerWindow(tk.Toplevel):
    def __init__(self, master, name):
        super().__init__(master)
        self.name = name
        self.partner_name = "собеседник"
        self.my_keys = None          # свои ключи (с секретными x)
        self.partner_keys = None     # открытые ключи собеседника
        self.packet = None           # пакет, готовый к отправке
        self.keys_window = None

        ip = my_ip()
        self.title(f"{name} — ЭЦП Эль-Гамаля (мой IP {ip})")
        self.protocol("WM_DELETE_WINDOW", self.close)
        menu = tk.Menu(self)
        menu.add_command(label="Ключи", command=self.show_keys)
        menu.add_command(label="Простые числа", command=lambda: PrimesWindow(self))
        self.configure(menu=menu)

        # Сеть работает в фоновом потоке, а окно можно менять только из главного.
        # Поэтому события из сети кладём в очередь и забираем по таймеру.
        self.events = queue.Queue()
        self.conn = Connection(on_message=lambda kind, text: self.events.put(("message", kind, text)),
                               on_status=lambda text: self.events.put(("status", text)))

        self.build_connection(ip)
        self.build_keys()
        self.build_exchange()
        self.log_box = ScrolledText(self, height=4, state="disabled")
        self.log_box.pack(fill="x", padx=8, pady=(0, 8))
        self.after(100, self.poll_events)

    # ---------------------------------------------------------------- вид

    def build_connection(self, ip):
        bar = ttk.LabelFrame(self, text="Соединение", padding=6)
        bar.pack(fill="x", padx=8, pady=(8, 4))
        self.host = tk.StringVar(value=ip)
        self.port = tk.StringVar(value="5000")
        ttk.Label(bar, text="Адрес").pack(side="left")
        ttk.Entry(bar, textvariable=self.host, width=15).pack(side="left", padx=4)
        ttk.Label(bar, text="Порт").pack(side="left")
        ttk.Entry(bar, textvariable=self.port, width=6).pack(side="left", padx=4)
        ttk.Button(bar, text="Ждать", command=self.on_listen).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="Подключиться", command=self.on_connect).pack(side="left", padx=4)
        self.status = ttk.Label(bar, text="● нет связи", foreground="red")
        self.status.pack(side="left", padx=8)

    def build_keys(self):
        bar = ttk.LabelFrame(self, text="Ключи", padding=6)
        bar.pack(fill="x", padx=8, pady=4)
        self.key_bits = ttk.Combobox(bar, values=[128, 256, 512], width=5, state="readonly")
        self.key_bits.set("256")
        self.key_bits.pack(side="left")
        ttk.Label(bar, text="бит").pack(side="left", padx=(4, 8))
        ttk.Button(bar, text="Создать", command=self.on_generate_keys).pack(side="left")
        ttk.Button(bar, text="Отправить", command=self.on_send_keys).pack(side="left", padx=4)
        ttk.Button(bar, text="Показать", command=self.show_keys).pack(side="left")
        self.keys_status = ttk.Label(bar)
        self.keys_status.pack(side="left", padx=12)
        self.update_keys_status()

    def build_exchange(self):
        area = ttk.Frame(self)
        area.pack(fill="both", expand=True, padx=8, pady=4)
        area.columnconfigure((0, 1), weight=1, uniform="half")
        area.rowconfigure(0, weight=1)

        send = ttk.LabelFrame(area, text="Отправка", padding=6)
        send.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        ttk.Label(send, text="Сообщение").pack(anchor="w")
        self.message_input = text_box(send, 5)
        self.message_input.insert("1.0", "Привет! Это сообщение подписано и зашифровано.")
        ttk.Button(send, text="Подписать и зашифровать", command=self.on_sign_encrypt).pack(fill="x", pady=6)
        ttk.Label(send, text="Пакет").pack(anchor="w")
        self.packet_output = text_box(send, 5, readonly=True, mono=True)
        ttk.Button(send, text="Отправить", command=self.on_send_packet).pack(fill="x", pady=(6, 0))

        receive = ttk.LabelFrame(area, text="Приём", padding=6)
        receive.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        ttk.Label(receive, text="Пакет").pack(anchor="w")
        self.packet_input = text_box(receive, 5, mono=True)      # можно править — проверка подделки
        ttk.Button(receive, text="Расшифровать и проверить", command=self.on_decrypt_verify).pack(fill="x", pady=6)
        ttk.Label(receive, text="Сообщение").pack(anchor="w")
        self.message_output = text_box(receive, 5, readonly=True)
        self.verdict = tk.Label(receive, text=" ", font=("TkDefaultFont", 12, "bold"))
        self.verdict.pack(pady=(6, 0))

    def log(self, message):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", time.strftime("%H:%M:%S  ") + message + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def update_keys_status(self):
        mine = "✔" if self.my_keys else "—"
        partner = "✔" if self.partner_keys else "—"
        self.keys_status.configure(text=f"мои: {mine}     собеседника: {partner}")
        if self.keys_window is not None and self.keys_window.winfo_exists():
            self.keys_window.refresh()

    def show_keys(self):
        if self.keys_window is not None and self.keys_window.winfo_exists():
            self.keys_window.lift()
        else:
            self.keys_window = KeysWindow(self)

    # ------------------------------------------------------- события

    def poll_events(self):
        while not self.events.empty():
            event = self.events.get()
            if event[0] == "status":
                self.on_status(event[1])
            elif event[0] == "message":
                self.on_message(event[1], event[2])
            elif event[0] == "keys":
                self.on_keys_ready(event[1], event[2])
        self.after(100, self.poll_events)

    def on_status(self, text):
        connected = self.conn.sock is not None
        self.status.configure(text="● " + ("связь есть" if connected else "нет связи"),
                              foreground="green" if connected else "red")
        self.log(text)
        if connected:
            self.conn.send("HELLO", self.name)

    def on_message(self, kind, text):
        if kind == "HELLO":
            self.partner_name = text
            self.status.configure(text=f"● {text}")
        elif kind == "KEYS":
            try:
                self.partner_keys = elgamal.public_keys_from_text(text)
            except (ValueError, KeyError) as e:
                self.log(f"Ключи отклонены: {e}")
                return
            self.update_keys_status()
            self.log(f"Получены открытые ключи: {self.partner_name}")
        elif kind == "MSG":
            set_text(self.packet_input, text)
            set_text(self.message_output, "")
            self.verdict.configure(text=" ")
            self.log(f"Получен пакет: {self.partner_name}")

    # ------------------------------------------------------- соединение

    def start_listen(self, port):
        port = self.conn.listen(port)
        self.port.set(str(port))
        self.status.configure(text=f"● ждём на порту {port}", foreground="orange")
        return port

    def start_connect(self, host, port):
        self.host.set(host)
        self.port.set(str(port))
        self.conn.connect(host, port)

    def on_listen(self):
        self.try_network(lambda: self.start_listen(int(self.port.get())))

    def on_connect(self):
        self.try_network(lambda: self.start_connect(self.host.get().strip(), int(self.port.get())))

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
            return True
        except OSError as e:
            messagebox.showerror("Отправка", str(e), parent=self)
            return False

    # ------------------------------------------------------- ключи

    def on_generate_keys(self):
        bits = int(self.key_bits.get())
        self.keys_status.configure(text="создаём…")

        def work():   # до пары секунд — считаем в фоне, чтобы окно не зависало
            start = time.time()
            keys = elgamal.generate_keys(bits)
            self.events.put(("keys", keys, time.time() - start))

        threading.Thread(target=work, daemon=True).start()

    def on_keys_ready(self, keys, seconds):
        self.my_keys = keys
        self.update_keys_status()
        self.log(f"Ключи созданы за {seconds:.2f} с")

    def on_send_keys(self):
        if self.my_keys is None:
            messagebox.showwarning("Ключи", "Сначала создайте ключи.", parent=self)
        elif self.send("KEYS", elgamal.public_keys_to_text(self.my_keys)):
            self.log("Открытые ключи отправлены")

    # ------------------------------------------------------- сообщения

    def on_sign_encrypt(self):
        if self.my_keys is None or self.partner_keys is None:
            messagebox.showwarning("Ключи", "Нужны свои ключи и ключи собеседника.", parent=self)
            return
        text = get_text(self.message_input)
        if not text:
            return
        signature = elgamal.sign(text, self.my_keys)          # своим секретным ключом
        blocks = elgamal.encrypt(text, self.partner_keys)     # открытым ключом собеседника
        self.packet = elgamal.packet_to_text(blocks, signature)
        set_text(self.packet_output, self.packet)
        self.log(f"Подписано и зашифровано: {len(blocks)} блок(ов)")

    def on_send_packet(self):
        if self.packet is None:
            messagebox.showwarning("Отправка", "Сначала подпишите и зашифруйте.", parent=self)
        elif self.send("MSG", self.packet):
            self.log("Пакет отправлен")

    def on_decrypt_verify(self):
        if self.my_keys is None or self.partner_keys is None:
            messagebox.showwarning("Ключи", "Нужны свои ключи и ключи собеседника.", parent=self)
            return
        try:
            blocks, signature = elgamal.packet_from_text(get_text(self.packet_input))
        except ValueError as e:
            messagebox.showerror("Пакет", str(e), parent=self)
            return
        text = elgamal.decrypt(blocks, self.my_keys)               # своим секретным ключом
        ok = elgamal.verify(text, signature, self.partner_keys)    # открытым ключом отправителя
        set_text(self.message_output, text)
        if ok:
            self.verdict.configure(text="✔ Подпись верна", fg="green")
        else:
            self.verdict.configure(text="✘ Подпись неверна", fg="red")
        self.log("Подпись " + ("верна" if ok else "НЕВЕРНА"))

    def close(self):
        self.conn.close()
        master = self.master
        self.destroy()
        if not any(isinstance(w, PeerWindow) for w in master.winfo_children()):
            master.destroy()


# ===========================================================================
# Окно «Ключи»
# ===========================================================================

class KeysWindow(tk.Toplevel):
    MY_FIELDS = [("p", "p"), ("g", "g"),
                 ("y_sign", "y подписи"), ("x_sign", "x подписи (секрет)"),
                 ("y_enc", "y шифрования"), ("x_enc", "x шифрования (секрет)")]
    PARTNER_FIELDS = [("p", "p"), ("g", "g"), ("y_sign", "y подписи"), ("y_enc", "y шифрования")]

    def __init__(self, peer):
        super().__init__(peer)
        self.peer = peer
        self.title(f"Ключи — {peer.name}")
        self.geometry("760x320")
        self.mine = self.build_group("Мои", self.MY_FIELDS)
        self.theirs = self.build_group("Собеседника (получены по сети)", self.PARTNER_FIELDS)
        self.refresh()

    def build_group(self, title, fields):
        frame = ttk.LabelFrame(self, text=title, padding=6)
        frame.pack(fill="x", padx=8, pady=4)
        frame.columnconfigure(0, minsize=170)
        frame.columnconfigure(1, weight=1)
        variables = {}
        for row, (key, label) in enumerate(fields):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, 8))
            var = tk.StringVar()
            ttk.Entry(frame, textvariable=var, state="readonly", font=MONO).grid(row=row, column=1, sticky="ew", pady=1)
            variables[key] = var
        return variables

    def refresh(self):
        for keys, fields in ((self.peer.my_keys, self.mine), (self.peer.partner_keys, self.theirs)):
            for key, var in fields.items():
                var.set(str(getattr(keys, key)) if keys else "")


# ===========================================================================
# Окно «Простые числа»
# ===========================================================================

class PrimesWindow(tk.Toplevel):
    TESTS = [("Ферма", primes.fermat_test),
             ("Соловей — Штрассен", primes.solovay_strassen_test),
             ("Миллер — Рабин", primes.miller_rabin_test)]

    def __init__(self, master):
        super().__init__(master)
        self.title("Простые числа")
        self.geometry("760x240")
        frame = ttk.Frame(self, padding=8)
        frame.pack(fill="both", expand=True)

        self.number = tk.StringVar()
        ttk.Entry(frame, textvariable=self.number, font=MONO).pack(fill="x")

        row = ttk.Frame(frame)
        row.pack(fill="x", pady=8)
        self.bits = ttk.Combobox(row, values=[64, 128, 256, 512, 1024], width=5, state="readonly")
        self.bits.set("256")
        self.bits.pack(side="left")
        ttk.Label(row, text="бит").pack(side="left", padx=4)
        ttk.Button(row, text="Сгенерировать", command=self.on_generate).pack(side="left")
        ttk.Button(row, text="Число Кармайкла", command=lambda: self.number.set(str(CARMICHAEL))).pack(side="right")
        ttk.Button(row, text="Проверить", command=self.on_check).pack(side="right", padx=4)
        self.rounds = tk.StringVar(value="10")
        ttk.Spinbox(row, from_=1, to=50, textvariable=self.rounds, width=4).pack(side="right")
        ttk.Label(row, text="раундов").pack(side="right", padx=4)

        self.table = ttk.Treeview(frame, columns=("result", "witness"), height=4)
        self.table.heading("#0", text="Тест")
        self.table.heading("result", text="Результат")
        self.table.heading("witness", text="Свидетель составности")
        self.table.column("#0", width=170, stretch=False)
        self.table.column("result", width=150, stretch=False)
        self.table.pack(fill="x")
        self.summary = ttk.Label(frame, font=("TkDefaultFont", 11, "bold"))
        self.summary.pack(anchor="w", pady=8)

    def on_generate(self):
        start = time.time()
        p, stats = primes.generate_prime(int(self.bits.get()))
        self.number.set(str(p))
        self.table.delete(*self.table.get_children())
        self.summary.configure(
            text=f"Перебрано кандидатов: {stats['кандидатов']} "
                 f"(отсеяно делением {stats['отсеяно делением']}, "
                 f"тестом {stats['отсеяно Миллером — Рабиным']}) за {time.time() - start:.2f} с")

    def on_check(self):
        try:
            n = int(self.number.get().strip())
            rounds = int(self.rounds.get())
        except ValueError:
            messagebox.showwarning("Проверка", "Введите целое число.", parent=self)
            return
        self.table.delete(*self.table.get_children())

        divisor = primes.trial_division(n) if n >= 2 else None
        if n < 2:
            row = ("не простое", "")
        elif divisor is not None:
            row = ("составное", f"делитель {divisor}")
        elif n < 2000 ** 2:
            row = ("простое", "")
        else:
            row = ("—", "делителей до 2000 нет")
        self.table.insert("", "end", text="Пробное деление", values=row)

        passed = {}
        for name, test in self.TESTS:
            ok, witness = test(n, rounds)
            passed[name] = ok
            self.table.insert("", "end", text=name,
                              values=("вероятно простое", "") if ok else ("составное", witness or ""))

        if passed["Миллер — Рабин"]:
            self.summary.configure(text="Простое")
        elif passed["Ферма"]:
            self.summary.configure(text="Составное — тест Ферма обманут (число Кармайкла)")
        else:
            self.summary.configure(text="Составное")
