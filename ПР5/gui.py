"""
Окна программы:
  PeerWindow   — окно абонента: соединение, ключи, подпись + шифрование, расшифрование + проверка;
  KeysWindow   — ключи и ход их генерации (меню «Ключи»);
  PrimesWindow — генерация и проверка простых чисел (меню «Простые числа»);
  AttackWindow — атаки отправителя и получателя (меню «Атаки»);
  EveWindow    — Ева посередине: перехватывает и меняет сообщения.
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
GREY = "#666666"


def text_box(parent, height, readonly=False, mono=False):
    box = ScrolledText(parent, height=height, wrap="char" if mono else "word",
                       font=MONO if mono else None)
    if readonly:
        box.configure(state="disabled")
    return box


def set_text(box, text):
    state = box.cget("state")
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", text)
    box.configure(state=state)


def get_text(box):
    return box.get("1.0", "end-1c")


def field(parent, row, label, readonly=False):
    """Строка «подпись + поле ввода» в сетке. Возвращает переменную поля."""
    ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 6), pady=1)
    var = tk.StringVar()
    ttk.Entry(parent, textvariable=var, font=MONO,
              state="readonly" if readonly else "normal").grid(row=row, column=1, sticky="ew", pady=1)
    return var


def tamper(text):
    """Испортить текст для атаки: первая цифра → 9 (100 → 900), а если цифр нет — дописать слово."""
    for i, ch in enumerate(text):
        if ch.isdigit():
            return text[:i] + ("9" if ch != "9" else "1") + text[i + 1:]
    return text + " (изменено)"


def close_window(window):
    """Закрыть окно; если это было последнее окно абонента или Евы — выйти из программы."""
    master = window.master
    window.destroy()
    if not any(isinstance(w, (PeerWindow, EveWindow)) for w in master.winfo_children()):
        master.destroy()


# ===========================================================================
# Окно абонента
# ===========================================================================

class PeerWindow(tk.Toplevel):
    def __init__(self, master, name):
        super().__init__(master)
        self.name = name
        self.partner_name = "собеседник"
        self.my_keys = None          # свои ключи (с секретным x)
        self.partner_keys = None     # открытые ключи собеседника
        self.keys_log = []           # ход генерации ключей
        self.packet = None           # пакет, готовый к отправке
        self.keys_window = None

        ip = my_ip()
        self.title(f"{name} — ЭЦП Эль-Гамаля (мой IP {ip})")
        self.protocol("WM_DELETE_WINDOW", self.close)
        menu = tk.Menu(self)
        menu.add_command(label="Ключи", command=self.show_keys)
        menu.add_command(label="Простые числа", command=lambda: PrimesWindow(self))
        menu.add_command(label="Атаки", command=lambda: AttackWindow(self))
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
        if primes.seed_info:
            self.log("Генератор случайных чисел: " + primes.seed_info)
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
        send.columnconfigure(1, weight=1)
        send.rowconfigure(9, weight=1)
        ttk.Label(send, text="Сообщение").grid(row=0, column=0, columnspan=2, sticky="w")
        self.message_input = text_box(send, 3)
        self.message_input.grid(row=1, column=0, columnspan=2, sticky="ew")
        self.message_input.insert("1.0", "Перевести 100 рублей на счёт 4276")
        ttk.Button(send, text="Подписать и зашифровать", command=self.on_sign_encrypt).grid(
            row=2, column=0, columnspan=2, sticky="ew", pady=4)
        self.sent_hash = field(send, 3, "Хеш (256 бит)", readonly=True)
        self.sent_r = field(send, 4, "Подпись r", readonly=True)
        self.sent_s = field(send, 5, "Подпись s", readonly=True)
        ttk.Label(send, text="Зашифрованный текст (a b — блок на строку)").grid(
            row=6, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.encrypted_output = text_box(send, 3, readonly=True, mono=True)
        self.encrypted_output.grid(row=7, column=0, columnspan=2, sticky="ew")
        ttk.Label(send, text="Как считалось", foreground=GREY).grid(
            row=8, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.sign_steps = text_box(send, 5, readonly=True, mono=True)
        self.sign_steps.grid(row=9, column=0, columnspan=2, sticky="nsew")
        ttk.Button(send, text="Отправить", command=self.on_send_packet).grid(
            row=10, column=0, columnspan=2, sticky="ew", pady=(6, 0))

        receive = ttk.LabelFrame(area, text="Приём", padding=6)
        receive.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        receive.columnconfigure(1, weight=1)
        receive.rowconfigure(10, weight=1)
        ttk.Label(receive, text="Зашифрованный текст").grid(row=0, column=0, columnspan=2, sticky="w")
        self.encrypted_input = text_box(receive, 3, mono=True)      # можно править — проверка подделки
        self.encrypted_input.grid(row=1, column=0, columnspan=2, sticky="ew")
        ttk.Button(receive, text="Расшифровать и проверить", command=self.on_decrypt_verify).grid(
            row=2, column=0, columnspan=2, sticky="ew", pady=4)
        ttk.Label(receive, text="Восстановленный текст").grid(row=3, column=0, columnspan=2, sticky="w")
        self.restored_text = text_box(receive, 2, readonly=True)
        self.restored_text.grid(row=4, column=0, columnspan=2, sticky="ew")
        self.recv_hash = field(receive, 5, "Хеш передан")
        self.calc_hash = field(receive, 6, "Хеш вычислен", readonly=True)
        self.recv_r = field(receive, 7, "Подпись r")
        self.recv_s = field(receive, 8, "Подпись s")
        ttk.Label(receive, text="Как проверялось", foreground=GREY).grid(
            row=9, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.verify_steps = text_box(receive, 5, readonly=True, mono=True)
        self.verify_steps.grid(row=10, column=0, columnspan=2, sticky="nsew")
        verdict = ttk.Frame(receive)
        verdict.grid(row=11, column=0, columnspan=2, pady=(6, 0))
        self.hash_verdict = tk.Label(verdict, text=" ", font=("TkDefaultFont", 11, "bold"))
        self.hash_verdict.pack(side="left", padx=12)
        self.sign_verdict = tk.Label(verdict, text=" ", font=("TkDefaultFont", 11, "bold"))
        self.sign_verdict.pack(side="left", padx=12)

    def log(self, message):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", time.strftime("%H:%M:%S  ") + message + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def update_keys_status(self):
        def describe(keys):
            return f"✔ ({keys.p.bit_length()} бит)" if keys else "—"
        self.keys_status.configure(
            text=f"мои: {describe(self.my_keys)}     собеседника: {describe(self.partner_keys)}")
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
            if event[0] == "status":
                self.on_status(event[1])
            elif event[0] == "message":
                self.on_message(event[1], event[2])
            elif event[0] == "keys":
                self.on_keys_ready(*event[1:])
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
            try:
                encrypted, hash_text, (r, s) = elgamal.packet_from_text(text)
            except ValueError as e:
                self.log(f"Пакет отклонён: {e}")
                return
            set_text(self.encrypted_input, encrypted)
            set_text(self.restored_text, "")
            self.recv_hash.set(hash_text)
            self.recv_r.set(str(r))
            self.recv_s.set(str(s))
            self.log(f"Получено: зашифрованный текст + хеш + подпись от {self.partner_name}")
            if self.my_keys is None or self.partner_keys is None:
                self.log("Нет ключей — расшифровать и проверить нельзя")
            else:
                self.on_decrypt_verify()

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
            log = [f"Генератор: x = (A·x + C) mod M, {primes.seed_info}", ""] if primes.seed_info else []
            keys = elgamal.generate_keys(bits, log)
            self.events.put(("keys", keys, log, time.time() - start))

        threading.Thread(target=work, daemon=True).start()

    def on_keys_ready(self, keys, log, seconds):
        self.my_keys = keys
        self.keys_log = log
        self.update_keys_status()
        self.log(f"Ключи созданы за {seconds:.2f} с")
        self.show_keys()                      # сразу показываем, как они получены

    def on_send_keys(self):
        if self.my_keys is None:
            messagebox.showwarning("Ключи", "Сначала создайте ключи.", parent=self)
        elif self.send("KEYS", elgamal.public_keys_to_text(self.my_keys)):
            self.log("Открытые ключи отправлены")

    # ------------------------------------------------------- отправка

    def message_to_send(self):
        if self.my_keys is None or self.partner_keys is None:
            messagebox.showwarning("Ключи", "Нужны свои ключи и ключи собеседника.", parent=self)
            return None
        return get_text(self.message_input).strip() or None

    def sign_and_encrypt(self, text, sign_keys, sent_text=None, warning=None):
        """Подписать text ключом sign_keys, зашифровать ключом собеседника, подготовить пакет.
        sent_text — для атаки «подписать одно, отправить другое»."""
        steps = [warning] if warning else []
        H, signature = elgamal.sign(text, sign_keys, steps)              # своим секретным x_sign
        steps.append("")
        blocks = elgamal.encrypt(sent_text or text, self.partner_keys, steps)   # открытым y_enc собеседника
        encrypted = elgamal.blocks_to_text(blocks)
        self.sent_hash.set(elgamal.hash_hex(H))
        self.sent_r.set(str(signature[0]))
        self.sent_s.set(str(signature[1]))
        set_text(self.encrypted_output, encrypted)
        set_text(self.sign_steps, "\n".join(steps))
        self.packet = elgamal.packet_to_text(encrypted, elgamal.hash_hex(H), signature)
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
            self.log("Отправлено: зашифрованный текст + хеш + подпись")

    # ------------------------------------------------------- приём

    def need_keys(self):
        if self.my_keys is None or self.partner_keys is None:
            messagebox.showwarning("Ключи", "Нужны свои ключи и ключи собеседника.", parent=self)
            return False
        return True

    def on_decrypt_verify(self):
        if not self.need_keys():
            return
        try:
            blocks = elgamal.blocks_from_text(get_text(self.encrypted_input))
        except ValueError as e:
            messagebox.showerror("Зашифрованный текст", str(e), parent=self)
            return
        steps = []
        text = elgamal.decrypt(blocks, self.my_keys, steps)          # своим секретным x_enc
        set_text(self.restored_text, text)
        steps.append("")
        self.check_signature(text, steps)

    def check_signature(self, text, steps):
        """Сравнить хеши и проверить подпись восстановленного текста."""
        try:
            signature = (int(self.recv_r.get()), int(self.recv_s.get()))
        except ValueError:
            messagebox.showerror("Подпись", "r и s должны быть целыми числами.", parent=self)
            return
        computed = elgamal.hash_hex(elgamal.hash_message(text))
        self.calc_hash.set(computed)
        hash_ok = computed == self.recv_hash.get().strip().lower()

        ok = elgamal.verify(text, signature, self.partner_keys, steps)   # открытым y_sign отправителя
        steps.append("Хеш: переданный " + ("=" if hash_ok else "≠") + " вычисленному")
        set_text(self.verify_steps, "\n".join(steps))
        self.hash_verdict.configure(text="✔ Хеш совпадает" if hash_ok else "✘ Хеш не совпадает",
                                    fg="green" if hash_ok else "red")
        self.sign_verdict.configure(text="✔ Подпись верна" if ok else "✘ Подпись неверна",
                                    fg="green" if ok else "red")
        self.log(f"Проверка: хеш {'совпал' if hash_ok else 'НЕ совпал'}, подпись {'верна' if ok else 'НЕВЕРНА'}")

    # ------------------------------------------------------- атаки

    def attack_foreign_key(self):
        """Отправитель подписывает НЕ своим ключом, чтобы потом сказать «это не моя подпись»."""
        text = self.message_to_send()
        if not text:
            return
        k = self.my_keys
        fake_x = primes.random_range(2, k.p - 2)
        fake = elgamal.Keys(k.p, k.q, k.g, None, None, x_sign=fake_x)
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

    def received_message(self):
        text = get_text(self.restored_text)
        if not text or self.partner_keys is None:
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
            self.check_signature(new, [f"АТАКА: текст заменён на «{new}»"])

    def attack_forge(self):
        """Получатель сочиняет письмо «от собеседника» и подписывает его, не зная его x_sign."""
        text = self.received_message()
        if text:
            new = tamper(text)
            partner = self.partner_keys
            guess_x = primes.random_range(2, partner.p - 2)          # настоящий x_sign он не знает
            fake = elgamal.Keys(partner.p, None, partner.g, None, None, x_sign=guess_x)
            H, (r, s) = elgamal.sign(new, fake)
            set_text(self.restored_text, new)
            self.recv_hash.set(elgamal.hash_hex(H))
            self.recv_r.set(str(r))
            self.recv_s.set(str(s))
            self.log("Атака получателя: подделана подпись собеседника")
            self.check_signature(new, [f"АТАКА: «{new}» подписано угаданным x' = {primes.short(guess_x)}"])

    def close(self):
        self.conn.close()
        close_window(self)


# ===========================================================================
# Окно «Ключи»
# ===========================================================================

class KeysWindow(tk.Toplevel):
    MY_FIELDS = [("p", "p"), ("q", "q = (p − 1) / 2"), ("g", "g"),
                 ("y_sign", "y_sign — открытый"), ("x_sign", "x_sign — секретный"),
                 ("y_enc", "y_enc — открытый"), ("x_enc", "x_enc — секретный")]
    PARTNER_FIELDS = [("p", "p"), ("g", "g"), ("y_sign", "y_sign — открытый"), ("y_enc", "y_enc — открытый")]

    def __init__(self, peer):
        super().__init__(peer)
        self.peer = peer
        self.title(f"Ключи — {peer.name}")
        self.geometry("880x720")
        self.mine_frame, self.mine = self.build_group(self.MY_FIELDS)
        self.theirs_frame, self.theirs = self.build_group(self.PARTNER_FIELDS)
        ttk.Label(self, text="Как получены мои ключи").pack(anchor="w", padx=8)
        self.trace = text_box(self, 12, readonly=True, mono=True)
        self.trace.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.refresh()

    def build_group(self, fields):
        frame = ttk.LabelFrame(self, padding=6)
        frame.pack(fill="x", padx=8, pady=4)
        frame.columnconfigure(0, minsize=140)
        frame.columnconfigure(1, weight=1)
        variables = {}
        for row, (key, label) in enumerate(fields):
            variables[key] = field(frame, row, label, readonly=True)
        return frame, variables

    def refresh(self):
        groups = [(self.peer.my_keys, self.mine_frame, self.mine, "Мои"),
                  (self.peer.partner_keys, self.theirs_frame, self.theirs, "Собеседника (получены по сети)")]
        for keys, frame, fields, title in groups:
            frame.configure(text=f"{title}: p — {keys.p.bit_length()} бит" if keys else title)
            for key, var in fields.items():
                var.set(str(getattr(keys, key)) if keys else "")
        set_text(self.trace, "\n".join(self.peer.keys_log) or "Ключи ещё не созданы.")


# ===========================================================================
# Окно «Простые числа»
# ===========================================================================

class PrimesWindow(tk.Toplevel):
    def __init__(self, master):
        super().__init__(master)
        self.title("Простые числа")
        self.geometry("880x640")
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
        ttk.Button(row, text="Число Кармайкла",
                   command=lambda: self.number.set(str(primes.CARMICHAEL))).pack(side="right")
        ttk.Button(row, text="Проверить", command=self.on_check).pack(side="right", padx=4)
        self.rounds = tk.StringVar(value="5")
        ttk.Spinbox(row, from_=1, to=50, textvariable=self.rounds, width=4).pack(side="right")
        ttk.Label(row, text="раундов").pack(side="right", padx=4)

        self.table = ttk.Treeview(frame, columns=("result", "witness"), height=4)
        self.table.heading("#0", text="Тест")
        self.table.heading("result", text="Результат")
        self.table.heading("witness", text="Свидетель составности / делитель")
        self.table.column("#0", width=240, stretch=False)
        self.table.column("result", width=150, stretch=False)
        self.table.pack(fill="x")
        self.summary = ttk.Label(frame, font=("TkDefaultFont", 11, "bold"))
        self.summary.pack(anchor="w", pady=8)
        ttk.Label(frame, text="Ход генерации и проверки").pack(anchor="w")
        self.trace = text_box(frame, 12, readonly=True, mono=True)
        self.trace.pack(fill="both", expand=True)

    def get_rounds(self):
        try:
            return max(1, int(self.rounds.get()))
        except ValueError:
            return 5

    def on_generate(self):
        start = time.time()
        log = []
        p, _ = primes.generate_prime(int(self.bits.get()), log)
        note = f"Сгенерировано за {time.time() - start:.2f} с. Проверяем найденное число всеми тестами:"
        log += ["", note, f"n = {p}", ""]
        self.number.set(str(p))
        self.check(p, log)

    def on_check(self):
        try:
            n = int(self.number.get().strip())
        except ValueError:
            messagebox.showwarning("Проверка", "Введите целое число.", parent=self)
            return
        self.check(n, [f"n = {n}   ({n.bit_length()} бит)", ""])

    def check(self, n, log):
        results = primes.check_prime(n, self.get_rounds(), log)
        self.table.delete(*self.table.get_children())
        for name, (ok, witness) in results.items():
            if ok is None:
                values = ("—", "делителей до 2000 нет")
            elif ok:
                values = ("простое" if name == "Пробное деление" else "вероятно простое", "")
            else:
                values = ("составное", witness or "")
            self.table.insert("", "end", text=name, values=values)

        if results["Тест Миллера — Рабина"][0]:
            summary = f"Простое ({n.bit_length()} бит)"
        elif results["Тест Ферма"][0]:
            summary = "Составное — тест Ферма обманут (число Кармайкла)"
        else:
            summary = "Составное"
        self.summary.configure(text=summary)
        set_text(self.trace, "\n".join(log + ["", "ИТОГ: " + summary]))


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
                ttk.Button(frame, text=text, width=36, command=command).grid(row=row, column=0, pady=2, sticky="w")
                ttk.Label(frame, text=goal, foreground=GREY).grid(row=row, column=1, padx=8, sticky="w")
        frame = ttk.LabelFrame(self, text="Посередине (Ева)", padding=8)
        frame.pack(fill="x", padx=8, pady=(4, 8))
        ttk.Label(frame, text="Режим «Алиса — Ева — Боб» в окне запуска").pack(anchor="w")


# ===========================================================================
# Окно «Ева» — злоумышленник посередине канала
# ===========================================================================

class EveWindow(tk.Toplevel):
    """Ева подключена и к Алисе, и к Бобу и пересылает всё между ними.
    Алиса и Боб думают, что связаны напрямую. Сообщения Ева может задержать и изменить."""

    def __init__(self, master):
        super().__init__(master)
        self.title("Ева — посередине")
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.names = {"A": "Алиса", "B": "Боб"}
        self.keys = {"A": None, "B": None}   # открытые ключи, подсмотренные при обмене
        self.waiting = {"A": [], "B": []}    # что ещё не доставлено (нет связи)
        self.held = []                       # перехваченные сообщения: (откуда, пакет)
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
        box.pack(fill="x", padx=8, pady=4)
        box.columnconfigure(1, weight=1)
        ttk.Label(box, text="Зашифрованный текст (прочитать Ева не может)").grid(
            row=0, column=0, columnspan=2, sticky="w")
        self.encrypted = text_box(box, 3, mono=True)
        self.encrypted.grid(row=1, column=0, columnspan=2, sticky="ew")
        self.hash = field(box, 2, "Хеш")
        self.r = field(box, 3, "Подпись r")
        self.s = field(box, 4, "Подпись s")
        self.own_text = field(box, 5, "Свой текст")
        self.own_text.set("Перевести 900 рублей на счёт 6666")
        buttons = ttk.Frame(box)
        buttons.grid(row=6, column=0, columnspan=2, sticky="ew", pady=(4, 0))
        ttk.Button(buttons, text="Подставить свой текст", command=self.on_substitute).pack(side="left")
        ttk.Button(buttons, text="Переслать", command=self.on_forward).pack(side="right")

        self.log_box = ScrolledText(self, height=4, state="disabled")
        self.log_box.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.show_held()
        self.after(100, self.poll_events)

    # ---------------------------------------------------- соединения

    def connect_left(self, host, port):
        """Подключиться к тому, кто ждёт (Алиса)."""
        self.links["A"].connect(host, port)

    def listen_right(self, port):
        """Ждать второго (Боба). Возвращает порт."""
        return self.links["B"].listen(port)

    def log(self, message):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", time.strftime("%H:%M:%S  ") + message + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def poll_events(self):
        while not self.events.empty():
            event = self.events.get()
            if event[0] == "status":
                self.deliver(event[1])        # связь появилась — доставляем накопленное
            else:
                self.on_message(*event[1:])
        self.after(100, self.poll_events)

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
        if kind == "KEYS":
            try:
                self.keys[side] = elgamal.public_keys_from_text(text)    # открытые — их видят все
            except (ValueError, KeyError):
                pass
        if kind == "MSG" and self.intercept.get():
            self.held.append((side, text))
            self.log(f"{route}: сообщение перехвачено")
            if len(self.held) == 1:
                self.show_held()
            self.update_queue()
            return
        self.deliver(to, kind, text)
        self.log(f"{route}: {kind} пропущено без изменений")

    def close(self):
        for link in self.links.values():
            link.close()
        close_window(self)

    # ---------------------------------------------------- перехват

    def update_queue(self):
        self.queue_label.configure(text=f"в очереди: {len(self.held)}" if self.held else "")

    def show_held(self):
        if not self.held:
            self.box.configure(text="Перехвачено: пока ничего")
            set_text(self.encrypted, "")
            for var in (self.hash, self.r, self.s):
                var.set("")
            return
        side, packet = self.held[0]
        encrypted, hash_text, (r, s) = elgamal.packet_from_text(packet)
        self.box.configure(text=f"Перехвачено: {self.names[side]} → {self.names[self.other(side)]}")
        set_text(self.encrypted, encrypted)
        self.hash.set(hash_text)
        self.r.set(str(r))
        self.s.set(str(s))

    def on_substitute(self):
        """Ева зашифровывает СВОЙ текст открытым ключом получателя и считает его хеш.
        Это ей доступно: ключ открытый, хеш — общеизвестная функция. Подпись она оставляет чужую."""
        if not self.held:
            return
        to = self.other(self.held[0][0])
        receiver = self.keys[to]
        if receiver is None:
            messagebox.showwarning("Ева", f"Ева ещё не видела ключей: {self.names[to]}.", parent=self)
            return
        text = self.own_text.get()
        blocks = elgamal.encrypt(text, receiver)
        set_text(self.encrypted, elgamal.blocks_to_text(blocks))
        self.hash.set(elgamal.hash_hex(elgamal.hash_message(text)))
        self.log(f"Подставлен свой текст «{text}» (зашифрован ключом {self.names[to]}, хеш пересчитан)")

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
        self.held.pop(0)
        to = self.other(side)
        self.deliver(to, "MSG", packet)
        changed = "ИЗМЕНЁННЫМ" if packet != original else "без изменений"
        self.log(f"{self.names[side]} → {self.names[to]}: сообщение переслано {changed}")
        self.show_held()
        self.update_queue()
