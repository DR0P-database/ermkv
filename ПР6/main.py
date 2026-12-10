"""
Практическая работа № 6 — инфраструктура открытых ключей и удостоверяющие центры.
Построена на ПР № 5 (ЭЦП и шифрование Эль-Гамаля): её модули подключаются из папки ../ПР5
без копирования (см. pr5.py).

Запуск:
  python main.py                 окно выбора режима
  python main.py --one-ca        один УЦ, Алиса и Боб — его клиенты
  python main.py --two-ca        два УЦ: Алиса — клиент УЦ-1, Боб — клиент УЦ-2
  python main.py --eve           один УЦ, Алиса — Ева — Боб (подмена и поддельный сертификат)
  python main.py --ca Имя Порт   только удостоверяющий центр (сервер для работы по сети)
  python main.py --one Имя       одно окно клиента (УЦ и собеседник — на других компьютерах)
"""

import sys
import tkinter as tk
from datetime import datetime
from tkinter import ttk

import pr5                                       # подключает модули ПР5 (Эль-Гамаль и др.) — первым!
import primes                                    # из ПР5
from ca_window import CAWindow
from client_window import EveWindow, PeerWindow

# Зерно генератора случайных чисел — как в ПР5 (время суток с точностью до микросекунды)
_pr5_main = pr5.load_main()
seed_from_time, SEED_SET_SIZE = _pr5_main.seed_from_time, _pr5_main.SEED_SET_SIZE

BITS = 256                                      # длина p у УЦ (и у ключей его клиентов)
LOCAL = "127.0.0.1"


def screen(root):
    return root.winfo_screenwidth(), root.winfo_screenheight() - 80


def start_cas(root, names):
    """Создать окна УЦ и запустить их серверы. Возвращает (окна, список (имя, хост, порт))."""
    windows, authorities = [], []
    for name in names:
        window = CAWindow(root, name, BITS)
        port = window.start(0)                  # 0 — система выберет свободный порт
        windows.append(window)
        authorities.append((name, LOCAL, port))
    for window in windows:                      # каждому УЦ подсказываем адрес «соседа»
        others = [a for a in authorities if a[0] != window.name]
        if others:
            window.other_address.set(f"{others[0][1]}:{others[0][2]}")
    return windows, authorities


def place(root, cas, clients, eve=None):
    """Клиенты — сверху слева и справа, УЦ — снизу (поверх), Ева — по центру."""
    width, height = screen(root)
    half = width // 2
    client_height = min(900, height)
    for i, window in enumerate(clients):
        window.geometry(f"{half}x{client_height}+{i * half}+0")
    ca_height = min(560, height // 2)
    ca_width = min(900, half) if len(cas) > 1 else min(980, width - 100)
    for i, window in enumerate(cas):
        x = i * half + (half - ca_width) // 2 if len(cas) > 1 else (width - ca_width) // 2
        window.geometry(f"{ca_width}x{ca_height}+{max(0, x)}+{max(0, height - ca_height)}")
    if eve is not None:
        eve.geometry(f"720x620+{max(0, half - 360)}+{max(0, height // 2 - 310)}")


def open_clients(root, authorities, ca_of_alice, ca_of_bob):
    alice = PeerWindow(root, "Алиса", authorities, ca_of_alice)
    bob = PeerWindow(root, "Боб", authorities, ca_of_bob)
    return alice, bob


def open_one_ca(root):
    """Один УЦ, Алиса и Боб — его клиенты (соединены напрямую)."""
    cas, authorities = start_cas(root, ["УЦ-1"])
    alice, bob = open_clients(root, authorities, 0, 0)
    port = alice.start_listen(0)
    bob.start_connect(LOCAL, port)
    place(root, cas, [alice, bob])


def open_two_cas(root):
    """Два УЦ: Алиса — клиент УЦ-1, Боб — клиент УЦ-2.
    Любой может перерегистрироваться в другом УЦ (выбор в своём окне)."""
    cas, authorities = start_cas(root, ["УЦ-1", "УЦ-2"])
    alice, bob = open_clients(root, authorities, 0, 1)
    port = alice.start_listen(0)
    bob.start_connect(LOCAL, port)
    place(root, cas, [alice, bob])


def open_with_eve(root):
    """Алиса и Боб соединены не напрямую, а через Еву:  Алиса ⇄ Ева ⇄ Боб."""
    cas, authorities = start_cas(root, ["УЦ-1"])
    alice, bob = open_clients(root, authorities, 0, 0)
    eve = EveWindow(root, BITS)
    alice_port = alice.start_listen(0)
    eve.connect_left(LOCAL, alice_port)      # Ева подключается к Алисе…
    eve_port = eve.listen_right(0)
    bob.start_connect(LOCAL, eve_port)       # …а Боб думает, что подключается к Алисе
    place(root, cas, [alice, bob], eve)


def open_ca_server(root, name, port):
    window = CAWindow(root, name, BITS)
    window.start(port)
    window.geometry("980x720")


def open_one_window(root, name, ca_address=None):
    authorities = []
    if ca_address:
        host, _, port = ca_address.rpartition(":")
        authorities = [("УЦ", host, int(port))]
    window = PeerWindow(root, name, authorities)
    window.geometry("980x900")


def show_launcher(root):
    root.title("ПР № 6 — удостоверяющий центр")
    frame = ttk.Frame(root, padding=16)
    frame.pack()

    def choose(action):
        frame.destroy()
        root.withdraw()
        action()

    ttk.Label(frame, text="На этом компьютере", font=("TkDefaultFont", 10, "bold")).pack(anchor="w")
    for text, action in (("Один УЦ: Алиса и Боб — клиенты УЦ-1", open_one_ca),
                         ("Два УЦ: Алиса — в УЦ-1, Боб — в УЦ-2", open_two_cas),
                         ("Один УЦ и Ева посередине: Алиса — Ева — Боб", open_with_eve)):
        ttk.Button(frame, text=text, command=lambda a=action: choose(lambda: a(root))).pack(
            fill="x", ipady=6, pady=(6, 0))

    ttk.Separator(frame).pack(fill="x", pady=12)
    ttk.Label(frame, text="По сети (разные компьютеры)", font=("TkDefaultFont", 10, "bold")).pack(anchor="w")
    grid = ttk.Frame(frame)
    grid.pack(fill="x", pady=(6, 0))
    ca_name, ca_port = tk.StringVar(value="УЦ-1"), tk.StringVar(value="6000")
    name, ca_address = tk.StringVar(value="Алиса"), tk.StringVar(value="192.168.0.10:6000")
    rows = [("Название УЦ", ca_name), ("Порт УЦ", ca_port), ("Имя клиента", name), ("Адрес УЦ", ca_address)]
    for row, (label, var) in enumerate(rows):
        ttk.Label(grid, text=label).grid(row=row, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(grid, textvariable=var, width=24).grid(row=row, column=1, sticky="ew", pady=1)

    def ca_server():
        open_ca_server(root, ca_name.get().strip() or "УЦ", int(ca_port.get() or 6000))

    def client():
        open_one_window(root, name.get().strip() or "Абонент", ca_address.get().strip())

    ttk.Button(frame, text="Только удостоверяющий центр (сервер)",
               command=lambda: choose(ca_server)).pack(fill="x", ipady=6, pady=(6, 0))
    ttk.Button(frame, text="Одно окно клиента", command=lambda: choose(client)).pack(fill="x", ipady=6, pady=(6, 0))


def main():
    now = datetime.now()
    seed = seed_from_time(now)                     # элемент множества SEED_SET
    primes.set_seed(seed)
    primes.seed_info = (f"время {now:%H:%M:%S.%f} → зерно {seed} "
                        f"из множества 0…{SEED_SET_SIZE - 1}")
    root = tk.Tk()
    args = sys.argv[1:]
    print("========== ПР6 удостоверяющий центр, лог ==========", flush=True)
    modes = {"--one-ca": open_one_ca, "--two-ca": open_two_cas, "--eve": open_with_eve}
    if args[:1] and args[0] in modes:
        root.withdraw()
        modes[args[0]](root)
    elif args[:1] == ["--ca"]:
        root.withdraw()
        open_ca_server(root, args[1] if len(args) > 1 else "УЦ-1", int(args[2]) if len(args) > 2 else 6000)
    elif args[:1] == ["--one"]:
        root.withdraw()
        open_one_window(root, args[1] if len(args) > 1 else "Абонент", args[2] if len(args) > 2 else None)
    else:
        show_launcher(root)
    root.mainloop()


if __name__ == "__main__":
    main()
