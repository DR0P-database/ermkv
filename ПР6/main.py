"""
Практическая работа № 6 — инфраструктура открытых ключей и удостоверяющие центры.
Построена на ПР № 5 (ЭЦП и шифрование Эль-Гамаля): её модули подключаются из папки ../ПР5
без копирования (см. pr5.py).

Запуск:
  python main.py                                    окно выбора режима и способа генерации
  python main.py --hierarchy [--rng gost|lcg]       3 окна: УЦ (Корень + УЦ-1 + УЦ-2) + Алиса и Боб
  python main.py --hierarchy-eve [--rng gost|lcg]   4 окна: то же + Ева посередине (поддельный дочерний УЦ)
  python main.py --hierarchy-cas [6000]             только серверы УЦ (Корень:6000, УЦ-1:6001, УЦ-2:6002) — для сети
  python main.py --one-ca [--rng gost|lcg]          один УЦ, Алиса и Боб — его клиенты
  python main.py --two-ca [--rng gost|lcg]          два УЦ: Алиса — клиент УЦ-1, Боб — клиент УЦ-2
  python main.py --eve [--rng gost|lcg]             один УЦ, Алиса — Ева — Боб
  python main.py --ca Имя Порт                      только один Корневой/независимый УЦ (сервер)
  python main.py --sub-ca Имя Порт Адрес_Корня      только один Дочерний УЦ (сервер)
  python main.py --one Имя Адрес_УЦ [Мой_Порт]      одно окно клиента (для сети или отдельного порта)
"""

import sys
import tkinter as tk
from datetime import datetime
from tkinter import ttk

import pr5                                       # подключает модули ПР5 (Эль-Гамаль и др.) — первым!
import gost_rng
import primes                                    # из ПР5
from ca_net import best_lan_ip
from ca_window import CAWindow, HierarchyCAWindow
from client_window import EveWindow, PeerWindow

# Зерно генератора случайных чисел — как в ПР5 (время суток с точностью до микросекунды)
_pr5_main = pr5.load_main()
seed_from_time, SEED_SET_SIZE = _pr5_main.seed_from_time, _pr5_main.SEED_SET_SIZE

BITS = 256                                      # длина p у УЦ (и у ключей его клиентов)
LOCAL = "127.0.0.1"


def screen(root):
    return root.winfo_screenwidth(), root.winfo_screenheight() - 80


def start_cas(root, names):
    """Создать окна независимых УЦ и запустить их серверы. Возвращает (окна, список (имя, хост, порт))."""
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
    """Клиенты — сверху слева и справа, УЦ — снизу, Ева — по центру."""
    width, height = screen(root)
    n_clients = max(1, len(clients))
    c_width = width // n_clients
    c_height = min(560, height) if cas else min(900, height)
    for i, window in enumerate(clients):
        window.geometry(f"{c_width}x{c_height}+{i * c_width}+0")

    n_cas = max(1, len(cas))
    ca_height = min(480, max(360, height - c_height)) if clients else min(760, height - 40)
    ca_width = width // n_cas if n_cas > 1 else min(1160, width - 40)
    for i, window in enumerate(cas):
        x = i * (width // n_cas) if n_cas > 1 else (width - ca_width) // 2
        y = max(0, height - ca_height) if clients else 20
        window.geometry(f"{ca_width}x{ca_height}+{max(0, x)}+{y}")

    if eve is not None:
        eve.geometry(f"780x620+{max(0, width // 2 - 390)}+{max(0, height // 2 - 310)}")


def open_clients(root, authorities, ca_of_alice, ca_of_bob):
    alice = PeerWindow(root, "Алиса", authorities, ca_of_alice)
    bob = PeerWindow(root, "Боб", authorities, ca_of_bob)
    return alice, bob


def open_one_ca(root):
    """Один УЦ, Алиса и Боб — его клиенты (соединены напрямую)."""
    cas, authorities = start_cas(root, ["УЦ-1"])
    alice, bob = open_clients(root, authorities, 0, 0)
    port = alice.start_listen(0, auto_relisten=True)
    bob.start_connect(LOCAL, port)
    place(root, cas, [alice, bob])


def open_two_cas(root):
    """Два УЦ: Алиса — клиент УЦ-1, Боб — клиент УЦ-2."""
    cas, authorities = start_cas(root, ["УЦ-1", "УЦ-2"])
    alice, bob = open_clients(root, authorities, 0, 1)
    port = alice.start_listen(0, auto_relisten=True)
    bob.start_connect(LOCAL, port)
    place(root, cas, [alice, bob])


def open_with_eve(root):
    """Один УЦ, Алиса ⇄ Ева ⇄ Боб."""
    cas, authorities = start_cas(root, ["УЦ-1"])
    alice, bob = open_clients(root, authorities, 0, 0)
    eve = EveWindow(root, BITS)
    alice_port = alice.start_listen(0, auto_relisten=True)
    eve.connect_left(LOCAL, alice_port)
    eve_port = eve.listen_right(0)
    bob.start_connect(LOCAL, eve_port)
    place(root, cas, [alice, bob], eve)


def open_hierarchy(root, with_eve=False):
    """Локальный режим иерархии — всего 3 окна (или 4 с Евой):
      1) Окно УЦ с 3 вкладками: Корневой УЦ + Дочерний УЦ-1 + Дочерний УЦ-2 (3 реальных TCP-сервера);
      2) Окно клиента Алиса (по умолчанию Дочерний УЦ-1);
      3) Окно клиента Боб (по умолчанию Дочерний УЦ-1 — проверяем один УЦ, затем в 1 клик
         переключаем УЦ на Дочерний УЦ-2 и проверяем разные дочерние УЦ / Корень / кросс-сертификат);
      4) Опционально окно Евы посередине (поддельный дочерний УЦ).
    """
    ca_win = HierarchyCAWindow(root, BITS, base_port=0)
    alice, bob = open_clients(root, ca_win.authorities, 0, 0)

    eve = None
    if with_eve:
        eve = EveWindow(root, BITS)
        alice_port = alice.start_listen(0, auto_relisten=True)
        eve.connect_left(LOCAL, alice_port)
        eve_port = eve.listen_right(0)
        bob.start_connect(LOCAL, eve_port)
    else:
        alice_port = alice.start_listen(0, auto_relisten=True)
        bob.start_connect(LOCAL, alice_port)

    place(root, [ca_win], [alice, bob], eve)


def open_hierarchy_cas_only(root, base_port=6000):
    """Только серверы УЦ (Корневой:base_port, Дочерний УЦ-1:+1, Дочерний УЦ-2:+2) в одном окне —
    запускается на одном компьютере, клиенты подключаются с других ПК или из других окон."""
    ca_win = HierarchyCAWindow(root, BITS, base_port=base_port)
    ca_win.geometry("1120x780")


def open_ca_server(root, name, port, role="root_hierarchy", parent_address=None):
    window = CAWindow(root, name, BITS, role=role, parent_address=parent_address)
    window.start(port)
    window.geometry("980x760")


def open_one_window(root, name, ca_address=None, listen_port=None, extra_authorities=()):
    authorities = []
    if ca_address:
        host, _, port = ca_address.rpartition(":")
        if host and port:
            authorities.append(("УЦ", host, int(port)))
    for item in extra_authorities:
        if item not in authorities:
            authorities.append(item)
    window = PeerWindow(root, name, authorities)
    window.geometry("980x900")
    if listen_port is not None:
        window.start_listen(listen_port, auto_relisten=True)


def show_launcher(root, initial_rng):
    root.title("ПР № 6 — удостоверяющий центр")
    frame = ttk.Frame(root, padding=16)
    frame.pack()

    rng_var = tk.StringVar(value=initial_rng)

    def choose(action):
        gost_rng.configure_rng(rng_var.get(), BITS)
        print(f"Способ генерации ключей: {gost_rng.mode_title()}", flush=True)
        frame.destroy()
        root.withdraw()
        action()

    rng_box = ttk.LabelFrame(frame, text="Способ генерации ключей (ГСЧ)", padding=8)
    rng_box.pack(fill="x", pady=(0, 10))
    ttk.Radiobutton(rng_box, text="ЛКГ (ПР5 — время суток, без битовых операций)",
                    variable=rng_var, value=gost_rng.MODE_LCG).pack(anchor="w")
    ttk.Radiobutton(rng_box, text="ГОСТ Р 34.11-94 + системная энтропия (из gost-prak6)",
                    variable=rng_var, value=gost_rng.MODE_GOST).pack(anchor="w", pady=(2, 0))

    ttk.Label(frame, text="На этом компьютере (до 4 окон, локальные порты 127.0.0.1)",
              font=("TkDefaultFont", 10, "bold")).pack(anchor="w")
    local_modes = (
        ("Иерархия: Корневой УЦ + 2 дочерних + Алиса и Боб (3 окна)",
         lambda: open_hierarchy(root, with_eve=False)),
        ("Иерархия + Ева посередине: поддельный дочерний УЦ (4 окна)",
         lambda: open_hierarchy(root, with_eve=True)),
        ("Один УЦ: Алиса и Боб — клиенты УЦ-1", lambda: open_one_ca(root)),
        ("Два УЦ: Алиса — в УЦ-1, Боб — в УЦ-2 (кросс-сертификация)", lambda: open_two_cas(root)),
        ("Один УЦ и Ева посередине: Алиса — Ева — Боб", lambda: open_with_eve(root)),
    )
    for text, action in local_modes:
        ttk.Button(frame, text=text, command=lambda a=action: choose(a)).pack(
            fill="x", ipady=5, pady=(5, 0))

    ttk.Separator(frame).pack(fill="x", pady=12)
    ttk.Label(frame, text="По сети (разные компьютеры: на 1-м компе серверы УЦ, на остальных — клиенты)",
              font=("TkDefaultFont", 10, "bold")).pack(anchor="w")
    grid = ttk.Frame(frame)
    grid.pack(fill="x", pady=(6, 0))
    grid.columnconfigure(1, weight=1)
    base_port = tk.StringVar(value="6000")
    server_ip = tk.StringVar(value=best_lan_ip())
    client_name = tk.StringVar(value="Алиса")
    client_port = tk.StringVar(value="5001")
    rows = [
        ("Базовый порт УЦ (Корень/+1/+2)", base_port),
        ("IP компьютера с УЦ (для клиента)", server_ip),
        ("Имя клиента", client_name),
        ("Мой порт клиента (0 — не ждать)", client_port),
    ]
    for row, (label, var) in enumerate(rows):
        ttk.Label(grid, text=label).grid(row=row, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(grid, textvariable=var, width=26).grid(row=row, column=1, sticky="ew", pady=1)

    def hierarchy_server():
        open_hierarchy_cas_only(root, int(base_port.get() or 6000))

    def client():
        ip = server_ip.get().strip() or LOCAL
        bp = int(base_port.get() or 6000)
        lp_raw = client_port.get().strip()
        lp = int(lp_raw) if lp_raw and int(lp_raw) > 0 else None
        extras = [
            ("Дочерний УЦ-1", ip, bp + 1),
            ("Дочерний УЦ-2", ip, bp + 2),
            ("Корневой УЦ", ip, bp),
        ]
        open_one_window(root, client_name.get().strip() or "Абонент",
                        listen_port=lp, extra_authorities=extras)

    ttk.Button(frame, text="Серверы УЦ: Корневой + 2 дочерних (одно окно на 1-м компьютере)",
               command=lambda: choose(hierarchy_server)).pack(fill="x", ipady=5, pady=(6, 0))
    ttk.Button(frame, text="Одно окно клиента (подключается к УЦ по IP)",
               command=lambda: choose(client)).pack(fill="x", ipady=5, pady=(4, 0))


def parse_rng_arg(argv):
    """Извлечь флаг --rng lcg|gost из аргументов командной строки."""
    rng_mode = gost_rng.MODE_LCG
    rest = []
    i = 0
    while i < len(argv):
        if argv[i] == "--rng" and i + 1 < len(argv):
            rng_mode = argv[i + 1].strip().lower()
            i += 2
        elif argv[i].startswith("--rng="):
            rng_mode = argv[i].split("=", 1)[1].strip().lower()
            i += 1
        else:
            rest.append(argv[i])
            i += 1
    return rng_mode, rest


def main():
    now = datetime.now()
    seed = seed_from_time(now)                     # элемент множества SEED_SET
    primes.set_seed(seed)
    lcg_info = f"время {now:%H:%M:%S.%f} → зерно {seed} из множества 0…{SEED_SET_SIZE - 1}"
    primes.seed_info = lcg_info

    rng_mode, args = parse_rng_arg(sys.argv[1:])
    gost_rng.configure_rng(rng_mode, BITS, lcg_seed_info=lcg_info)

    root = tk.Tk()
    print("========== ПР6 удостоверяющий центр, лог ==========", flush=True)
    modes = {
        "--one-ca": open_one_ca,
        "--two-ca": open_two_cas,
        "--eve": open_with_eve,
        "--hierarchy": lambda r: open_hierarchy(r, with_eve=False),
        "--hierarchy-eve": lambda r: open_hierarchy(r, with_eve=True),
    }
    if args[:1] and args[0] in modes:
        print(f"Способ генерации ключей: {gost_rng.mode_title()}", flush=True)
        root.withdraw()
        modes[args[0]](root)
    elif args[:1] == ["--hierarchy-cas"]:
        print(f"Способ генерации ключей: {gost_rng.mode_title()}", flush=True)
        root.withdraw()
        open_hierarchy_cas_only(root, int(args[1]) if len(args) > 1 else 6000)
    elif args[:1] == ["--ca"]:
        print(f"Способ генерации ключей: {gost_rng.mode_title()}", flush=True)
        root.withdraw()
        open_ca_server(root, args[1] if len(args) > 1 else "Корневой УЦ",
                       int(args[2]) if len(args) > 2 else 6000)
    elif args[:1] == ["--sub-ca"]:
        print(f"Способ генерации ключей: {gost_rng.mode_title()}", flush=True)
        root.withdraw()
        open_ca_server(root, args[1] if len(args) > 1 else "Дочерний УЦ-1",
                       int(args[2]) if len(args) > 2 else 6001,
                       role="sub", parent_address=args[3] if len(args) > 3 else "127.0.0.1:6000")
    elif args[:1] == ["--one"]:
        print(f"Способ генерации ключей: {gost_rng.mode_title()}", flush=True)
        root.withdraw()
        listen_port = int(args[3]) if len(args) > 3 else None
        open_one_window(root, args[1] if len(args) > 1 else "Абонент",
                        args[2] if len(args) > 2 else None, listen_port)
    else:
        show_launcher(root, rng_mode)
    root.mainloop()


if __name__ == "__main__":
    main()
