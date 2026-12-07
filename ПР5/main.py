"""
Практическая работа № 5 — протокол ЭЦП Эль-Гамаля.

Запуск:
  python main.py           окно выбора режима
  python main.py --two     сразу два окна (Алиса и Боб) на этом компьютере
  python main.py --eve     три окна: Алиса — Ева — Боб (атака посередине)
  python main.py --one Имя одно окно — собеседник на другом компьютере
"""

import sys
import tkinter as tk
from datetime import datetime
from tkinter import ttk

import primes
from gui import EveWindow, PeerWindow


# Множество, из которого берётся зерно генератора случайных чисел:
# момент времени внутри суток с точностью до микросекунды, то есть целое
# число от 0 (00:00:00.000000) до 86 399 999 999 (23:59:59.999999).
SEED_SET_SIZE = 24 * 60 * 60 * 1000000          # 86 400 000 000 значений
SEED_SET = range(SEED_SET_SIZE)                 # само множество {0, 1, …, 86 399 999 999}


def seed_from_time(now):
    """Время суток → номер микросекунды от полуночи."""
    seed = ((now.hour * 60 + now.minute) * 60 + now.second) * 1000000 + now.microsecond
    if seed not in SEED_SET:
        raise ValueError(f"зерно {seed} не входит в множество 0…{SEED_SET_SIZE - 1}")
    return seed


def open_two_windows(root):
    """Два окна в одной программе; соединяются сами через 127.0.0.1."""
    alice = PeerWindow(root, "Алиса")
    bob = PeerWindow(root, "Боб")
    width = min(960, root.winfo_screenwidth() // 2)
    height = min(820, root.winfo_screenheight() - 80)
    alice.geometry(f"{width}x{height}+0+0")
    bob.geometry(f"{width}x{height}+{width}+0")
    port = alice.start_listen(0)          # 0 — система выберет свободный порт
    bob.start_connect("127.0.0.1", port)


def open_three_windows(root):
    """Алиса и Боб соединены не напрямую, а через Еву:  Алиса ⇄ Ева ⇄ Боб."""
    alice = PeerWindow(root, "Алиса")
    bob = PeerWindow(root, "Боб")
    eve = EveWindow(root)
    width = min(960, root.winfo_screenwidth() // 2)
    height = min(820, root.winfo_screenheight() - 80)
    alice.geometry(f"{width}x{height}+0+0")
    bob.geometry(f"{width}x{height}+{width}+0")
    # Ева — по центру снизу, поверх окон (отправка Боба и приём Алисы остаются видны)
    eve.geometry(f"660x450+{width - 330}+{max(0, root.winfo_screenheight() - 520)}")
    alice_port = alice.start_listen(0)
    eve.connect_left("127.0.0.1", alice_port)      # Ева подключается к Алисе…
    eve_port = eve.listen_right(0)
    bob.start_connect("127.0.0.1", eve_port)       # …а Боб думает, что подключается к Алисе


def open_one_window(root, name):
    window = PeerWindow(root, name)
    window.geometry("960x820")


def show_launcher(root):
    root.title("ЭЦП Эль-Гамаля")
    frame = ttk.Frame(root, padding=16)
    frame.pack()

    def choose(action):
        frame.destroy()
        root.withdraw()
        action()

    ttk.Button(frame, text="Два окна на этом компьютере",
               command=lambda: choose(lambda: open_two_windows(root))).pack(fill="x", ipady=6)
    ttk.Button(frame, text="Три окна: Алиса — Ева — Боб",
               command=lambda: choose(lambda: open_three_windows(root))).pack(fill="x", ipady=6, pady=(6, 0))
    ttk.Separator(frame).pack(fill="x", pady=12)
    name = tk.StringVar(value="Алиса")
    row = ttk.Frame(frame)
    row.pack(fill="x")
    ttk.Label(row, text="Имя").pack(side="left")
    ttk.Entry(row, textvariable=name).pack(side="left", fill="x", expand=True, padx=(6, 0))
    ttk.Button(frame, text="Одно окно (работа по сети)",
               command=lambda: choose(lambda: open_one_window(root, name.get().strip() or "Абонент"))
               ).pack(fill="x", ipady=6, pady=(6, 0))


def main():
    now = datetime.now()
    seed = seed_from_time(now)                     # элемент множества SEED_SET
    primes.set_seed(seed)
    primes.seed_info = (f"время {now:%H:%M:%S.%f} → зерно {seed} "
                        f"из множества 0…{SEED_SET_SIZE - 1}")
    root = tk.Tk()
    args = sys.argv[1:]
    if args[:1] == ["--two"]:
        root.withdraw()
        open_two_windows(root)
    elif args[:1] == ["--eve"]:
        root.withdraw()
        open_three_windows(root)
    elif args[:1] == ["--one"]:
        root.withdraw()
        open_one_window(root, args[1] if len(args) > 1 else "Абонент")
    else:
        show_launcher(root)
    root.mainloop()


if __name__ == "__main__":
    main()
