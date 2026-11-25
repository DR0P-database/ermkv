"""
Практическая работа № 5 — протокол ЭЦП Эль-Гамаля.

Запуск:
  python main.py           окно выбора режима
  python main.py --two     сразу два окна (Алиса и Боб) на этом компьютере
  python main.py --one Имя одно окно — собеседник на другом компьютере
"""

import sys
import time
import tkinter as tk
from tkinter import ttk

import primes
from gui import PeerWindow


def open_two_windows(root):
    """Два окна в одной программе; соединяются сами через 127.0.0.1."""
    alice = PeerWindow(root, "Алиса")
    bob = PeerWindow(root, "Боб")
    width = min(900, root.winfo_screenwidth() // 2)
    height = min(640, root.winfo_screenheight() - 80)
    alice.geometry(f"{width}x{height}+0+0")
    bob.geometry(f"{width}x{height}+{width}+0")
    port = alice.start_listen(0)          # 0 — система выберет свободный порт
    bob.start_connect("127.0.0.1", port)


def open_one_window(root, name):
    window = PeerWindow(root, name)
    window.geometry("900x640")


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
    primes.set_seed(time.time_ns())      # зерно генератора случайных чисел — текущее время
    root = tk.Tk()
    args = sys.argv[1:]
    if args[:1] == ["--two"]:
        root.withdraw()
        open_two_windows(root)
    elif args[:1] == ["--one"]:
        root.withdraw()
        open_one_window(root, args[1] if len(args) > 1 else "Абонент")
    else:
        show_launcher(root)
    root.mainloop()


if __name__ == "__main__":
    main()
