"""Точка входа: выбор режима работы.

    python main.py                          окно выбора режима
    python main.py --demo                   оба абонента в одном окне
    python main.py --two-windows            два окна (Алиса и Боб) на этом компьютере
    python main.py --peer --name Алиса --listen 50505
    python main.py --peer --name Боб --connect 192.168.1.10:50505
"""

import argparse
import pathlib
import subprocess
import sys
import tkinter as tk
from tkinter import messagebox, ttk

from .common import APP_TITLE, GREY, NAMES
from .transport import DEFAULT_PORT, free_port

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]


def _endpoint(value: str) -> tuple[str, int]:
    host, sep, port = value.rpartition(":")
    if not sep or not host:
        raise argparse.ArgumentTypeError("ожидается АДРЕС:ПОРТ, например 192.168.1.10:50505")
    try:
        return host, int(port)
    except ValueError:
        raise argparse.ArgumentTypeError(f"порт должен быть числом: {port}") from None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python main.py", description=APP_TITLE)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="оба абонента в одном окне")
    mode.add_argument("--two-windows", action="store_true",
                      help="запустить два окна (Алиса и Боб) на этом компьютере")
    mode.add_argument("--peer", action="store_true", help="окно одного абонента (сеть)")
    parser.add_argument("--name", default=NAMES[0], help="имя абонента (для --peer)")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--listen", type=int, metavar="ПОРТ", help="сразу ждать подключения")
    target.add_argument("--connect", type=_endpoint, metavar="АДРЕС:ПОРТ",
                        help="сразу подключиться к собеседнику")
    parser.add_argument("--host", default="0.0.0.0",
                        help="интерфейс для --listen (127.0.0.1 — только этот компьютер)")
    parser.add_argument("--place", choices=("left", "right"), help="половина экрана для окна")
    return parser.parse_args(argv)


def spawn_two_windows() -> None:
    """Два независимых процесса — как два устройства, но соединённые через 127.0.0.1."""
    port = free_port()
    base = [sys.executable, "-m", "elgamal", "--peer"]
    subprocess.Popen([*base, "--name", NAMES[0], "--listen", str(port), "--host", "127.0.0.1",
                      "--place", "left"], cwd=PROJECT_ROOT)
    subprocess.Popen([*base, "--name", NAMES[1], "--connect", f"127.0.0.1:{port}",
                      "--place", "right"], cwd=PROJECT_ROOT)


def run_peer(name: str, listen: int | None = None, host: str = "0.0.0.0",
             connect: tuple[str, int] | None = None, place: str | None = None) -> None:
    from .peer import PeerApp
    PeerApp(name, listen=(host, listen) if listen is not None else None,
            connect=connect, place=place).mainloop()


def run_demo() -> None:
    from .demo import DemoApp
    DemoApp().mainloop()


class ModeDialog(tk.Tk):
    """Стартовое окно выбора режима."""

    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.resizable(False, False)
        self.choice: tuple[str, str] | None = None
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Big.TButton", font=("TkDefaultFont", 11, "bold"), padding=(10, 8))

        body = ttk.Frame(self, padding=18)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Протокол ЭЦП Эль-Гамаля", font=("TkDefaultFont", 15, "bold")
                  ).pack(anchor="w")
        ttk.Label(body, text="Выберите режим работы", foreground=GREY).pack(anchor="w",
                                                                           pady=(0, 12))
        self._option(body, "Демонстрация в одном окне",
                     "Оба абонента и канал связи в одном окне; атаки на канал "
                     "(искажение, повтор пакета).", "demo")
        self._option(body, "Два окна на этом компьютере",
                     "Окна Алисы и Боба — отдельные программы, соединённые через 127.0.0.1.",
                     "two")

        net = ttk.Frame(body)
        net.pack(fill="x", pady=(6, 0))
        self._option(net, "Абонент для работы по сети",
                     "Одно окно = один абонент. Второе устройство запускает программу в этом же "
                     "режиме и подключается по IP-адресу.", "peer")
        row = ttk.Frame(net)
        row.pack(fill="x", padx=(4, 0))
        ttk.Label(row, text="Имя абонента:").pack(side="left")
        self.name_var = tk.StringVar(value=NAMES[0])
        ttk.Combobox(row, textvariable=self.name_var, values=NAMES, width=16
                     ).pack(side="left", padx=6)
        ttk.Label(row, text=f"порт по умолчанию {DEFAULT_PORT}", foreground=GREY
                  ).pack(side="left")

    def _option(self, master: tk.Misc, title: str, text: str, key: str) -> None:
        frame = ttk.Frame(master)
        frame.pack(fill="x", pady=4)
        ttk.Button(frame, text=title, style="Big.TButton", width=30,
                   command=lambda: self._choose(key)).pack(side="left")
        ttk.Label(frame, text=text, wraplength=360, foreground=GREY).pack(side="left", padx=10)

    def _choose(self, key: str) -> None:
        name = " ".join(self.name_var.get().split())
        if key == "peer" and not name:
            messagebox.showerror(APP_TITLE, "Введите имя абонента.", parent=self)
            return
        self.choice = (key, name)
        self.destroy()


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    if args.demo:
        run_demo()
    elif args.two_windows:
        spawn_two_windows()
    elif args.peer:
        run_peer(" ".join(args.name.split()) or NAMES[0], args.listen, args.host,
                 args.connect, args.place)
    else:
        dialog = ModeDialog()
        dialog.mainloop()
        match dialog.choice:
            case ("demo", _):
                run_demo()
            case ("two", _):
                spawn_two_windows()
            case ("peer", name):
                run_peer(name)
