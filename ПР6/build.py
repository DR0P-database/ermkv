"""Сборка ПР № 6 в один самодостаточный файл (PR6_CA.exe на Windows / PR6_CA на Linux)
через PyInstaller — запускается на чистой ОС без установленного Python.

Запуск из корня репозитория или из папки ПР6:
    pip install pyinstaller
    python ПР6/build.py              # сборка с консолью (видно общий лог journal.py)
    python ПР6/build.py --windowed   # сборка без окна консоли
"""

import os
import subprocess
import sys

PR6_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.normpath(os.path.join(PR6_DIR, ".."))
PR5_DIR = os.path.join(ROOT_DIR, "ПР5")

PR5_FILES = ("primes.py", "sha256.py", "elgamal.py", "net.py", "gui.py", "main.py")
HIDDEN_IMPORTS = (
    "primes", "sha256", "elgamal", "net", "gui",
    "pr5", "ca", "ca_net", "ca_window", "client_window", "gost_rng", "journal",
)


def main():
    windowed = "--windowed" in sys.argv[1:] or "--noconsole" in sys.argv[1:]
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name", "PR6_CA",
        "--paths", PR6_DIR,
        "--paths", PR5_DIR,
        "--distpath", os.path.join(ROOT_DIR, "dist"),
        "--workpath", os.path.join(ROOT_DIR, "build"),
        "--specpath", os.path.join(ROOT_DIR, "build"),
    ]
    if windowed:
        cmd.append("--windowed")
    for fname in PR5_FILES:
        src = os.path.join(PR5_DIR, fname)
        if not os.path.isfile(src):
            raise FileNotFoundError(f"Не найден файл ПР5: {src}")
        cmd += ["--add-data", f"{src}{os.pathsep}ПР5"]
    for mod in HIDDEN_IMPORTS:
        cmd += ["--hidden-import", mod]
    cmd.append(os.path.join(PR6_DIR, "main.py"))

    print("Запуск:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True)
    ext = ".exe" if sys.platform == "win32" else ""
    out = os.path.join(ROOT_DIR, "dist", f"PR6_CA{ext}")
    print(f"\nГотово! Собранный файл: {out}")


if __name__ == "__main__":
    main()
