"""
Подключение модулей ПР № 5 — без копирования.

ПР № 6 построена на ПР № 5 и берёт из папки ../ПР5 как есть:
  primes.py  — арифметика по модулю, генератор случайных чисел, простые числа;
  sha256.py  — хеш SHA-256;
  elgamal.py — ключи, шифрование, подпись и проверка подписи Эль-Гамаля;
  net.py     — канал TCP между окнами клиентов;
  gui.py     — общие элементы окон и окно «Простые числа»;
  main.py    — зерно генератора случайных чисел из времени суток.
Поэтому исправление в Эль-Гамале делается один раз — в ПР5 — и сразу действует в обеих работах.

Импортируется первым в точках входа ПР № 6 (main.py, test_ca.py).
Папка ПР5 добавляется В КОНЕЦ путей поиска: одноимённые файлы ПР6 (main.py) важнее.
"""

import importlib.util
import os
import sys

_MEIPASS = getattr(sys, "_MEIPASS", None)
if _MEIPASS is not None:
    PR5_DIR = os.path.join(_MEIPASS, "ПР5")
else:
    PR5_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ПР5"))

if not os.path.isfile(os.path.join(PR5_DIR, "elgamal.py")):
    raise ImportError(f"не найдена папка ПР5 с elgamal.py: {PR5_DIR}")
if PR5_DIR not in sys.path:
    sys.path.append(PR5_DIR)


def load_main():
    """main.py из ПР5 (у ПР6 свой main.py, поэтому грузим его под другим именем)."""
    spec = importlib.util.spec_from_file_location("pr5_main", os.path.join(PR5_DIR, "main.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
