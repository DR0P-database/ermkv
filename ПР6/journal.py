# Общий лог в консоль: все окна (УЦ, Алиса, Боб, Ева) пишут сюда,
# чтобы в одном месте было видно, что происходит и что куда отправляется.

import threading
import time

lock = threading.Lock()   # пишем из разных потоков, чтобы строчки не перемешались


def cut(n):
    # длинные числа обрезаем, иначе в консоли ничего не видно (полностью они есть в окнах)
    s = str(n)
    if len(s) > 16:
        return s[:6] + "..." + s[-4:]
    return s


def log(who, msg):
    with lock:
        print("[" + time.strftime("%H:%M:%S") + "] " + who + ": " + msg, flush=True)
