"""Модульная арифметика, написанная с нуля (без pow(), math и сторонних модулей)."""


def gcd(a: int, b: int) -> int:
    """Наибольший общий делитель (алгоритм Евклида)."""
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def ext_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Расширенный алгоритм Евклида: возвращает (d, x, y), где a*x + b*y = d = НОД(a, b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """Обратный элемент a^(-1) mod m."""
    d, x, _ = ext_gcd(a % m, m)
    if d != 1:
        raise ValueError(f"{a} необратимо по модулю {m}: НОД = {d}")
    return x % m


_WINDOW = 4
_WINDOW_MASK = (1 << _WINDOW) - 1


def mod_pow(base: int, exp: int, mod: int) -> int:
    """Возведение в степень по модулю: base^exp mod mod.

    Метод «слева направо» с фиксированным окном в 4 бита
    (2^k-арный метод): 4 возведения в квадрат + 1 умножение на тетраду.
    """
    if mod <= 0:
        raise ValueError("модуль должен быть положительным")
    if mod == 1:
        return 0
    if exp < 0:
        return mod_pow(mod_inverse(base, mod), -exp, mod)
    base %= mod
    if exp < 16:
        result = 1
        for _ in range(exp):
            result = result * base % mod
        return result

    table = [1] * (1 << _WINDOW)
    for i in range(1, 1 << _WINDOW):
        table[i] = table[i - 1] * base % mod

    shift = ((exp.bit_length() + _WINDOW - 1) // _WINDOW - 1) * _WINDOW
    result = 1
    while shift >= 0:
        for _ in range(_WINDOW):
            result = result * result % mod
        digit = (exp >> shift) & _WINDOW_MASK
        if digit:
            result = result * table[digit] % mod
        shift -= _WINDOW
    return result


def jacobi(a: int, n: int) -> int:
    """Символ Якоби (a/n) для нечётного n > 0."""
    if n <= 0 or n % 2 == 0:
        raise ValueError("n должно быть нечётным положительным")
    a %= n
    result = 1
    while a:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a %= n
    return result if n == 1 else 0


def iroot(n: int, k: int) -> int:
    """Целая часть корня k-й степени из n (метод Ньютона)."""
    if n < 0 or k < 1:
        raise ValueError("ожидается n >= 0, k >= 1")
    if n < 2 or k == 1:
        return n
    x = 1 << ((n.bit_length() + k - 1) // k)  # заведомо не меньше корня
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            return x
        x = y


def isqrt(n: int) -> int:
    """Целая часть квадратного корня."""
    return iroot(n, 2)


def int_to_bytes(value: int, length: int | None = None) -> bytes:
    """Число -> байты (big-endian)."""
    if length is None:
        length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big")


def bytes_to_int(data: bytes) -> int:
    """Байты (big-endian) -> число."""
    return int.from_bytes(data, "big")
