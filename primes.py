"""
Простые числа: арифметика по модулю, генератор случайных чисел,
тесты простоты и генерация простых чисел.

По условию задания библиотеки вызывать нельзя, поэтому здесь нет ни одного
import — всё написано вручную на обычных целых числах Python.
"""

# ---------------------------------------------------------------------------
# 1. Арифметика по модулю
# ---------------------------------------------------------------------------

def mod_pow(a, e, m):
    """a^e mod m. Быстрое возведение в степень (бинарный метод).

    Идём по битам показателя справа налево: если бит = 1, домножаем
    результат на текущую степень a; каждый шаг возводим a в квадрат.
    Получается ~log2(e) умножений вместо e.
    """
    result = 1
    a = a % m
    while e > 0:
        if e & 1:
            result = result * a % m
        a = a * a % m
        e >>= 1
    return result % m


def gcd(a, b):
    """Наибольший общий делитель (алгоритм Евклида)."""
    while b != 0:
        a, b = b, a % b
    return a


def mod_inverse(a, m):
    """Обратный элемент: x, такой что a*x ≡ 1 (mod m).

    Расширенный алгоритм Евклида: параллельно с остатками r ведём
    коэффициенты x, чтобы всегда выполнялось  r ≡ a*x (mod m).
    Когда остаток станет 1 — соответствующий x и есть обратный.
    """
    old_r, r = a % m, m
    old_x, x = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
    if old_r != 1:
        raise ValueError("обратного элемента нет: НОД(a, m) != 1")
    return old_x % m


def jacobi(a, n):
    """Символ Якоби (a/n) для нечётного n > 0. Возвращает -1, 0 или 1.

    Используются свойства:
      (2/n) = -1, если n ≡ 3 или 5 (mod 8);
      закон взаимности: (a/n) = -(n/a), если a ≡ n ≡ 3 (mod 4).
    """
    a = a % n
    result = 1
    while a != 0:
        while a % 2 == 0:
            a //= 2
            if n % 8 in (3, 5):
                result = -result
        a, n = n, a
        if a % 4 == 3 and n % 4 == 3:
            result = -result
        a = a % n
    return result if n == 1 else 0


# ---------------------------------------------------------------------------
# 2. Генератор псевдослучайных чисел (xorshift64*)
# ---------------------------------------------------------------------------

MASK64 = (1 << 64) - 1
_state = 0x9E3779B97F4A7C15          # начальное состояние, меняется в set_seed()


def set_seed(seed):
    """Задать начальное значение генератора (программа передаёт текущее время)."""
    global _state
    _state = (seed ^ 0x9E3779B97F4A7C15) & MASK64 or 1
    for _ in range(10):               # «прогреваем», чтобы перемешать биты
        _next64()


def _next64():
    """Следующее 64-битное число: три сдвига с XOR и умножение на константу."""
    global _state
    x = _state
    x ^= x >> 12
    x ^= (x << 25) & MASK64
    x ^= x >> 27
    _state = x
    return (x * 0x2545F4914F6CDD1D) & MASK64


def random_bits(bits):
    """Случайное число из bits бит (склеиваем куски по 64 бита)."""
    result = 0
    for _ in range((bits + 63) // 64):
        result = (result << 64) | _next64()
    return result >> ((bits + 63) // 64 * 64 - bits)


def random_range(low, high):
    """Случайное число в отрезке [low, high]."""
    size = high - low + 1
    bits = size.bit_length()
    while True:                       # отбрасываем значения вне диапазона
        r = random_bits(bits)
        if r < size:
            return low + r


# ---------------------------------------------------------------------------
# 3. Тесты простоты
# ---------------------------------------------------------------------------

def sieve(limit):
    """Решето Эратосфена: все простые числа до limit."""
    is_prime = [True] * (limit + 1)
    is_prime[0] = is_prime[1] = False
    i = 2
    while i * i <= limit:
        if is_prime[i]:
            for j in range(i * i, limit + 1, i):
                is_prime[j] = False
        i += 1
    return [i for i in range(limit + 1) if is_prime[i]]


SMALL_PRIMES = sieve(2000)


def trial_division(n):
    """Пробное деление на малые простые (до 2000).

    Возвращает найденный делитель или None. Быстро отсеивает ~85%
    случайных кандидатов, прежде чем запускать «дорогие» тесты.
    """
    for p in SMALL_PRIMES:
        if p * p > n:
            return None
        if n % p == 0:
            return p
    return None


def _small_case(n):
    """Общая обработка маленьких и чётных n. None — нужно тестировать дальше."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    return None


def fermat_test(n, rounds=10):
    """Тест Ферма.

    Малая теорема Ферма: если n простое, то a^(n-1) ≡ 1 (mod n) для любого a.
    Если нашли a, для которого это не так — n точно составное (a — свидетель).
    Слабое место: числа Кармайкла (561, 1105, …) проходят тест почти для всех a.
    Возвращает (вердикт, свидетель).
    """
    small = _small_case(n)
    if small is not None:
        return small, None
    for _ in range(rounds):
        a = random_range(2, n - 2)
        if mod_pow(a, n - 1, n) != 1:
            return False, a
    return True, None


def solovay_strassen_test(n, rounds=10):
    """Тест Соловея — Штрассена.

    Критерий Эйлера: для простого n  a^((n-1)/2) ≡ (a/n) (mod n),
    где (a/n) — символ Якоби. Для составного n не менее половины a
    нарушают равенство → ошибка за k раундов не больше 1/2^k.
    """
    small = _small_case(n)
    if small is not None:
        return small, None
    for _ in range(rounds):
        a = random_range(2, n - 2)
        j = jacobi(a, n)
        if j == 0 or mod_pow(a, (n - 1) // 2, n) != j % n:
            return False, a
    return True, None


def miller_rabin_test(n, rounds=10):
    """Тест Миллера — Рабина.

    Записываем n - 1 = 2^s · d (d нечётное). Для простого n последовательность
    a^d, a^2d, a^4d, …, a^(2^s·d) либо сразу начинается с 1, либо где-то
    содержит -1 (≡ n-1). Иначе n составное. Ошибка за k раундов ≤ 1/4^k.
    """
    small = _small_case(n)
    if small is not None:
        return small, None
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = random_range(2, n - 2)
        x = mod_pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False, a
    return True, None


def is_prime(n, rounds=20):
    """Итоговая проверка: пробное деление + Миллер — Рабин."""
    if n < 2:
        return False
    if n in SMALL_PRIMES:
        return True
    if trial_division(n) is not None:
        return False
    return miller_rabin_test(n, rounds)[0]


# ---------------------------------------------------------------------------
# 4. Генерация простых чисел
# ---------------------------------------------------------------------------

def random_odd(bits):
    """Случайное нечётное число ровно из bits бит (старший бит = 1)."""
    return random_bits(bits) | (1 << (bits - 1)) | 1


def generate_prime(bits):
    """Случайное простое число из bits бит.

    Берём случайное нечётное число → пробное деление → Миллер — Рабин.
    Не прошло — берём следующее случайное. Возвращает (простое, статистика).
    """
    stats = {"кандидатов": 0, "отсеяно делением": 0, "отсеяно Миллером — Рабиным": 0}
    while True:
        n = random_odd(bits)
        stats["кандидатов"] += 1
        if trial_division(n) is not None:
            stats["отсеяно делением"] += 1
            continue
        if not miller_rabin_test(n, 20)[0]:
            stats["отсеяно Миллером — Рабиным"] += 1
            continue
        return n, stats


def generate_safe_prime(bits):
    """«Безопасное» простое p = 2q + 1, где q тоже простое.

    Зачем: тогда p - 1 = 2·q, и мы точно знаем делители p - 1,
    а значит легко найти первообразный корень g (см. find_generator).
    Возвращает (p, q, число перебранных q).
    """
    tries = 0
    while True:
        tries += 1
        q = random_odd(bits - 1)
        p = 2 * q + 1
        # быстрый отсев: ни q, ни p не должны делиться на малые простые
        if trial_division(q) is not None or trial_division(p) is not None:
            continue
        # дешёвый тест Ферма с основанием 2, потом полноценный Миллер — Рабин
        if mod_pow(2, p - 1, p) != 1:
            continue
        if miller_rabin_test(q, 20)[0] and miller_rabin_test(p, 20)[0]:
            return p, q, tries


def find_generator(p, q):
    """Первообразный корень g по модулю p = 2q + 1.

    Порядок любого элемента делит p - 1 = 2q, т.е. равен 1, 2, q или 2q.
    g — первообразный корень (порядок 2q), если g^2 ≠ 1 и g^q ≠ 1 (mod p).
    """
    while True:
        g = random_range(2, p - 2)
        if mod_pow(g, 2, p) != 1 and mod_pow(g, q, p) != 1:
            return g
