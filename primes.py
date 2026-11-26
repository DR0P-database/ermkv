"""
Простые числа: арифметика по модулю, генератор случайных чисел,
тесты простоты и генерация простых чисел.

По условию задания библиотеки вызывать нельзя, поэтому здесь нет ни одного
import — всё написано вручную на обычных целых числах Python.

Почти все функции принимают необязательный список log: если он передан,
в него построчно записывается ход вычислений (его показывает окно программы).
"""

def note(log, line):
    """Записать строку в журнал хода вычислений (если журнал ведётся)."""
    if log is not None:
        log.append(line)


def short(n):
    """Длинное число коротко — для журнала: 12345678…654321."""
    s = str(n)
    return s if len(s) <= 20 else f"{s[:8]}…{s[-6:]}"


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

# 600000787 · 1200001573 · 1800002359 — число Кармайкла: составное,
# но тест Ферма почти для любого основания считает его простым.
CARMICHAEL = 1296005097246682578520326409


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


def _small_case(n, log):
    """Общая обработка маленьких и чётных n. None — нужно тестировать дальше."""
    if n < 2:
        verdict = False
    elif n in (2, 3):
        verdict = True
    elif n % 2 == 0:
        verdict = False
    else:
        return None
    note(log, f"  n = {n}: {'простое' if verdict else 'не простое'} без вычислений")
    return verdict


def _residue(v, n):
    """Остаток по модулю n для журнала: 1, −1 (то есть n − 1) или само число."""
    if v == 1:
        return "1"
    if v == n - 1:
        return "−1"
    return short(v)


def fermat_test(n, rounds=10, log=None):
    """Тест Ферма.

    Малая теорема Ферма: если n простое, то a^(n-1) ≡ 1 (mod n) для любого a.
    Если нашли a, для которого это не так — n точно составное (a — свидетель).
    Слабое место: числа Кармайкла (561, 1105, …) проходят тест почти для всех a.
    Возвращает (вердикт, свидетель).
    """
    small = _small_case(n, log)
    if small is not None:
        return small, None
    for i in range(1, rounds + 1):
        a = random_range(2, n - 2)
        v = mod_pow(a, n - 1, n)
        if v != 1:
            note(log, f"  раунд {i}: a = {short(a)}   a^(n−1) mod n = {_residue(v, n)} ≠ 1  → СОСТАВНОЕ")
            return False, a
        note(log, f"  раунд {i}: a = {short(a)}   a^(n−1) mod n = 1  ✔")
    note(log, "  итог: вероятно простое")
    return True, None


def solovay_strassen_test(n, rounds=10, log=None):
    """Тест Соловея — Штрассена.

    Критерий Эйлера: для простого n  a^((n-1)/2) ≡ (a/n) (mod n),
    где (a/n) — символ Якоби. Для составного n не менее половины a
    нарушают равенство → ошибка за k раундов не больше 1/2^k.
    """
    small = _small_case(n, log)
    if small is not None:
        return small, None
    for i in range(1, rounds + 1):
        a = random_range(2, n - 2)
        j = jacobi(a, n)
        v = mod_pow(a, (n - 1) // 2, n)
        line = f"  раунд {i}: a = {short(a)}   (a/n) = {j}   a^((n−1)/2) mod n = {_residue(v, n)}"
        if j == 0 or v != j % n:
            note(log, line + "  не равны → СОСТАВНОЕ")
            return False, a
        note(log, line + "  ✔")
    note(log, f"  итог: вероятно простое (ошибка ≤ 1/2^{rounds})")
    return True, None


def miller_rabin_test(n, rounds=10, log=None):
    """Тест Миллера — Рабина.

    Записываем n - 1 = 2^s · d (d нечётное). Для простого n последовательность
    a^d, a^2d, a^4d, …, a^(2^(s-1)·d) либо начинается с 1, либо где-то
    содержит -1 (≡ n-1). Иначе n составное. Ошибка за k раундов ≤ 1/4^k.
    """
    small = _small_case(n, log)
    if small is not None:
        return small, None
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    note(log, f"  n − 1 = 2^{s} · d,  d = {short(d)}")
    for i in range(1, rounds + 1):
        a = random_range(2, n - 2)
        x = mod_pow(a, d, n)
        chain = [x]                               # a^d, a^2d, a^4d, …
        if x != 1 and x != n - 1:
            for _ in range(s - 1):
                x = x * x % n
                chain.append(x)
                if x == n - 1:
                    break
        shown = chain if len(chain) <= 5 else chain[:3] + ["…"] + chain[-1:]
        line = (f"  раунд {i}: a = {short(a)}   a^d, a^2d, … = "
                + ", ".join(v if v == "…" else _residue(v, n) for v in shown))
        if chain[0] != 1 and chain[-1] != n - 1:
            note(log, line + "  — нет ни 1 в начале, ни −1 → СОСТАВНОЕ")
            return False, a
        note(log, line + "  ✔")
    note(log, f"  итог: вероятно простое (ошибка ≤ 1/4^{rounds})")
    return True, None


TESTS = [("Тест Ферма", fermat_test),
         ("Тест Соловея — Штрассена", solovay_strassen_test),
         ("Тест Миллера — Рабина", miller_rabin_test)]


def check_prime(n, rounds=5, log=None):
    """Проверить n пробным делением и всеми тремя тестами, записывая ход в log.

    Возвращает словарь {название: (вердикт, свидетель/делитель)}.
    У пробного деления вердикт None значит «делением не решить, n слишком большое».
    """
    note(log, "Пробное деление на простые до 2000:")
    divisor = trial_division(n) if n >= 2 else None
    if n < 2:
        verdict, text = False, "n < 2 — не простое"
    elif divisor is not None:
        verdict, text = False, f"делится на {divisor} → СОСТАВНОЕ"
    elif n < 2000 ** 2:
        verdict, text = True, "делителей нет, а n < 2000² → простое"
    else:
        verdict, text = None, f"делителей нет (проверено {len(SMALL_PRIMES)} простых) ✔"
    note(log, "  " + text)
    results = {"Пробное деление": (verdict, divisor)}
    for name, test in TESTS:
        note(log, name + ":")
        results[name] = test(n, rounds, log)
    return results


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


def _note_candidate(log, number, text):
    """В журнал пишем только первые кандидаты, иначе их будут тысячи строк."""
    if number <= 5:
        note(log, f"  кандидат {number}: {text}")
    elif number == 6:
        note(log, "  …")


def _note_stats(log, stats):
    note(log, f"Всего кандидатов: {stats['кандидатов']}")
    for reason, count in stats.items():
        if reason != "кандидатов":
            note(log, f"  {reason}: {count}")


def generate_prime(bits, log=None):
    """Случайное простое число из bits бит.

    Берём случайное нечётное число → пробное деление → Миллер — Рабин.
    Не прошло — берём следующее случайное. Возвращает (простое, статистика).
    """
    note(log, f"Ищем простое число длиной {bits} бит:")
    stats = {"кандидатов": 0, "отсеяно делением": 0, "отсеяно Миллером — Рабиным": 0}
    while True:
        n = random_odd(bits)
        stats["кандидатов"] += 1
        number = stats["кандидатов"]
        divisor = trial_division(n)
        if divisor is not None:
            stats["отсеяно делением"] += 1
            _note_candidate(log, number, f"{short(n)} — делится на {divisor}")
        elif not miller_rabin_test(n, 20)[0]:
            stats["отсеяно Миллером — Рабиным"] += 1
            _note_candidate(log, number, f"{short(n)} — Миллер — Рабин: составное")
        else:
            note(log, f"  кандидат {number}: {short(n)} — простое ✔")
            _note_stats(log, stats)
            return n, stats


def generate_safe_prime(bits, log=None):
    """«Безопасное» простое p = 2q + 1, где q тоже простое.

    Зачем: тогда p - 1 = 2·q, и мы точно знаем делители p - 1,
    а значит легко найти первообразный корень g (см. find_generator).
    Возвращает (p, q, статистика перебора).
    """
    note(log, f"Ищем p = 2q + 1 длиной {bits} бит, где q и p оба простые:")
    stats = {"кандидатов": 0, "отсеяно делением": 0, "отсеяно тестом Ферма": 0,
             "отсеяно Миллером — Рабиным": 0}
    while True:
        stats["кандидатов"] += 1
        number = stats["кандидатов"]
        q = random_odd(bits - 1)
        p = 2 * q + 1
        dq, dp = trial_division(q), trial_division(p)
        # быстрый отсев: ни q, ни p не должны делиться на малые простые
        if dq is not None or dp is not None:
            stats["отсеяно делением"] += 1
            reason = f"q делится на {dq}" if dq is not None else f"p = 2q + 1 делится на {dp}"
        # дешёвый тест Ферма с основанием 2, потом полноценный Миллер — Рабин
        elif mod_pow(2, p - 1, p) != 1:
            stats["отсеяно тестом Ферма"] += 1
            reason = "тест Ферма: 2^(p−1) mod p ≠ 1"
        elif not (miller_rabin_test(q, 20)[0] and miller_rabin_test(p, 20)[0]):
            stats["отсеяно Миллером — Рабиным"] += 1
            reason = "Миллер — Рабин: составное"
        else:
            note(log, f"  кандидат {number}: q = {short(q)} — q и p простые ✔")
            _note_stats(log, stats)
            return p, q, stats
        _note_candidate(log, number, f"q = {short(q)} — {reason}")


def find_generator(p, q, log=None):
    """Первообразный корень g по модулю p = 2q + 1.

    Порядок любого элемента делит p - 1 = 2q, т.е. равен 1, 2, q или 2q.
    g — первообразный корень (порядок 2q), если g^2 ≠ 1 и g^q ≠ 1 (mod p).
    """
    while True:
        g = random_range(2, p - 2)
        g2, gq = mod_pow(g, 2, p), mod_pow(g, q, p)
        line = f"  g = {short(g)}:  g² mod p = {_residue(g2, p)},  g^q mod p = {_residue(gq, p)}"
        if g2 != 1 and gq != 1:
            note(log, line + "  — оба ≠ 1 ✔")
            return g
        note(log, line + "  — не подходит")
