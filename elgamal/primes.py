"""Генерация простых чисел и тесты простоты.

Тесты:
  * пробное деление (детерминированный, для небольших n);
  * тест Ферма;
  * тест Миллера — Рабина;
  * тест Соловея — Штрассена.
Генерация: случайный старт + решето по малым простым на окне кандидатов,
затем быстрый фильтр Ферма и окончательная проверка тестами Миллера — Рабина
и Соловея — Штрассена.
"""

from .arith import isqrt, jacobi, mod_pow
from .rng import SecureRandom


def sieve_of_eratosthenes(limit: int) -> list[int]:
    """Все простые числа <= limit."""
    if limit < 2:
        return []
    is_prime = bytearray([1]) * (limit + 1)
    is_prime[0] = is_prime[1] = 0
    for i in range(2, isqrt(limit) + 1):
        if is_prime[i]:
            is_prime[i * i::i] = bytes(len(range(i * i, limit + 1, i)))
    return [i for i in range(limit + 1) if is_prime[i]]


SIEVE_LIMIT = 10_000
SMALL_PRIMES = sieve_of_eratosthenes(SIEVE_LIMIT)
_SMALL_PRIME_SET = frozenset(SMALL_PRIMES)


# --------------------------------------------------------------------------- #
#                               Тесты простоты                                #
# --------------------------------------------------------------------------- #

class PrimalityResult:
    """Результат одного теста простоты."""

    __slots__ = ("test", "is_prime", "certain", "rounds", "error_bound", "detail",
                 "inconclusive")

    def __init__(self, test: str, is_prime: bool, certain: bool, rounds: int,
                 error_bound: str, detail: str, inconclusive: bool = False) -> None:
        self.test = test
        self.is_prime = is_prime
        self.certain = certain          # True — ответ точный, False — вероятностный
        self.rounds = rounds
        self.error_bound = error_bound
        self.detail = detail
        self.inconclusive = inconclusive  # тест не смог дать ответ (не «ошибся»)

    @property
    def verdict(self) -> str:
        if not self.is_prime:
            return "составное"
        if self.inconclusive:
            return "не определено"
        return "простое" if self.certain else "вероятно простое"

    def __repr__(self) -> str:
        return f"PrimalityResult({self.test!r}, {self.verdict!r}, {self.detail!r})"


def _trivial(n: int, test: str) -> PrimalityResult | None:
    """Обработка n < 4 и чётных n, общая для всех тестов."""
    if n < 2:
        return PrimalityResult(test, False, True, 0, "0", f"{n} < 2 — не является простым")
    if n in (2, 3):
        return PrimalityResult(test, True, True, 0, "0", f"{n} — простое по определению")
    if n % 2 == 0:
        return PrimalityResult(test, False, True, 0, "0", "чётное число, делитель 2")
    return None


def trial_division_test(n: int, limit: int = 1_000_000) -> PrimalityResult:
    """Пробное деление на 2 и нечётные d <= min(sqrt(n), limit)."""
    name = "Пробное деление"
    if (r := _trivial(n, name)) is not None:
        return r
    root = isqrt(n)
    bound = min(root, limit)
    d = 3
    while d <= bound:
        if n % d == 0:
            return PrimalityResult(name, False, True, 0, "0", f"найден делитель {d}")
        d += 2
    if bound == root:
        return PrimalityResult(name, True, True, 0, "0",
                               f"нет делителей <= sqrt(n) = {root} — простое")
    return PrimalityResult(name, True, False, 0, "—",
                           f"нет делителей <= {limit}, но sqrt(n) больше — ответ "
                           "неокончательный", inconclusive=True)


def fermat_test(n: int, rounds: int, rng: SecureRandom) -> PrimalityResult:
    """Тест Ферма: для простого n и любого 1 < a < n-1  a^(n-1) ≡ 1 (mod n)."""
    name = "Тест Ферма"
    if (r := _trivial(n, name)) is not None:
        return r
    for i in range(1, rounds + 1):
        a = rng.randint(2, n - 2)
        if mod_pow(a, n - 1, n) != 1:
            return PrimalityResult(name, False, True, i, "0",
                                   f"свидетель a = {a}: a^(n-1) mod n ≠ 1")
    return PrimalityResult(name, True, False, rounds, f"≤ 2^-{rounds}*",
                           f"{rounds} оснований прошли проверку "
                           "(*числа Кармайкла обманывают тест)")


def _decompose(n: int) -> tuple[int, int]:
    """n - 1 = 2^s * d, d нечётно."""
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    return s, d


def _miller_rabin_witness(a: int, n: int, s: int, d: int) -> bool:
    """True, если a — свидетель составности n."""
    x = mod_pow(a, d, n)
    if x in (1, n - 1):
        return False
    for _ in range(s - 1):
        x = x * x % n
        if x == n - 1:
            return False
    return True


def miller_rabin_test(n: int, rounds: int, rng: SecureRandom) -> PrimalityResult:
    """Тест Миллера — Рабина (сильные псевдопростые), ошибка ≤ 4^-k."""
    name = "Тест Миллера — Рабина"
    if (r := _trivial(n, name)) is not None:
        return r
    s, d = _decompose(n)
    for i in range(1, rounds + 1):
        a = rng.randint(2, n - 2)
        if _miller_rabin_witness(a, n, s, d):
            return PrimalityResult(name, False, True, i, "0",
                                   f"свидетель a = {a} (n-1 = 2^{s}·d)")
    return PrimalityResult(name, True, False, rounds, f"≤ 2^-{2 * rounds}",
                           f"n-1 = 2^{s}·d; {rounds} оснований не стали свидетелями")


def solovay_strassen_test(n: int, rounds: int, rng: SecureRandom) -> PrimalityResult:
    """Тест Соловея — Штрассена: a^((n-1)/2) ≡ (a/n) (mod n), ошибка ≤ 2^-k."""
    name = "Тест Соловея — Штрассена"
    if (r := _trivial(n, name)) is not None:
        return r
    for i in range(1, rounds + 1):
        a = rng.randint(2, n - 2)
        j = jacobi(a, n)
        if j == 0 or mod_pow(a, (n - 1) // 2, n) != j % n:
            return PrimalityResult(name, False, True, i, "0",
                                   f"свидетель a = {a}: символ Якоби (a/n) = {j}")
    return PrimalityResult(name, True, False, rounds, f"≤ 2^-{rounds}",
                           f"{rounds} оснований удовлетворили критерию Эйлера")


def is_probable_prime(n: int, rng: SecureRandom, rounds: int = 32) -> bool:
    """Комплексная проверка: малые делители + Миллер — Рабин + Соловей — Штрассен."""
    if n < 2:
        return False
    if n in _SMALL_PRIME_SET:
        return True
    if any(n % p == 0 for p in SMALL_PRIMES):
        return False
    if n < SIEVE_LIMIT * SIEVE_LIMIT:
        return True
    return (miller_rabin_test(n, rounds, rng).is_prime
            and solovay_strassen_test(n, max(1, rounds // 4), rng).is_prime)


# --------------------------------------------------------------------------- #
#                         Генерация простых чисел                             #
# --------------------------------------------------------------------------- #

class GenerationStats:
    """Статистика процесса генерации — выводится в окне программы."""

    __slots__ = ("bits", "safe", "windows", "candidates", "sieved_out",
                 "fermat_rejected", "mr_rejected", "final_checks")

    def __init__(self, bits: int, safe: bool) -> None:
        self.bits = bits
        self.safe = safe
        self.windows = 0
        self.candidates = 0
        self.sieved_out = 0
        self.fermat_rejected = 0
        self.mr_rejected = 0
        self.final_checks: list[PrimalityResult] = []

    def lines(self) -> list[str]:
        kind = "безопасного простого p = 2q + 1" if self.safe else "простого числа"
        out = [
            f"Генерация {kind}, {self.bits} бит",
            f"  случайных стартовых точек (окон решета): {self.windows}",
            f"  рассмотрено кандидатов:                  {self.candidates}",
            f"  отсеяно решетом (простые <= {SIEVE_LIMIT}):     {self.sieved_out}",
            f"  отсеяно тестом Ферма (основание 2):      {self.fermat_rejected}",
            f"  отсеяно тестом Миллера — Рабина:         {self.mr_rejected}",
        ]
        if self.final_checks:
            out.append("  итоговая проверка найденного числа:")
            for r in self.final_checks:
                out.append(f"    • {r.test}: {r.verdict}, ошибка {r.error_bound}")
        return out


_WINDOW_SIZE = 4096
_GEN_ROUNDS = 24


def _random_odd(bits: int, rng: SecureRandom) -> int:
    """Случайное нечётное число ровно из bits бит (два старших бита = 1)."""
    n = rng.randbits(bits) | (1 << (bits - 1)) | 1
    if bits >= 2:
        n |= 1 << (bits - 2)  # гарантирует, что p*q из двух таких чисел имеет 2·bits бит
    return n


def _sieve_window(start: int, safe: bool) -> bytearray:
    """Окно кандидатов start + 2i, i ∈ [0, W). 1 — кандидат выжил после решета.

    Для safe=True отсеиваются i, у которых делится на малое простое
    либо q = start + 2i, либо p = 2q + 1.
    """
    alive = bytearray([1]) * _WINDOW_SIZE
    for pr in SMALL_PRIMES[1:]:              # 2 пропускаем: кандидаты нечётны
        inv2 = (pr + 1) // 2                 # 2^(-1) mod pr
        # q ≡ 0 (mod pr)  <=>  i ≡ -start · 2^(-1)
        i0 = (-start * inv2) % pr
        alive[i0::pr] = bytes(len(range(i0, _WINDOW_SIZE, pr)))
        if safe:
            # 2q + 1 ≡ 0 (mod pr)  <=>  q ≡ -2^(-1)  <=>  i ≡ (-2^(-1) - start) · 2^(-1)
            i1 = ((-inv2 - start) * inv2) % pr
            alive[i1::pr] = bytes(len(range(i1, _WINDOW_SIZE, pr)))
    return alive


def _small_prime(bits: int, rng: SecureRandom, safe: bool) -> tuple[int, int]:
    """Перебор для малых разрядностей (<= 20 бит) через решето Эратосфена."""
    primes = sieve_of_eratosthenes((1 << bits) - 1)
    prime_set = set(primes)
    pool = [p for p in primes if p.bit_length() == bits
            and (not safe or (p - 1) // 2 in prime_set)]
    if not pool:
        raise ValueError(f"нет {'безопасных ' if safe else ''}простых длиной {bits} бит")
    p = pool[rng.randbelow(len(pool))]
    return p, (p - 1) // 2


def _final_checks(n: int, rng: SecureRandom) -> list[PrimalityResult]:
    return [
        fermat_test(n, 16, rng),
        miller_rabin_test(n, 32, rng),
        solovay_strassen_test(n, 32, rng),
    ]


def generate_prime(bits: int, rng: SecureRandom,
                   stats: GenerationStats | None = None) -> int:
    """Случайное простое число длиной ровно bits бит."""
    if bits < 2:
        raise ValueError("разрядность должна быть >= 2")
    stats = stats or GenerationStats(bits, safe=False)
    if bits <= 20:
        p, _ = _small_prime(bits, rng, safe=False)
        stats.candidates += 1
        stats.final_checks = _final_checks(p, rng)
        return p

    while True:
        start = _random_odd(bits, rng)
        stats.windows += 1
        alive = _sieve_window(start, safe=False)
        for i in range(_WINDOW_SIZE):
            n = start + 2 * i
            if n.bit_length() != bits:
                break
            stats.candidates += 1
            if not alive[i]:
                stats.sieved_out += 1
                continue
            if mod_pow(2, n - 1, n) != 1:
                stats.fermat_rejected += 1
                continue
            if not miller_rabin_test(n, _GEN_ROUNDS, rng).is_prime:
                stats.mr_rejected += 1
                continue
            stats.final_checks = _final_checks(n, rng)
            if all(r.is_prime for r in stats.final_checks):
                return n


def generate_safe_prime(bits: int, rng: SecureRandom,
                        stats: GenerationStats | None = None) -> tuple[int, int]:
    """Безопасное простое p = 2q + 1 (q тоже простое) длиной bits бит.

    Возвращает (p, q). Для таких p порядок группы Z_p* равен 2q,
    поэтому первообразный корень находится тривиально.
    """
    if bits < 3:
        raise ValueError("разрядность безопасного простого должна быть >= 3")
    stats = stats or GenerationStats(bits, safe=True)
    if bits <= 20:
        p, q = _small_prime(bits, rng, safe=True)
        stats.candidates += 1
        stats.final_checks = _final_checks(p, rng)
        return p, q

    q_bits = bits - 1
    while True:
        start = _random_odd(q_bits, rng)
        stats.windows += 1
        alive = _sieve_window(start, safe=True)
        for i in range(_WINDOW_SIZE):
            q = start + 2 * i
            if q.bit_length() != q_bits:
                break
            stats.candidates += 1
            if not alive[i]:
                stats.sieved_out += 1
                continue
            p = 2 * q + 1
            if mod_pow(2, q - 1, q) != 1 or mod_pow(2, p - 1, p) != 1:
                stats.fermat_rejected += 1
                continue
            if not (miller_rabin_test(q, _GEN_ROUNDS, rng).is_prime
                    and miller_rabin_test(p, _GEN_ROUNDS, rng).is_prime):
                stats.mr_rejected += 1
                continue
            stats.final_checks = _final_checks(p, rng)
            if all(r.is_prime for r in stats.final_checks):
                return p, q


__all__ = [
    "GenerationStats", "PrimalityResult", "SMALL_PRIMES", "fermat_test",
    "generate_prime", "generate_safe_prime", "is_probable_prime",
    "miller_rabin_test", "sieve_of_eratosthenes",
    "solovay_strassen_test", "trial_division_test",
]
