"""
Автотесты. Запуск:  python -m unittest -v

Здесь (и только здесь) используются встроенные pow() и hashlib —
как эталон, с которым сравниваются наши собственные реализации.
"""

import hashlib
import io
import queue
import tokenize
import unittest
from datetime import datetime

import elgamal
import main
import primes
from net import Connection
from sha256 import sha256

KNOWN_PRIMES = [2, 3, 5, 7, 11, 13, 97, 7919, 104729, 2 ** 31 - 1, 2 ** 61 - 1, 2 ** 127 - 1]
COMPOSITES = [1, 4, 9, 15, 91, 7917, 2 ** 32 + 1, (2 ** 31 - 1) * (2 ** 61 - 1)]
CARMICHAEL_SMALL = [561, 1105, 1729, 2465, 2821, 6601, 8911]
CARMICHAEL_BIG = 600000787 * 1200001573 * 1800002359


class ArithmeticTests(unittest.TestCase):
    def setUp(self):
        primes.set_seed(12345)

    def test_mod_pow_matches_builtin(self):
        for _ in range(200):
            m = primes.random_odd(200)
            a, e = primes.random_below(2 ** 220), primes.random_below(2 ** 150)
            self.assertEqual(primes.mod_pow(a, e, m), pow(a, e, m))
        self.assertEqual(primes.mod_pow(5, 0, 7), 1)
        self.assertEqual(primes.mod_pow(3, 13, 23), 9)

    def test_gcd_and_inverse(self):
        self.assertEqual(primes.gcd(240, 46), 2)
        self.assertEqual(primes.mod_inverse(17, 3120), 2753)
        with self.assertRaises(ValueError):
            primes.mod_inverse(6, 9)

    def test_jacobi_equals_euler_criterion_for_prime(self):
        p = 1009
        for a in range(1, p):
            euler = pow(a, (p - 1) // 2, p)
            self.assertEqual(primes.jacobi(a, p) % p, euler)
        self.assertEqual(primes.jacobi(6, 15), 0)

    def test_random_range_bounds(self):
        values = {primes.random_range(3, 7) for _ in range(500)}
        self.assertEqual(values, {3, 4, 5, 6, 7})
        for bits in (2, 3, 77, 255):
            n = primes.random_odd(bits)
            self.assertEqual(n.bit_length(), bits)
            self.assertEqual(n % 2, 1)

    def test_random_is_roughly_uniform(self):
        counts = [0] * 10
        for _ in range(20000):
            counts[primes.random_below(10)] += 1
        self.assertTrue(all(1700 < c < 2300 for c in counts), counts)

    def test_generator_constants(self):
        M, A = primes.LCG_M, primes.LCG_A
        self.assertEqual(M, 2 ** 61 - 1)
        self.assertTrue(primes.is_prime(M))
        # A — первообразный корень по модулю M  ⇒  период генератора M − 1
        factors = [2, 3, 5, 7, 11, 13, 31, 41, 61, 151, 331, 1321]
        rest = M - 1
        for f in factors:
            while rest % f == 0:
                rest //= f
        self.assertEqual(rest, 1)                         # это все простые делители M − 1
        for f in factors:
            self.assertNotEqual(pow(A, (M - 1) // f, M), 1)
        fixed = primes.LCG_FIXED
        self.assertEqual((A * fixed + primes.LCG_C) % M, fixed)

    def test_sets_are_checked(self):
        self.assertEqual(primes.STATE_SET, range(2 ** 61 - 1))
        self.assertLessEqual(main.SEED_SET_SIZE, len(primes.STATE_SET))   # зёрна ⊂ состояния
        with self.assertRaises(ValueError):
            primes.set_seed(2 ** 61)                                   # вне множества состояний
        with self.assertRaises(ValueError):
            primes.check_in(10, range(3, 8), "x")
        self.assertEqual(primes.check_in(5, range(3, 8), "x"), 5)
        self.assertIn(primes.next_number(), primes.STATE_SET)

    def test_same_seed_same_numbers(self):
        primes.set_seed(42)
        first = [primes.next_number() for _ in range(5)]
        primes.set_seed(42)
        self.assertEqual([primes.next_number() for _ in range(5)], first)
        primes.set_seed(43)
        self.assertNotEqual([primes.next_number() for _ in range(5)], first)

    def test_seed_from_time_of_day(self):
        self.assertEqual(main.seed_from_time(datetime(2026, 1, 1, 0, 0, 0, 0)), 0)
        self.assertEqual(main.seed_from_time(datetime(2026, 1, 1, 23, 59, 59, 999999)),
                         main.SEED_SET_SIZE - 1)
        self.assertEqual(main.SEED_SET_SIZE, 86400000000)
        self.assertEqual(len(main.SEED_SET), main.SEED_SET_SIZE)
        self.assertIn(main.seed_from_time(datetime.now()), main.SEED_SET)

    def test_no_bit_operations_in_crypto_code(self):
        """В primes.py и elgamal.py нет xor, and, or, not и сдвигов — только арифметика."""
        forbidden = {"^", "&", "|", "~", "<<", ">>", "^=", "&=", "|=", "<<=", ">>="}
        for name in ("primes.py", "elgamal.py"):
            with open(name, encoding="utf-8") as f:
                tokens = tokenize.generate_tokens(io.StringIO(f.read()).readline)
                used = {tok.string for tok in tokens if tok.type == tokenize.OP} & forbidden
            self.assertEqual(used, set(), name)

    def test_sha256_matches_hashlib(self):
        for data in [b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64, b"x" * 1000,
                     "Привет, Боб!".encode("utf-8")]:
            expected = int.from_bytes(hashlib.sha256(data).digest(), "big")
            self.assertEqual(sha256(data), expected)


class PrimalityTests(unittest.TestCase):
    TESTS = [primes.fermat_test, primes.solovay_strassen_test, primes.miller_rabin_test]

    def setUp(self):
        primes.set_seed(777)

    def test_primes_pass_all_tests(self):
        for n in KNOWN_PRIMES:
            for test in self.TESTS:
                self.assertTrue(test(n, 10)[0], f"{test.__name__}({n})")
            self.assertTrue(primes.is_prime(n))

    def test_composites_fail_all_tests(self):
        for n in COMPOSITES:
            for test in self.TESTS:
                self.assertFalse(test(n, 10)[0], f"{test.__name__}({n})")
            self.assertFalse(primes.is_prime(n))

    def test_fermat_witness(self):
        ok, a = primes.fermat_test(91, 10)
        self.assertFalse(ok)
        self.assertNotEqual(pow(a, 90, 91), 1)     # свидетель действительно нарушает теорему Ферма

    def test_carmichael_numbers(self):
        for n in CARMICHAEL_SMALL:
            self.assertFalse(primes.miller_rabin_test(n, 10)[0])
            self.assertFalse(primes.solovay_strassen_test(n, 10)[0])
        # У большого числа Кармайкла почти все основания взаимно просты с n,
        # поэтому тест Ферма его пропускает, а Миллер — Рабин ловит.
        self.assertTrue(primes.fermat_test(CARMICHAEL_BIG, 10)[0])
        self.assertFalse(primes.miller_rabin_test(CARMICHAEL_BIG, 10)[0])
        self.assertFalse(primes.solovay_strassen_test(CARMICHAEL_BIG, 10)[0])

    def test_matches_sieve_for_small_numbers(self):
        sieve = set(primes.sieve(3000))
        for n in range(3000):
            self.assertEqual(primes.miller_rabin_test(n, 10)[0], n in sieve, n)

    def test_generate_prime(self):
        for bits in (64, 128, 256):
            p, stats = primes.generate_prime(bits)
            self.assertEqual(p.bit_length(), bits)
            self.assertTrue(primes.is_prime(p))
            self.assertEqual(pow(3, p - 1, p), 1)
            self.assertGreaterEqual(stats["кандидатов"], 1)

    def test_check_prime_log(self):
        log = []
        results = primes.check_prime(primes.CARMICHAEL, 5, log)
        self.assertTrue(results["Тест Ферма"][0])              # Ферма обманут
        self.assertFalse(results["Тест Миллера — Рабина"][0])  # Миллер — Рабин — нет
        self.assertIsNone(results["Пробное деление"][0])
        self.assertEqual(primes.check_prime(91, 5)["Пробное деление"], (False, 7))
        self.assertTrue(any("раунд 1" in line for line in log))

    def test_safe_prime_and_generator(self):
        p, q, _ = primes.generate_safe_prime(128)
        self.assertEqual(p, 2 * q + 1)
        self.assertTrue(primes.is_prime(p) and primes.is_prime(q))
        g = primes.find_generator(p, q)
        self.assertNotEqual(pow(g, q, p), 1)
        self.assertNotEqual(pow(g, 2, p), 1)


class ElGamalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        primes.set_seed(2024)
        cls.alice = elgamal.generate_keys(256)
        cls.bob = elgamal.generate_keys(256)
        cls.eve = elgamal.generate_keys(256)

    def public(self, keys):
        return elgamal.public_keys_from_text(elgamal.public_keys_to_text(keys))

    def test_keys(self):
        a = self.alice
        self.assertEqual(a.p.bit_length(), 256)
        self.assertEqual(a.p, 2 * a.q + 1)
        self.assertEqual(a.y_sign, pow(a.g, a.x_sign, a.p))
        self.assertEqual(a.y_enc, pow(a.g, a.x_enc, a.p))
        text = elgamal.public_keys_to_text(a)
        self.assertNotIn(str(a.x_sign), text)               # секретные ключи не уходят по сети
        self.assertNotIn(str(a.x_enc), text)
        pub = self.public(a)
        self.assertIsNone(pub.x_sign)
        self.assertIsNone(pub.x_enc)
        self.assertEqual((pub.p, pub.g, pub.y_sign, pub.y_enc), (a.p, a.g, a.y_sign, a.y_enc))

    def test_bad_public_keys_rejected(self):
        with self.assertRaises(ValueError):
            elgamal.public_keys_from_text("p = 100\ng = 3\ny_sign = 5\ny_enc = 7")

    def test_text_numbers_roundtrip(self):
        p = self.alice.p
        for text in ["a", "Привет, мир!", "\x00\x00zero", "😀 эмодзи", "длинный текст " * 50]:
            numbers = elgamal.text_to_numbers(text, p)
            self.assertTrue(all(0 < m < p for m in numbers))
            self.assertEqual(elgamal.numbers_to_text(numbers), text)

    def test_encrypt_decrypt(self):
        text = "Секретное сообщение для Боба. " * 5
        blocks = elgamal.encrypt(text, self.public(self.bob))
        self.assertEqual(elgamal.decrypt(blocks, self.bob), text)
        self.assertNotEqual(elgamal.decrypt(blocks, self.eve), text)    # чужой ключ не подходит
        self.assertEqual(elgamal.blocks_from_text(elgamal.blocks_to_text(blocks)), blocks)

    def test_same_text_gives_different_encryption(self):
        bob = self.public(self.bob)
        self.assertNotEqual(elgamal.encrypt("Да", bob), elgamal.encrypt("Да", bob))

    def test_hash_is_256_bit_sha256(self):
        text = "Перевести 100 рублей"
        H = elgamal.hash_message(text)
        self.assertEqual(elgamal.hash_hex(H), hashlib.sha256(text.encode("utf-8")).hexdigest())
        self.assertEqual(len(elgamal.hash_hex(H)) * 4, 256)
        self.assertEqual(len(elgamal.hash_hex(elgamal.hash_message("x"))), 64)

    def test_sign_verify(self):
        text = "Перевести 100 рублей"
        H, sig = elgamal.sign(text, self.alice)
        self.assertEqual(H, elgamal.hash_message(text))     # подпись ставится на хеш
        alice_pub = self.public(self.alice)
        self.assertTrue(elgamal.verify(text, sig, alice_pub))
        self.assertFalse(elgamal.verify("Перевести 900 рублей", sig, alice_pub))   # текст изменён
        self.assertFalse(elgamal.verify(text, sig, self.public(self.eve)))          # не тот ключ
        r, s = sig
        self.assertFalse(elgamal.verify(text, (r, s + 1), alice_pub))              # подпись изменена
        self.assertFalse(elgamal.verify(text, (0, s), alice_pub))

    def test_packet_roundtrip_and_broken_packet(self):
        blocks = elgamal.encrypt("строка 1\nстрока 2", self.public(self.bob))
        H, sig = elgamal.sign("строка 1\nстрока 2", self.alice)
        packet = elgamal.packet_to_text(elgamal.blocks_to_text(blocks), elgamal.hash_hex(H), sig)
        encrypted, hash_text, sig2 = elgamal.packet_from_text(packet)
        self.assertEqual((elgamal.blocks_from_text(encrypted), hash_text, sig2),
                         (blocks, elgamal.hash_hex(H), sig))
        with self.assertRaises(ValueError):
            elgamal.packet_from_text("какой-то мусор")
        with self.assertRaises(ValueError):
            elgamal.blocks_from_text("1 2 3")

    # --- полный протокол: Алиса подписывает и шифрует, Боб расшифровывает и проверяет ---

    def alice_sends(self, signed_text, sent_text=None, sign_keys=None):
        H, sig = elgamal.sign(signed_text, sign_keys or self.alice)
        blocks = elgamal.encrypt(sent_text or signed_text, self.public(self.bob))
        return elgamal.packet_to_text(elgamal.blocks_to_text(blocks), elgamal.hash_hex(H), sig)

    def bob_receives(self, packet):
        """То же, что делает окно получателя: (текст, хеш совпал, подпись верна)."""
        encrypted, hash_text, sig = elgamal.packet_from_text(packet)
        text = elgamal.decrypt(elgamal.blocks_from_text(encrypted), self.bob)
        hash_ok = elgamal.hash_hex(elgamal.hash_message(text)) == hash_text
        return text, hash_ok, elgamal.verify(text, sig, self.public(self.alice))

    def test_honest_protocol(self):
        self.assertEqual(self.bob_receives(self.alice_sends("Встречаемся в 10:00")),
                         ("Встречаемся в 10:00", True, True))

    def test_eve_cannot_read(self):
        packet = self.alice_sends("Встречаемся в 10:00")
        encrypted = elgamal.packet_from_text(packet)[0]
        self.assertNotIn("10:00", packet)
        self.assertNotEqual(elgamal.decrypt(elgamal.blocks_from_text(encrypted), self.eve), "Встречаемся в 10:00")

    def test_attack_sender_foreign_key(self):
        a = self.alice
        fake = elgamal.Keys(a.p, a.q, a.g, None, None, x_sign=primes.random_range(2, a.p - 2))
        _, hash_ok, sign_ok = self.bob_receives(self.alice_sends("Встречаемся в 10:00", sign_keys=fake))
        self.assertEqual((hash_ok, sign_ok), (True, False))

    def test_attack_sender_signs_other_text(self):
        text, hash_ok, sign_ok = self.bob_receives(
            self.alice_sends("Перевести 100 рублей", sent_text="Перевести 900 рублей"))
        self.assertEqual((text, hash_ok, sign_ok), ("Перевести 900 рублей", False, False))

    def test_attack_middle_substitutes_text(self):
        _, _, sig = elgamal.packet_from_text(self.alice_sends("Перевести 100 рублей"))
        # Ева шифрует свой текст открытым ключом Боба и пересчитывает хеш, подпись оставляет
        new = "Перевести 900 рублей на счёт 6666"
        blocks = elgamal.encrypt(new, self.public(self.bob))
        packet = elgamal.packet_to_text(elgamal.blocks_to_text(blocks),
                                        elgamal.hash_hex(elgamal.hash_message(new)), sig)
        self.assertEqual(self.bob_receives(packet), (new, True, False))

    def test_attack_middle_damages_encrypted_text(self):
        encrypted, hash_text, sig = elgamal.packet_from_text(self.alice_sends("Встречаемся в 10:00"))
        a, b = encrypted.splitlines()[0].split()
        damaged = elgamal.packet_to_text(f"{a} {int(b) + 1}", hash_text, sig)
        text, hash_ok, sign_ok = self.bob_receives(damaged)
        self.assertNotEqual(text, "Встречаемся в 10:00")
        self.assertEqual((hash_ok, sign_ok), (False, False))

    def test_trace_shows_primality_and_carmichael(self):
        log = []
        keys = elgamal.generate_keys(128, log)
        trace = "\n".join(log)
        for words in ["Проверка q", "Проверка p", "Тест Ферма", "Тест Соловея — Штрассена",
                      "Тест Миллера — Рабина", "Кармайкла", str(keys.p), str(keys.y_sign), str(keys.y_enc)]:
            self.assertIn(words, trace)
        self.assertIn("СОСТАВНОЕ", trace)     # Миллер — Рабин поймал число Кармайкла


class NetworkTests(unittest.TestCase):
    def test_two_connections_on_localhost(self):
        inbox_a, inbox_b, status = queue.Queue(), queue.Queue(), queue.Queue()
        a = Connection(lambda k, t: inbox_a.put((k, t)), status.put)
        b = Connection(lambda k, t: inbox_b.put((k, t)), status.put)
        port = a.listen(0)
        b.connect("127.0.0.1", port)
        status.get(timeout=5)
        status.get(timeout=5)

        b.send("KEYS", "p = 23\ng = 5")
        self.assertEqual(inbox_a.get(timeout=5), ("KEYS", "p = 23\ng = 5"))
        a.send("MSG", "строка 1\nстрока 2 | \\n не перевод строки\r")
        self.assertEqual(inbox_b.get(timeout=5), ("MSG", "строка 1\nстрока 2 | \\n не перевод строки\r"))
        a.close()
        b.close()


if __name__ == "__main__":
    unittest.main()
