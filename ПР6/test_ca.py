"""
Автотесты ПР № 6 (удостоверяющий центр). Запуск из папки ПР6:  python -m unittest -v

Модули ПР5 (primes, elgamal, sha256, net) подключаются из ../ПР5 через pr5.py;
их собственные тесты — в ПР5/test_crypto.py.
Встроенный pow() используется только как эталон.
"""

import io
import os
import tokenize
import unittest

import pr5                      # первым: подключает модули ПР5
import ca
import elgamal                  # из ПР5
import primes                   # из ПР5
from ca_net import RequestServer, request


FROM, TO, NOW = "2026-01-01 00:00:00", "2027-12-31 23:59:59", "2026-12-07 12:00:00"


class CertificationAuthorityTests(unittest.TestCase):
    """ПР № 6: удостоверяющий центр, регистрация, сертификаты, обмен между клиентами."""

    @classmethod
    def setUpClass(cls):
        primes.set_seed(606)
        cls.log = []
        cls.y1 = ca.CertificationAuthority("УЦ-1", 256, FROM, TO, cls.log)
        cls.y2 = ca.CertificationAuthority("УЦ-2", 256, FROM, TO)
        cls.alice_cert, cls.alice = cls.register(cls.y1, "Алиса")
        cls.bob_cert, cls.bob = cls.register(cls.y1, "Боб")
        cls.carl_cert, cls.carl = cls.register(cls.y2, "Карл")

    @staticmethod
    def register(authority, name, valid=(FROM, TO)):
        """Весь путь регистрации, как в окнах: через текстовые запрос и ответ."""
        t, T = ca.make_transport_key(authority.public_key())
        owner, role, T2 = ca.parse_registration_request(ca.registration_request(name, "подпись", T))
        cert, blocks = authority.register(owner, role, T2, *valid)
        reply = ca.registration_reply(cert, blocks)
        cert, blocks = ca.parse_registration_reply(reply)
        return cert, ca.accept_registration(cert, blocks, t, name)

    def check(self, cert, receiver_cert, authority, now=NOW):
        received = ca.Certificate.from_text(cert.to_text())          # «по сети» — только текст
        return ca.check_certificate(received, receiver_cert, now, authority.find_cross)

    def test_ca_keys_and_self_signed_certificate(self):
        k = self.y1.keys
        self.assertTrue(primes.is_prime(k.p) and primes.is_prime(k.q))
        self.assertEqual(pow(k.g, k.x_sign, k.p), k.y_sign)
        root = self.y1.certificate
        self.assertEqual(root.kind, ca.KIND_ROOT)
        self.assertEqual(ca.verify_certificate(root, self.y1.public_key()), 0)
        self.assertIn(str(k.y_sign), "\n".join(self.log))

    def test_registration_gives_matching_keys_and_signed_certificate(self):
        a = self.alice
        self.assertEqual(pow(a.g, a.x_sign, a.p), a.y_sign)
        self.assertEqual(pow(a.g, a.x_enc, a.p), a.y_enc)
        self.assertEqual(self.alice_cert.owner, "Алиса")
        self.assertTrue(ca.same_key(self.alice_cert.ca_key(), self.y1.public_key()))   # C_A(K_A, K_Y)
        self.assertEqual(ca.verify_certificate(self.alice_cert, self.y1.public_key()), 0)
        self.assertIn(self.alice_cert.to_text(), [c.to_text() for c in self.y1.issued])   # в реестре УЦ

    def test_private_keys_are_sent_encrypted(self):
        t, T = ca.make_transport_key(self.y1.public_key())
        cert, blocks = self.y1.register("Ева", "подпись", T, FROM, TO)
        reply = ca.registration_reply(cert, blocks)
        other_t = primes.random_range(2, self.y1.keys.p - 2)
        with self.assertRaises(ValueError):                        # чужой t не расшифрует
            ca.accept_registration(*ca.parse_registration_reply(reply), other_t, "Ева")
        keys = ca.accept_registration(*ca.parse_registration_reply(reply), t, "Ева")
        self.assertNotIn(str(keys.x_sign), reply)
        self.assertNotIn(str(keys.x_enc), reply)

    def test_certificate_text_roundtrip(self):
        cert = ca.Certificate.from_text(self.alice_cert.to_text())
        self.assertEqual(cert.fields, self.alice_cert.fields)
        self.assertEqual(cert.signature, self.alice_cert.signature)

    def test_same_ca_accepted(self):
        result = self.check(self.alice_cert, self.bob_cert, self.y1)
        self.assertTrue(result.ok and result.same_ca)
        self.assertEqual(result.keys.y_sign, self.alice.y_sign)    # K_A извлечён из сертификата

    def test_other_ca_rejected_then_cross_certified(self):
        y1 = ca.CertificationAuthority("УЦ-1", 128, FROM, TO)        # отдельные УЦ — тест не влияет на другие
        y2 = ca.CertificationAuthority("УЦ-2", 128, FROM, TO)
        bob_cert, _ = self.register(y1, "Боб")
        carl_cert, carl = self.register(y2, "Карл")
        result = self.check(carl_cert, bob_cert, y1)
        self.assertFalse(result.ok)
        self.assertIn("другом УЦ", result.reason)
        y1.cross_certify(y2.certificate, FROM, TO)
        result = self.check(carl_cert, bob_cert, y1)
        self.assertTrue(result.ok)
        self.assertFalse(result.same_ca)
        self.assertEqual(result.cross.owner, "УЦ-2")
        self.assertEqual(result.keys.y_sign, carl.y_sign)

    def test_tampered_certificate_rejected(self):
        text = self.alice_cert.to_text().replace("Полномочия: подпись", "Полномочия: неограниченные")
        result = self.check(ca.Certificate.from_text(text), self.bob_cert, self.y1)
        self.assertFalse(result.ok)
        self.assertIn("подделан", result.reason)

    def test_key_substitution_in_certificate_rejected(self):
        fake = ca.Certificate.from_text(self.alice_cert.to_text())
        fake.fields[ca.F_Y_SIGN] = str(self.carl.y_sign)            # подменить открытый ключ
        self.assertFalse(self.check(fake, self.bob_cert, self.y1).ok)

    def test_fake_ca_with_same_name_rejected(self):
        """Ева создаёт свой «УЦ-1» и выписывает себе сертификат «Алиса»."""
        eve_ca = ca.CertificationAuthority("УЦ-1", 128, FROM, TO)
        fake_cert, _ = self.register(eve_ca, "Алиса")
        result = self.check(fake_cert, self.bob_cert, self.y1)
        self.assertFalse(result.ok)
        self.assertIn("поддельный УЦ", result.reason)

    def test_expired_certificate_rejected(self):
        result = self.check(self.alice_cert, self.bob_cert, self.y1, now="2030-01-01 00:00:00")
        self.assertFalse(result.ok)
        self.assertIn("срок", result.reason)

    def test_message_exchange_between_clients_of_one_ca(self):
        """Алиса → Боб: (m) s/k_A и (C_A) s/k_Y; Боб проверяет все три условия."""
        text = "Перевести 100 рублей на счёт 4276"
        bob_public = self.check(self.bob_cert, self.alice_cert, self.y1).keys     # Алиса берёт K_B из C_B
        H, sig = elgamal.sign(text, self.alice)
        blocks = elgamal.encrypt(text, bob_public)
        message = ca.pack_message(self.alice_cert.to_text(),
                                  elgamal.packet_to_text(elgamal.blocks_to_text(blocks), elgamal.hash_hex(H), sig))
        cert, _, packet = ca.unpack_message(message)
        result = self.check(cert, self.bob_cert, self.y1)
        encrypted, hash_text, sig = elgamal.packet_from_text(packet)
        received = elgamal.decrypt(elgamal.blocks_from_text(encrypted), self.bob)
        self.assertTrue(result.ok and result.same_ca)                              # тот же УЦ
        self.assertEqual(received, text)
        self.assertTrue(elgamal.verify(received, sig, result.keys))               # подписано A, без искажений
        self.assertFalse(elgamal.verify(received + "!", sig, result.keys))

    def test_logs_show_steps(self):
        log = []
        ca.check_certificate(self.alice_cert, self.bob_cert, NOW, self.y1.find_cross, log)
        trace = "\n".join(log)
        for words in ["K_Y1", "V = 0", "ТОМ ЖЕ УЦ", "Срок действия", "ПРИНЯТ", str(self.alice.y_sign)]:
            self.assertIn(words, trace)


class StructureTests(unittest.TestCase):
    def test_no_bit_operations_in_ca(self):
        """В ca.py, как и в криптомодулях ПР5, нет xor, and, or, not и сдвигов."""
        forbidden = {"^", "&", "|", "~", "<<", ">>", "^=", "&=", "|=", "<<=", ">>="}
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca.py"), encoding="utf-8") as f:
            tokens = tokenize.generate_tokens(io.StringIO(f.read()).readline)
            used = {tok.string for tok in tokens if tok.type == tokenize.OP} & forbidden
        self.assertEqual(used, set())

    def test_elgamal_comes_from_pr5(self):
        """Эль-Гамаль не скопирован в ПР6, а берётся из папки ПР5."""
        for module in (elgamal, primes):
            self.assertEqual(os.path.dirname(os.path.abspath(module.__file__)), pr5.PR5_DIR)
        here = os.path.dirname(os.path.abspath(__file__))
        for name in ("elgamal.py", "primes.py", "sha256.py", "net.py", "gui.py"):
            self.assertFalse(os.path.exists(os.path.join(here, name)), name)


class NetworkTests(unittest.TestCase):
    def test_request_server(self):
        server = RequestServer(lambda kind, text, address: ("ECHO", f"{kind}:{text}"))
        port = server.listen(0)
        try:
            self.assertEqual(request("127.0.0.1", port, "INFO", "строка 1\nстрока 2"),
                             ("ECHO", "INFO:строка 1\nстрока 2"))
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
