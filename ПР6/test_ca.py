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
import gost_rng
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


class HierarchyTests(unittest.TestCase):
    """Корневой УЦ + 2 дочерних УЦ + 3 клиента (2 в УЦ-1, 1 в УЦ-2) + кросс + Ева."""

    @classmethod
    def setUpClass(cls):
        primes.set_seed(707)
        cls.root = ca.CertificationAuthority("Корневой УЦ", 128, FROM, TO, role="root")
        cls.sub1 = ca.CertificationAuthority("Дочерний УЦ-1", 128, FROM, TO, role="sub")
        cls.sub2 = ca.CertificationAuthority("Дочерний УЦ-2", 128, FROM, TO, role="sub")
        cls.alice_cert, cls.alice = CertificationAuthorityTests.register(cls.sub1, "Алиса")
        cls.bob_cert, cls.bob = CertificationAuthorityTests.register(cls.sub1, "Боб")
        cls.carl_cert, cls.carl = CertificationAuthorityTests.register(cls.sub2, "Карл")

    def hierarchy_lookup(self, my_sub, root_ca):
        def find(their_ca_key):
            if my_sub.parent_cert is None or my_sub.root_cert is None:
                return None
            their_sub = root_ca.find_sub_ca(their_ca_key)
            if their_sub is None:
                return None
            return (my_sub.root_cert, my_sub.parent_cert, their_sub)
        return find

    def test_two_clients_in_same_sub_ca_exchange_signed_message(self):
        """Алиса и Боб в Дочернем УЦ-1 проверяют сертификаты и подпись друг друга."""
        res = ca.check_certificate(self.alice_cert, self.bob_cert, NOW, self.sub1.find_cross)
        self.assertTrue(res.ok and res.same_ca)
        text = "Платёж внутри Дочернего УЦ-1"
        H, sig = elgamal.sign(text, self.alice)
        blocks = elgamal.encrypt(text, self.bob_cert.subject_keys())
        self.assertEqual(elgamal.decrypt(blocks, self.bob), text)
        self.assertTrue(elgamal.verify(text, sig, res.keys))
        self.assertEqual(elgamal.hash_hex(elgamal.hash_message(text)), elgamal.hash_hex(H))

    def test_root_hierarchy_and_cross_cert_between_sub_cas(self):
        """До подписания Корнем — отказ; после подписания — цепочка через Корень;
        после кросс-сертификации между дочерними — прямой кросс-сертификат."""
        root = ca.CertificationAuthority("Корневой УЦ", 128, FROM, TO, role="root")
        sub1 = ca.CertificationAuthority("Дочерний УЦ-1", 128, FROM, TO, role="sub")
        sub2 = ca.CertificationAuthority("Дочерний УЦ-2", 128, FROM, TO, role="sub")
        alice_cert, alice = CertificationAuthorityTests.register(sub1, "Алиса")
        carl_cert, carl = CertificationAuthorityTests.register(sub2, "Карл")

        # 1) До подписания Корнем и без кросс-сертификата → отказ
        before = ca.check_certificate(
            carl_cert, alice_cert, NOW,
            find_cross=sub1.find_cross,
            find_hierarchy=self.hierarchy_lookup(sub1, root),
        )
        self.assertFalse(before.ok)

        # 2) Корневой УЦ подписывает оба дочерних УЦ → доверие через Корень
        c_sub1 = root.certify_sub_ca(sub1.self_signed, FROM, TO)
        c_sub2 = root.certify_sub_ca(sub2.self_signed, FROM, TO)
        sub1.install_parent_cert(c_sub1, root.certificate)
        sub2.install_parent_cert(c_sub2, root.certificate)
        self.assertEqual(c_sub1.kind, ca.KIND_SUB_CA)
        self.assertEqual(c_sub2.kind, ca.KIND_SUB_CA)
        # У дочернего УЦ самоподписанный сертификат заменён на подписанный Корнем
        self.assertEqual(sub1.certificate.kind, ca.KIND_SUB_CA)
        self.assertEqual(sub1.certificate.issuer, "Корневой УЦ")
        self.assertEqual(sub1.issued[0].kind, ca.KIND_SUB_CA)
        # Регистрация нового клиента после подписания Корнем (ключ УЦ берётся из subject_keys)
        self.assertTrue(ca.same_key(sub1.certificate.subject_keys(), sub1.public_key()))
        bob_cert, _ = CertificationAuthorityTests.register(sub1, "Боб")
        self.assertEqual(ca.verify_certificate(bob_cert, sub1.public_key()), 0)

        log = []
        via_root = ca.check_certificate(
            carl_cert, alice_cert, NOW,
            find_cross=sub1.find_cross,
            log=log,
            find_hierarchy=self.hierarchy_lookup(sub1, root),
            my_root_cert=root.certificate,
        )
        self.assertTrue(via_root.ok)
        self.assertIsNotNone(via_root.chain)
        self.assertIn("Корневой УЦ", via_root.summary())
        self.assertEqual(via_root.keys.y_sign, carl.y_sign)
        self.assertIn("Цепочка доверия подтверждена", "\n".join(log))

        # 3) Обмен подписанным сообщением между Алисой (УЦ-1) и Карлом (УЦ-2)
        text = "Документ между дочерними УЦ"
        _, sig = elgamal.sign(text, carl)
        blocks = elgamal.encrypt(text, alice_cert.subject_keys())
        self.assertEqual(elgamal.decrypt(blocks, alice), text)
        self.assertTrue(elgamal.verify(text, sig, via_root.keys))

        # 4) Кросс-сертификация между дочерними УЦ → прямой короткий путь
        sub1.cross_certify(sub2.certificate, FROM, TO)
        sub2.cross_certify(sub1.certificate, FROM, TO)
        via_cross = ca.check_certificate(
            carl_cert, alice_cert, NOW,
            find_cross=sub1.find_cross,
            find_hierarchy=self.hierarchy_lookup(sub1, root),
            my_root_cert=root.certificate,
        )
        self.assertTrue(via_cross.ok)
        self.assertIsNotNone(via_cross.cross)
        self.assertIn("кросс-сертификат", via_cross.summary())

    def test_fake_sub_ca_attack_rejected(self):
        """Ева создаёт поддельный Корневой УЦ и поддельный Дочерний УЦ-2 — получатель ловит подделку."""
        root = ca.CertificationAuthority("Корневой УЦ", 128, FROM, TO, role="root")
        sub1 = ca.CertificationAuthority("Дочерний УЦ-1", 128, FROM, TO, role="sub")
        sub1.install_parent_cert(root.certify_sub_ca(sub1.certificate, FROM, TO), root.certificate)
        alice_cert, _ = CertificationAuthorityTests.register(sub1, "Алиса")

        # Поддельная иерархия Евы с теми же именами
        eve_root = ca.CertificationAuthority("Корневой УЦ", 128, FROM, TO, role="root")
        eve_sub = ca.CertificationAuthority("Дочерний УЦ-2", 128, FROM, TO, role="sub")
        fake_sub_cert = eve_root.certify_sub_ca(eve_sub.certificate, FROM, TO)
        fake_carl_cert, _ = CertificationAuthorityTests.register(eve_sub, "Карл")

        # Упаковка сообщения с приложенным поддельным сертификатом дочернего УЦ
        packed = ca.pack_message(fake_carl_cert.to_text(), "PACKET", fake_sub_cert.to_text())
        u_cert, _, u_pkt, u_sub, _ = ca.unpack_message_full(packed)
        self.assertEqual(u_pkt, "PACKET")
        self.assertIsNotNone(u_sub)
        self.assertEqual(u_sub.kind, ca.KIND_SUB_CA)

        res = ca.check_certificate(
            u_cert, alice_cert, NOW,
            find_cross=sub1.find_cross,
            find_hierarchy=self.hierarchy_lookup(sub1, root),
            my_root_cert=root.certificate,
            attached_sub_cert=u_sub,
        )
        self.assertFalse(res.ok)
        self.assertIn("поддельный дочерний УЦ", res.reason)

    def test_expired_sub_ca_cert_rejected(self):
        """Если срок сертификата дочернего УЦ истёк — цепочка через Корень отклоняется."""
        root = ca.CertificationAuthority("Корневой УЦ", 128, FROM, TO, role="root")
        sub1 = ca.CertificationAuthority("Дочерний УЦ-1", 128, FROM, TO, role="sub")
        sub2 = ca.CertificationAuthority("Дочерний УЦ-2", 128, FROM, TO, role="sub")
        sub1.install_parent_cert(root.certify_sub_ca(sub1.certificate, FROM, TO), root.certificate)
        expired_sub2 = root.certify_sub_ca(sub2.certificate, "2020-01-01 00:00:00", "2021-01-01 00:00:00")
        sub2.install_parent_cert(expired_sub2, root.certificate)
        alice_cert, _ = CertificationAuthorityTests.register(sub1, "Алиса")
        carl_cert, _ = CertificationAuthorityTests.register(sub2, "Карл")

        res = ca.check_certificate(
            carl_cert, alice_cert, NOW,
            find_cross=sub1.find_cross,
            find_hierarchy=self.hierarchy_lookup(sub1, root),
            my_root_cert=root.certificate,
        )
        self.assertFalse(res.ok)
        self.assertIn("срок действия", res.reason)


class GostRngTests(unittest.TestCase):
    """Второй способ генерации: системный ГСЧ на ГОСТ Р 34.11-94 (из gost-prak6)."""

    def test_gost3411_94_rfc5831_vectors(self):
        vectors = {
            b"": "ce85b99cc46752fffee35cab9a7b0278abb4c2d2055cff685af4912c49490f8d",
            b"This is message, length=32 bytes": "b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa",
            b"a": "d42c539e367c66e9c88a801f6649349c21871b4344c6a573f849fdce62f314dd",
            b"Suppose the original message has length = 50 bytes": "471aba57a60a770d3a76130635c1fbea4ef14de51f78b4ae57dd893b62f55208",
            b"U" * 128: "53a3a3ed25180cef0c1d85a074273e551c25660a87062a52d926a9e8fe5733a4",
        }
        for msg, expected in vectors.items():
            self.assertEqual(gost_rng.gost3411_94_pure(msg).hex(), expected)
            self.assertEqual(gost_rng.gost3411_94_hex(msg), expected)

    def test_system_profile_and_randbelow(self):
        profile = gost_rng.detect_system_profile()
        self.assertIn(profile.cpu_bits, (32, 64))
        lines = profile.summary_lines(256, 255)
        self.assertTrue(any("ГОСТ Р 34.11-94" in line for line in lines))
        seen = {gost_rng.randbelow(7) for _ in range(150)}
        self.assertEqual(seen, set(range(7)))

    def test_ca_and_certificate_generation_with_gost_rng(self):
        prev = gost_rng.current_mode()
        try:
            gost_rng.configure_rng(gost_rng.MODE_GOST, 128)
            self.assertEqual(gost_rng.current_mode(), gost_rng.MODE_GOST)
            root = ca.CertificationAuthority("Корневой УЦ (ГОСТ)", 128, FROM, TO)
            self.assertTrue(primes.is_prime(root.keys.p) and primes.is_prime(root.keys.q))
            self.assertEqual(ca.verify_certificate(root.certificate, root.public_key()), 0)
            cert, keys = CertificationAuthorityTests.register(root, "Алиса")
            self.assertEqual(ca.verify_certificate(cert, root.public_key()), 0)
            _, sig = elgamal.sign("Тест ГОСТ-ГСЧ", keys)
            self.assertTrue(elgamal.verify("Тест ГОСТ-ГСЧ", sig, cert.subject_keys()))
        finally:
            gost_rng.configure_rng(prev, 256)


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
