import array
import unittest

import nist_drbg_py
from nist_drbg_py import (
    DrbgError,
    InvalidInputError,
    ReseedRequiredError,
    Sha1Drbg,
    Sha256Drbg,
    HmacSha256Drbg,
    TdeaCtrDrbg,
    AesCtr128Drbg,
    AesCtr192Drbg,
    AesCtr256Drbg,
)

ALL_DRBGS = [
    getattr(nist_drbg_py, name)
    for name in dir(nist_drbg_py)
    if name.endswith("Drbg")
]

CTR_DRBGS = {
    TdeaCtrDrbg: 29,
    AesCtr128Drbg: 32,
    AesCtr192Drbg: 40,
    AesCtr256Drbg: 48,
}

ENTROPY = b"\x01" * 32
NONCE = b"\x02" * 16


class TestDrbgInterface(unittest.TestCase):
    def test_all_classes_exported(self):
        self.assertEqual(len(ALL_DRBGS), 18)

    def test_str(self):
        for drbg in ALL_DRBGS:
            self.assertEqual(str(drbg(ENTROPY, NONCE)), drbg.__name__)

    def test_deterministic(self):
        for drbg in ALL_DRBGS:
            a = drbg(ENTROPY, NONCE, b"pers")
            b = drbg(ENTROPY, NONCE, b"pers")
            self.assertEqual(a.generate(100), b.generate(100))
            self.assertEqual(a.generate(100, b"add"), b.generate(100, b"add"))

    def test_personalization_changes_output(self):
        for drbg in ALL_DRBGS:
            a = drbg(ENTROPY, NONCE).generate(32)
            b = drbg(ENTROPY, NONCE, b"pers").generate(32)
            self.assertNotEqual(a, b)

    def test_generate_lengths(self):
        for drbg in ALL_DRBGS:
            d = drbg(ENTROPY, NONCE)
            for n in [0, 1, 7, 8, 16, 63, 64, 65, 1000]:
                self.assertEqual(len(d.generate(n)), n)

    def test_generate_into(self):
        for drbg in ALL_DRBGS:
            a = drbg(ENTROPY, NONCE)
            b = drbg(ENTROPY, NONCE)
            buf = bytearray(77)
            self.assertIsNone(a.generate_into(buf))
            self.assertEqual(bytes(buf), b.generate(77))

            a.generate_into(buf, b"add")
            self.assertEqual(bytes(buf), b.generate(77, b"add"))

    def test_generate_into_memoryview_slice(self):
        a = Sha256Drbg(ENTROPY, NONCE)
        b = Sha256Drbg(ENTROPY, NONCE)
        buf = bytearray(32)
        a.generate_into(memoryview(buf)[8:24])
        self.assertEqual(buf[:8], bytes(8))
        self.assertEqual(buf[24:], bytes(8))
        self.assertEqual(bytes(buf[8:24]), b.generate(16))

    def test_generate_into_aliased_additional_input(self):
        # Passing the same buffer as the output and the additional input should
        # behave as if the additional input was copied before generation
        for drbg in ALL_DRBGS:
            a = drbg(ENTROPY, NONCE)
            b = drbg(ENTROPY, NONCE)
            buf = bytearray(b"\x05" * 16)
            a.generate_into(buf, buf)
            self.assertEqual(bytes(buf), b.generate(16, b"\x05" * 16))

    def test_buffer_types(self):
        # All buffer protocol objects should be accepted as inputs
        expected = Sha256Drbg(ENTROPY, NONCE, b"pers").generate(32, b"add")
        for convert in [bytes, bytearray, memoryview, lambda x: array.array("B", x)]:
            d = Sha256Drbg(convert(ENTROPY), convert(NONCE), convert(b"pers"))
            self.assertEqual(d.generate(32, convert(b"add")), expected)

    def test_reseed_changes_output(self):
        for drbg in ALL_DRBGS:
            a = drbg(ENTROPY, NONCE)
            b = drbg(ENTROPY, NONCE)
            b.reseed(b"\x03" * 32)
            self.assertNotEqual(a.generate(32), b.generate(32))

    def test_reseed_additional_input(self):
        for drbg in ALL_DRBGS:
            a = drbg(ENTROPY, NONCE)
            b = drbg(ENTROPY, NONCE)
            a.reseed(b"\x03" * 32)
            b.reseed(b"\x03" * 32, b"add")
            self.assertNotEqual(a.generate(32), b.generate(32))

    def test_empty_additional_input_is_none(self):
        for drbg in ALL_DRBGS:
            a = drbg(ENTROPY, NONCE)
            b = drbg(ENTROPY, NONCE)
            self.assertEqual(a.generate(32), b.generate(32, b""))
            a.reseed(b"\x03" * 32)
            b.reseed(b"\x03" * 32, b"")
            self.assertEqual(a.generate(32), b.generate(32))


class TestCtrWithoutDf(unittest.TestCase):
    def test_without_df(self):
        for drbg, seed_len in CTR_DRBGS.items():
            a = drbg.without_df(b"\x01" * seed_len)
            b = drbg.without_df(b"\x01" * seed_len)
            self.assertEqual(a.generate(64), b.generate(64))
            # The no df mode is different to the df mode
            self.assertNotEqual(
                drbg.without_df(b"\x01" * seed_len).generate(32),
                drbg(b"\x01" * seed_len, NONCE).generate(32),
            )

    def test_without_df_entropy_length(self):
        for drbg, seed_len in CTR_DRBGS.items():
            for n in [seed_len - 1, seed_len + 1]:
                with self.assertRaises(InvalidInputError):
                    drbg.without_df(b"\x01" * n)

    def test_without_df_personalization_length(self):
        for drbg, seed_len in CTR_DRBGS.items():
            drbg.without_df(b"\x01" * seed_len, b"\x02" * seed_len)
            with self.assertRaises(InvalidInputError):
                drbg.without_df(b"\x01" * seed_len, b"\x02" * (seed_len + 1))

    def test_without_df_additional_input_length(self):
        for drbg, seed_len in CTR_DRBGS.items():
            d = drbg.without_df(b"\x01" * seed_len)
            d.generate(16, b"\x02" * seed_len)
            with self.assertRaises(InvalidInputError):
                d.generate(16, b"\x02" * (seed_len + 1))
            with self.assertRaises(InvalidInputError):
                d.reseed(b"\x01" * seed_len, b"\x02" * (seed_len + 1))

    def test_without_df_reseed_entropy_length(self):
        for drbg, seed_len in CTR_DRBGS.items():
            d = drbg.without_df(b"\x01" * seed_len)
            d.reseed(b"\x03" * seed_len)
            with self.assertRaises(InvalidInputError):
                d.reseed(b"\x03" * (seed_len - 1))


class TestDrbgErrors(unittest.TestCase):
    def test_hierarchy(self):
        self.assertTrue(issubclass(DrbgError, Exception))
        self.assertTrue(issubclass(ReseedRequiredError, DrbgError))
        self.assertTrue(issubclass(InvalidInputError, DrbgError))

    def test_insufficient_entropy(self):
        for drbg in ALL_DRBGS:
            with self.assertRaises(InvalidInputError):
                drbg(b"\x01" * 8, NONCE)
            d = drbg(ENTROPY, NONCE)
            with self.assertRaises(InvalidInputError):
                d.reseed(b"\x01" * 8)

    def test_security_strength(self):
        # SHA-1 offers 128 bits of security so 16 bytes is enough
        Sha1Drbg(b"\x01" * 16, NONCE)
        with self.assertRaises(InvalidInputError):
            Sha1Drbg(b"\x01" * 15, NONCE)
        # SHA-256 offers 256 bits of security so we need 32 bytes
        Sha256Drbg(b"\x01" * 32, NONCE)
        with self.assertRaises(InvalidInputError):
            Sha256Drbg(b"\x01" * 31, NONCE)

    def test_max_output(self):
        # Hash, HMAC and AES CTR allow 2^16 bytes, TDEA CTR allows 2^10 bytes
        for drbg in ALL_DRBGS:
            max_output = 1 << 10 if drbg is TdeaCtrDrbg else 1 << 16
            d = drbg(ENTROPY, NONCE)
            self.assertEqual(len(d.generate(max_output)), max_output)
            with self.assertRaises(InvalidInputError):
                d.generate(max_output + 1)
            # Huge requests are rejected before any allocation happens
            with self.assertRaises(InvalidInputError):
                d.generate(2**62)
            with self.assertRaises(InvalidInputError):
                d.generate_into(bytearray(max_output + 1))

    def test_reseed_limit(self):
        for drbg in ALL_DRBGS:
            d = drbg(ENTROPY, NONCE, reseed_limit=5)
            for _ in range(5):
                d.generate(16)
            with self.assertRaises(ReseedRequiredError):
                d.generate(16)
            with self.assertRaises(ReseedRequiredError):
                d.generate_into(bytearray(16))
            d.reseed(b"\x03" * 32)
            for _ in range(5):
                d.generate(16)
            with self.assertRaises(ReseedRequiredError):
                d.generate(16)

    def test_reseed_limit_clamped(self):
        # The reseed limit is clamped to at least 1
        for limit in [0, 1]:
            d = Sha256Drbg(ENTROPY, NONCE, reseed_limit=limit)
            d.generate(16)
            with self.assertRaises(ReseedRequiredError):
                d.generate(16)

    def test_reseed_limit_negative(self):
        with self.assertRaises(OverflowError):
            Sha256Drbg(ENTROPY, NONCE, reseed_limit=-1)

    def test_prediction_resistance(self):
        for drbg in ALL_DRBGS:
            d = drbg(ENTROPY, NONCE, prediction_resistance=True)
            # One generate is allowed after instantiation
            d.generate(16)
            with self.assertRaises(ReseedRequiredError):
                d.generate(16)
            # and then one after every reseed
            for _ in range(3):
                d.reseed(b"\x03" * 32)
                d.generate(16)
                with self.assertRaises(ReseedRequiredError):
                    d.generate(16)

    def test_failed_generate_leaves_buffer(self):
        d = Sha256Drbg(ENTROPY, NONCE, reseed_limit=2)
        d.generate(16)
        d.generate(16)
        buf = bytearray(16)
        with self.assertRaises(ReseedRequiredError):
            d.generate_into(buf)
        self.assertEqual(buf, bytearray(16))

    def test_readonly_buffer(self):
        d = Sha256Drbg(ENTROPY, NONCE)
        with self.assertRaises(TypeError):
            d.generate_into(b"\x00" * 16)

    def test_not_a_buffer(self):
        with self.assertRaises(TypeError):
            Sha256Drbg("not bytes" * 4, NONCE)
        d = Sha256Drbg(ENTROPY, NONCE)
        with self.assertRaises(TypeError):
            d.generate(16, "not bytes")
        with self.assertRaises(TypeError):
            d.reseed(None)

    def test_keyword_only_policy(self):
        with self.assertRaises(TypeError):
            Sha256Drbg(ENTROPY, NONCE, b"", 10)
        HmacSha256Drbg(
            entropy=ENTROPY,
            nonce=NONCE,
            personalization_string=b"",
            reseed_limit=10,
            prediction_resistance=False,
        )


if __name__ == "__main__":
    unittest.main()
