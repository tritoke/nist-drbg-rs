import unittest
from pathlib import Path

from nist_drbg_py import (
    ReseedRequiredError,
    Sha1Drbg,
    Sha224Drbg,
    Sha512_224Drbg,
    Sha256Drbg,
    Sha512_256Drbg,
    Sha384Drbg,
    Sha512Drbg,
    HmacSha1Drbg,
    HmacSha224Drbg,
    HmacSha512_224Drbg,
    HmacSha256Drbg,
    HmacSha512_256Drbg,
    HmacSha384Drbg,
    HmacSha512Drbg,
    TdeaCtrDrbg,
    AesCtr128Drbg,
    AesCtr192Drbg,
    AesCtr256Drbg,
)

# The KAT vectors are shared with the Rust tests in the workspace root
ASSETS = Path(__file__).resolve().parents[2] / "assets"

HASH_DRBGS = {
    "SHA-1": Sha1Drbg,
    "SHA-224": Sha224Drbg,
    "SHA-512/224": Sha512_224Drbg,
    "SHA-256": Sha256Drbg,
    "SHA-512/256": Sha512_256Drbg,
    "SHA-384": Sha384Drbg,
    "SHA-512": Sha512Drbg,
}

HMAC_DRBGS = {
    "SHA-1": HmacSha1Drbg,
    "SHA-224": HmacSha224Drbg,
    "SHA-512/224": HmacSha512_224Drbg,
    "SHA-256": HmacSha256Drbg,
    "SHA-512/256": HmacSha512_256Drbg,
    "SHA-384": HmacSha384Drbg,
    "SHA-512": HmacSha512Drbg,
}

CTR_DRBGS = {
    "3KeyTDEA": TdeaCtrDrbg,
    "AES-128": AesCtr128Drbg,
    "AES-192": AesCtr192Drbg,
    "AES-256": AesCtr256Drbg,
}


def parse_test_information(block):
    """
    Parse a block of the form:

    [SHA-1]
    [PredictionResistance = True]
    [EntropyInputLen = 128]
    ...
    """
    info = {}
    for line in block.splitlines():
        data = line.strip("[]")
        if " = " not in data:
            info["AlgorithmName"] = data
        else:
            name, value = data.split(" = ")
            if name == "PredictionResistance":
                info[name] = value == "True"
            else:
                info[name] = int(value)
    return info


def parse_question_block(block):
    """
    Parse a question block into a dictionary. AdditionalInput and EntropyInputPR
    appear twice, so these are collected as lists.
    """
    question = {"AdditionalInput": [], "EntropyInputPR": []}
    for line in block.splitlines():
        name, value = line.split(" = ")
        if name == "COUNT":
            question[name] = int(value)
        elif name in ("AdditionalInput", "EntropyInputPR"):
            question[name].append(bytes.fromhex(value))
        else:
            question[name] = bytes.fromhex(value)
    return question


def create_drbg(name, question, info):
    algorithm = info["AlgorithmName"]
    pr = info["PredictionResistance"]
    entropy = question["EntropyInput"]
    nonce = question["Nonce"]
    pers = question["PersonalizationString"]

    if name == "Hash":
        return HASH_DRBGS[algorithm](entropy, nonce, pers, prediction_resistance=pr)
    if name == "HMAC":
        return HMAC_DRBGS[algorithm](entropy, nonce, pers, prediction_resistance=pr)

    cipher, mode = algorithm.split(" ", 1)
    drbg = CTR_DRBGS[cipher]
    if mode == "use df":
        return drbg(entropy, nonce, pers, prediction_resistance=pr)
    if mode != "no df":
        raise ValueError(f"Unexpected CTR mode: {mode!r}")
    # Without a derivation function there is no nonce, so make sure we never drop one
    if nonce:
        raise ValueError("Nonce provided for CTR DRBG without a derivation function")
    return drbg.without_df(entropy, pers, prediction_resistance=pr)


def expected_algorithms(name):
    """
    The algorithm names which must appear in each KAT file, so that every
    class (and both CTR modes) is tested
    """
    if name == "Hash":
        return set(HASH_DRBGS)
    if name == "HMAC":
        return set(HMAC_DRBGS)
    return {f"{cipher} {mode}" for cipher in CTR_DRBGS for mode in ("use df", "no df")}


class TestDrbgKAT(unittest.TestCase):
    def run_kat_test(self, kat_type, name):
        # Whether or not to explicitly reseed
        reseed = "pr_false" in kat_type

        with open(ASSETS / kat_type / f"{name}_DRBG.rsp") as f:
            contents = f.read()
        blocks = contents.split("\n\n")

        info = None
        tested = {}
        for block in blocks:
            # Ignore the metadata or empty blocks
            if not block or block.startswith("#"):
                continue

            # Parse the KAT data values for the question
            if block.startswith("["):
                info = parse_test_information(block)
                continue

            # Subsequent blocks are question blocks which we parse and test
            question = parse_question_block(block)
            add_1, add_2 = question["AdditionalInput"]
            out_len = info["ReturnedBitsLen"] // 8

            with self.subTest(algorithm=info["AlgorithmName"], count=question["COUNT"]):
                # Ensure the lengths match the header
                self.assertEqual(len(question["EntropyInput"]) * 8, info["EntropyInputLen"])
                self.assertEqual(len(question["Nonce"]) * 8, info["NonceLen"])
                self.assertEqual(
                    len(question["PersonalizationString"]) * 8,
                    info["PersonalizationStringLen"],
                )
                self.assertEqual(len(add_1) * 8, info["AdditionalInputLen"])
                self.assertEqual(len(add_2) * 8, info["AdditionalInputLen"])
                self.assertEqual(len(question["ReturnedBits"]), out_len)

                drbg = create_drbg(name, question, info)

                # For pr_false we reseed before requesting any bytes at all
                if reseed:
                    drbg.reseed(
                        question["EntropyInputReseed"],
                        question["AdditionalInputReseed"],
                    )

                # When we use prediction resistance, the additional input is used
                # for reseeding and not generation
                if info["PredictionResistance"]:
                    pr_1, pr_2 = question["EntropyInputPR"]
                    drbg.reseed(pr_1, add_1)
                    drbg.generate(out_len)
                    drbg.reseed(pr_2, add_2)
                    out = drbg.generate(out_len)

                    # Prediction resistance must force a reseed before generating again
                    with self.assertRaises(ReseedRequiredError):
                        drbg.generate(out_len)
                else:
                    drbg.generate(out_len, add_1)
                    out = drbg.generate(out_len, add_2)

                self.assertEqual(out, question["ReturnedBits"])

            algorithm = info["AlgorithmName"]
            tested[algorithm] = tested.get(algorithm, 0) + 1

        # Make sure no vectors were silently skipped: every algorithm in the file was
        # tested and the number of tests matches the number of vectors in the file
        self.assertEqual(set(tested), expected_algorithms(name))
        self.assertEqual(sum(tested.values()), contents.count("\nCOUNT = "))

    def test_hash_kat_no_reseed(self):
        self.run_kat_test("drbgvectors_no_reseed", "Hash")

    def test_hash_kat_pr_false(self):
        self.run_kat_test("drbgvectors_pr_false", "Hash")

    def test_hash_kat_pr_true(self):
        self.run_kat_test("drbgvectors_pr_true", "Hash")

    def test_hmac_kat_no_reseed(self):
        self.run_kat_test("drbgvectors_no_reseed", "HMAC")

    def test_hmac_kat_pr_false(self):
        self.run_kat_test("drbgvectors_pr_false", "HMAC")

    def test_hmac_kat_pr_true(self):
        self.run_kat_test("drbgvectors_pr_true", "HMAC")

    def test_ctr_kat_no_reseed(self):
        self.run_kat_test("drbgvectors_no_reseed", "CTR")

    def test_ctr_kat_pr_false(self):
        self.run_kat_test("drbgvectors_pr_false", "CTR")

    def test_ctr_kat_pr_true(self):
        self.run_kat_test("drbgvectors_pr_true", "CTR")


class TestPQCKAT(unittest.TestCase):
    """
    The NIST PQC KAT files are generated using AES-256 CTR DRBG without a
    derivation function seeded with bytes(range(48)), each `seed` in the KAT is
    then the next 48 bytes of output from the DRBG.
    """

    def test_pqc_kat_seeds(self):
        expected = [
            "061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1",
            "D81C4D8D734FCBFBEADE3D3F8A039FAA2A2C9957E835AD55B22E75BF57BB556AC81ADDE6AEEB4A5A875C3BFCADFA958F",
            "64335BF29E5DE62842C941766BA129B0643B5E7121CA26CFC190EC7DC3543830557FDD5C03CF123A456D48EFEA43C868",
        ]
        drbg = AesCtr256Drbg.without_df(bytes(range(48)))
        for seed in expected:
            self.assertEqual(drbg.generate(48), bytes.fromhex(seed))


if __name__ == "__main__":
    unittest.main()
