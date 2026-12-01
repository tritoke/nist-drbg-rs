# nist_drbg_py

A Python package for the [NIST SP 800-90A Rev. 1](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)
Deterministic Random Bit Generators (DRBGs). Built using [pyO3](https://github.com/PyO3/pyo3)
bindings for the [`nist-drbg-rs`](https://crates.io/crates/nist-drbg-rs) crate.

## Installation

```
pip install nist_drbg_py
```

## Algorithms

### Hash DRBG

- `Sha1Drbg`, `Sha224Drbg`, `Sha512_224Drbg`, `Sha256Drbg`, `Sha512_256Drbg`, `Sha384Drbg`, `Sha512Drbg`

### HMAC DRBG

- `HmacSha1Drbg`, `HmacSha224Drbg`, `HmacSha512_224Drbg`, `HmacSha256Drbg`, `HmacSha512_256Drbg`, `HmacSha384Drbg`, `HmacSha512Drbg`

### CTR DRBG

- `TdeaCtrDrbg`, `AesCtr128Drbg`, `AesCtr192Drbg`, `AesCtr256Drbg`

## Example Usage

A DRBG is instantiated from entropy, a nonce and an optional personalization string:

```py
>>> from nist_drbg_py import HmacSha256Drbg
>>> drbg = HmacSha256Drbg(b"\x01" * 32, b"\x02" * 16, b"personalization")
>>> drbg.generate(16).hex()
'9b509718aa5e0052be43f2347bd578e9'
>>> drbg.generate(16, additional_input=b"more data").hex()
'73faf1fe28cd6f065fbac524ee2e6b80'
```

Once the reseed limit is reached, `ReseedRequiredError` is raised until `reseed()` is called:

```py
>>> from nist_drbg_py import Sha256Drbg, ReseedRequiredError
>>> drbg = Sha256Drbg(b"\x01" * 32, b"\x02" * 16, prediction_resistance=True)
>>> _ = drbg.generate(16)
>>> drbg.generate(16)
Traceback (most recent call last):
  ...
nist_drbg_py.ReseedRequiredError: Counter has been exhausted, reseed
>>> drbg.reseed(b"\x03" * 32)
>>> _ = drbg.generate(16)
```

CTR DRBGs can also be instantiated without a derivation function, for example the
DRBG used to generate the NIST PQC KAT seeds:

```py
>>> from nist_drbg_py import AesCtr256Drbg
>>> drbg = AesCtr256Drbg.without_df(bytes(range(48)))
>>> drbg.generate(48).hex().upper()
'061550234D158C5EC95595FE04EF7A25767F2E24CC2BC479D09D86DC9ABCFDE7056A8C266F9EF97ED08541DBD2E1FFA1'
```
