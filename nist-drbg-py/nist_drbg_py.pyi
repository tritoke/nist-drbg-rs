import sys

if sys.version_info >= (3, 12):
    from collections.abc import Buffer
elif sys.version_info >= (3, 10):
    Buffer = bytes | bytearray | memoryview
else:
    from typing import ByteString as Buffer

from typing import final

if sys.version_info >= (3, 11):
    from typing import Self
else:
    from typing_extensions import Self

class DrbgError(Exception): ...
class ReseedRequiredError(DrbgError): ...
class InvalidInputError(DrbgError): ...

@final
class Sha1Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class Sha224Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class Sha512_224Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class Sha256Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class Sha512_256Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class Sha384Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class Sha512Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class HmacSha1Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class HmacSha224Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class HmacSha512_224Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class HmacSha256Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class HmacSha512_256Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class HmacSha384Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class HmacSha512Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class TdeaCtrDrbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    @classmethod
    def without_df(
        cls,
        entropy: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class AesCtr128Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    @classmethod
    def without_df(
        cls,
        entropy: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class AesCtr192Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    @classmethod
    def without_df(
        cls,
        entropy: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...

@final
class AesCtr256Drbg:
    def __new__(
        cls,
        entropy: Buffer,
        nonce: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    @classmethod
    def without_df(
        cls,
        entropy: Buffer,
        personalization_string: Buffer | None = None,
        *,
        reseed_limit: int | None = None,
        prediction_resistance: bool = False,
    ) -> Self: ...
    def generate(self, n: int, additional_input: Buffer | None = None) -> bytes: ...
    def generate_into(self, buf: Buffer, additional_input: Buffer | None = None) -> None: ...
    def reseed(self, entropy: Buffer, additional_input: Buffer | None = None) -> None: ...
