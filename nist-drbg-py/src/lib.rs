use nist_drbg_rs::{Drbg, Policy, PredictionResistance, SeedError};
use pyo3::{
    buffer::PyBuffer,
    create_exception,
    exceptions::{PyBufferError, PyException, PyTypeError},
    prelude::*,
    types::PyBytes,
};

create_exception!(
    nist_drbg_py,
    DrbgError,
    PyException,
    "Base class for all errors raised by a DRBG"
);
create_exception!(
    nist_drbg_py,
    ReseedRequiredError,
    DrbgError,
    "The reseed counter is exhausted (or prediction resistance is enabled), call `reseed()` before generating more bytes"
);
create_exception!(
    nist_drbg_py,
    InvalidInputError,
    DrbgError,
    "An input (entropy, nonce, personalization string or additional input) or the requested output had an invalid length"
);

fn seed_error_to_pyerr(err: SeedError) -> PyErr {
    match err {
        SeedError::CounterExhausted => ReseedRequiredError::new_err(err.to_string()),
        SeedError::InsufficientEntropy
        | SeedError::LengthError { .. }
        | SeedError::IncorrectLength { .. } => InvalidInputError::new_err(err.to_string()),
    }
}

fn pybuffer_get_bytes(buf: &PyBuffer<u8>) -> PyResult<&[u8]> {
    if buf.len_bytes() == 0 {
        return Ok(&[]);
    }
    let ptr = buf
        .as_slice_ptr()
        .ok_or_else(|| PyBufferError::new_err("Buffer is not C-contiguous"))?;

    // SAFETY: the buffer export is held for the lifetime of the returned slice so the memory
    // cannot be freed or resized, and we hold the GIL and never call back into Python while
    // the slice is alive, so nothing else can write to it.
    Ok(unsafe { ptr.as_ref() })
}

fn pybuffer_get_bytes_mut(buf: &mut PyBuffer<u8>) -> PyResult<&mut [u8]> {
    // SAFETY PRECONDITION: Ensure the data area is mutable
    if buf.readonly() {
        return Err(PyTypeError::new_err("Cannot write into readonly object"));
    }
    if buf.len_bytes() == 0 {
        return Ok(&mut []);
    }
    let mut ptr = buf
        .as_slice_ptr()
        .ok_or_else(|| PyBufferError::new_err("Buffer is not C-contiguous"))?;

    // SAFETY: as for `pybuffer_get_bytes`, and the buffer is writable. Exclusive access is
    // guaranteed by taking `&mut PyBuffer`, callers must ensure no other slice aliases it.
    Ok(unsafe { ptr.as_mut() })
}

fn drbg_policy(reseed_limit: Option<u64>, prediction_resistance: bool) -> Policy {
    let mut policy = Policy::default();
    if let Some(reseed_limit) = reseed_limit {
        policy = policy.with_reseed_limit(reseed_limit);
    }
    if prediction_resistance {
        policy = policy.with_prediction_resistance(PredictionResistance::Enabled);
    }
    policy
}

fn drbg_reseed(
    drbg: &mut impl Drbg,
    entropy: PyBuffer<u8>,
    additional_input: Option<PyBuffer<u8>>,
) -> PyResult<()> {
    let entropy = pybuffer_get_bytes(&entropy)?;
    match additional_input {
        Some(additional_input) => drbg.reseed_ctx(entropy, pybuffer_get_bytes(&additional_input)?),
        None => drbg.reseed(entropy),
    }
    .map_err(seed_error_to_pyerr)
}

fn drbg_generate_into(
    drbg: &mut impl Drbg,
    buf: &mut [u8],
    additional_input: Option<&[u8]>,
) -> PyResult<()> {
    match additional_input {
        Some(additional_input) => drbg.generate_ctx(buf, additional_input),
        None => drbg.generate(buf),
    }
    .map_err(seed_error_to_pyerr)
}

fn drbg_generate<'py>(
    py: Python<'py>,
    drbg: &mut impl Drbg,
    n: usize,
    max_output: u64,
    additional_input: Option<PyBuffer<u8>>,
) -> PyResult<Bound<'py, PyBytes>> {
    // Check the length before allocating so that requesting too many bytes fails cheaply
    if n as u64 > max_output {
        return Err(seed_error_to_pyerr(SeedError::LengthError {
            max_size: max_output,
            requested_size: n as u64,
        }));
    }

    // Allocating the bytes object may run arbitrary Python code (e.g. via the GC), so we only
    // borrow the additional input once the allocation has happened.
    PyBytes::new_with(py, n, |bytes| {
        let additional_input = additional_input
            .as_ref()
            .map(pybuffer_get_bytes)
            .transpose()?;
        drbg_generate_into(drbg, bytes, additional_input)
    })
}

fn drbg_generate_buffer(
    drbg: &mut impl Drbg,
    mut buf: PyBuffer<u8>,
    additional_input: Option<PyBuffer<u8>>,
) -> PyResult<()> {
    let buf = pybuffer_get_bytes_mut(&mut buf)?;
    let additional_input = additional_input
        .as_ref()
        .map(pybuffer_get_bytes)
        .transpose()?;

    // The DRBG reads the additional input both before and after writing the output, so if the
    // two buffers overlap (e.g. the same bytearray is passed twice) we work from a copy of the
    // additional input instead of aliasing the output buffer.
    match additional_input {
        Some(additional_input)
            if buf.as_ptr_range().start < additional_input.as_ptr_range().end
                && additional_input.as_ptr_range().start < buf.as_ptr_range().end =>
        {
            let additional_input = additional_input.to_vec();
            drbg_generate_into(drbg, buf, Some(&additional_input))
        }
        additional_input => drbg_generate_into(drbg, buf, additional_input),
    }
}

macro_rules! impl_drbg_class {
    // Hash and HMAC DRBGs are always instantiated with a nonce
    (
        drbg_kind        = hash,
        pyclass_name     = $class_name:literal,
        drbg_name        = $drbg_name:literal,
        rust_drbg_name   = $drbg:ty,
        rust_class_name  = $rust_class_name:ident,
        max_output       = $max_output:expr,
        example_output   = $example_output:literal $(,)?
    ) => {
        impl_drbg_class!(@class $class_name, $drbg_name, $drbg, $rust_class_name, $example_output, "");

        impl_drbg_class!(@pymethods $class_name, $rust_class_name, $max_output, $example_output, {
            #[new]
            #[pyo3(signature = (entropy, nonce, personalization_string = None, *, reseed_limit = None, prediction_resistance = false))]
            fn new(
                entropy: PyBuffer<u8>,
                nonce: PyBuffer<u8>,
                personalization_string: Option<PyBuffer<u8>>,
                reseed_limit: Option<u64>,
                prediction_resistance: bool,
            ) -> PyResult<Self> {
                let personalization_string = personalization_string.as_ref().map(pybuffer_get_bytes).transpose()?;
                let drbg = <$drbg>::new(
                    pybuffer_get_bytes(&entropy)?,
                    pybuffer_get_bytes(&nonce)?,
                    personalization_string.unwrap_or_default(),
                    drbg_policy(reseed_limit, prediction_resistance),
                )
                .map_err(seed_error_to_pyerr)?;
                Ok(Self { drbg })
            }
        });
    };

    // CTR DRBGs are instantiated with a derivation function by default, but can also be
    // instantiated without one using the `without_df` classmethod
    (
        drbg_kind                  = ctr,
        pyclass_name               = $class_name:literal,
        drbg_name                  = $drbg_name:literal,
        rust_drbg_name             = $drbg:ty,
        rust_class_name            = $rust_class_name:ident,
        max_output                 = $max_output:expr,
        seed_len                   = $seed_len:literal,
        example_output             = $example_output:literal,
        example_output_without_df  = $example_output_without_df:literal $(,)?
    ) => {
        impl_drbg_class!(
            @class $class_name, $drbg_name, $drbg, $rust_class_name, $example_output,
            concat!(
                "\n",
                "A derivation function is used to process the entropy, nonce and personalization\n",
                "string. To instantiate the DRBG without a derivation function, use\n",
                ":meth:`", $class_name, ".without_df`.\n",
            )
        );

        impl_drbg_class!(@pymethods $class_name, $rust_class_name, $max_output, $example_output, {
            #[new]
            #[pyo3(signature = (entropy, nonce, personalization_string = None, *, reseed_limit = None, prediction_resistance = false))]
            fn new(
                entropy: PyBuffer<u8>,
                nonce: PyBuffer<u8>,
                personalization_string: Option<PyBuffer<u8>>,
                reseed_limit: Option<u64>,
                prediction_resistance: bool,
            ) -> PyResult<Self> {
                let personalization_string = personalization_string.as_ref().map(pybuffer_get_bytes).transpose()?;
                let drbg = <$drbg>::new_with_df(
                    pybuffer_get_bytes(&entropy)?,
                    pybuffer_get_bytes(&nonce)?,
                    personalization_string.unwrap_or_default(),
                    drbg_policy(reseed_limit, prediction_resistance),
                )
                .map_err(seed_error_to_pyerr)?;
                Ok(Self { drbg })
            }

            #[doc=concat!(
                "Instantiate the ", $class_name, " without a derivation function\n",
                "\n",
                "Without a derivation function the entropy must be exactly ", stringify!($seed_len), " bytes of\n",
                "full entropy, no nonce is used, and the personalization string and any additional\n",
                "input must be at most ", stringify!($seed_len), " bytes.\n",
                "\n",
                "Example:\n",
                "\n",
                ".. code-block:: python\n",
                "\n",
                "   >>> from nist_drbg_py import ", $class_name, "\n",
                "   >>> drbg = ", $class_name, ".without_df(b\"\\x01\" * ", stringify!($seed_len), ")\n",
                "   >>> drbg.generate(16).hex()\n",
                "   ", $example_output_without_df, "\n",
            )]
            #[classmethod]
            #[pyo3(signature = (entropy, personalization_string = None, *, reseed_limit = None, prediction_resistance = false))]
            fn without_df(
                _cls: &Bound<'_, pyo3::types::PyType>,
                entropy: PyBuffer<u8>,
                personalization_string: Option<PyBuffer<u8>>,
                reseed_limit: Option<u64>,
                prediction_resistance: bool,
            ) -> PyResult<Self> {
                let personalization_string = personalization_string.as_ref().map(pybuffer_get_bytes).transpose()?;
                let drbg = <$drbg>::new(
                    pybuffer_get_bytes(&entropy)?,
                    personalization_string.unwrap_or_default(),
                    drbg_policy(reseed_limit, prediction_resistance),
                )
                .map_err(seed_error_to_pyerr)?;
                Ok(Self { drbg })
            }
        });
    };

    (@class $class_name:literal, $drbg_name:literal, $drbg:ty, $rust_class_name:ident, $example_output:literal, $extra_doc:expr) => {
        #[pyclass(module="nist_drbg_py", name=$class_name)]
        #[doc=concat!(
            $class_name, " implements ", $drbg_name, " from NIST SP 800-90A Rev. 1\n",
            $extra_doc,
            "\n",
            "The optional ``reseed_limit`` sets the number of calls to ``generate()`` allowed before\n",
            "``reseed()`` must be called, it is clamped to the range permitted by NIST and defaults to\n",
            "the NIST recommended interval. When ``prediction_resistance`` is ``True``, ``reseed()``\n",
            "must be called before every call to ``generate()``.\n",
            "\n",
            "Example:\n",
            "\n",
            ".. code-block:: python\n",
            "\n",
            "   >>> from nist_drbg_py import ", $class_name, "\n",
            "   >>> drbg = ", $class_name, "(b\"\\x01\" * 32, b\"\\x02\" * 16)\n",
            "   >>> drbg.generate(16).hex()\n",
            "   ", $example_output, "\n",
        )]
        struct $rust_class_name {
            drbg: $drbg,
        }
    };

    // Annoyingly you cannot use a macro in a #[pymethods] block to define methods, so the
    // constructors are passed in as tokens and spliced in alongside the shared methods.
    (@pymethods $class_name:literal, $rust_class_name:ident, $max_output:expr, $example_output:literal, { $($constructors:tt)* }) => {
        #[pymethods]
        impl $rust_class_name {
            $($constructors)*

            #[doc=concat!(
                "Generate `n` pseudorandom bytes, optionally mixing in `additional_input`\n",
                "\n",
                "Raises :class:`ReseedRequiredError` when the DRBG must be reseeded first.\n",
                "\n",
                "Example:\n",
                "\n",
                ".. code-block:: python\n",
                "\n",
                "   >>> from nist_drbg_py import ", $class_name, "\n",
                "   >>> drbg = ", $class_name, "(b\"\\x01\" * 32, b\"\\x02\" * 16)\n",
                "   >>> drbg.generate(16).hex()\n",
                "   ", $example_output, "\n",
            )]
            #[pyo3(signature = (n, additional_input = None))]
            fn generate<'py>(
                &mut self,
                py: Python<'py>,
                n: usize,
                additional_input: Option<PyBuffer<u8>>,
            ) -> PyResult<Bound<'py, PyBytes>> {
                drbg_generate(py, &mut self.drbg, n, $max_output, additional_input)
            }

            #[doc=concat!(
                "Fill the input buffer with pseudorandom bytes, optionally mixing in `additional_input`\n",
                "\n",
                "Example:\n",
                "\n",
                ".. code-block:: python\n",
                "\n",
                "   >>> from nist_drbg_py import ", $class_name, "\n",
                "   >>> drbg = ", $class_name, "(b\"\\x01\" * 32, b\"\\x02\" * 16)\n",
                "   >>> buf = bytearray(16)\n",
                "   >>> drbg.generate_into(buf)\n",
                "   >>> buf.hex()\n",
                "   ", $example_output, "\n",
            )]
            #[pyo3(signature = (buf, additional_input = None))]
            fn generate_into(
                &mut self,
                buf: PyBuffer<u8>,
                additional_input: Option<PyBuffer<u8>>,
            ) -> PyResult<()> {
                drbg_generate_buffer(&mut self.drbg, buf, additional_input)
            }

            #[doc=concat!(
                "Reseed the DRBG with fresh `entropy`, optionally mixing in `additional_input`\n",
                "\n",
                "This resets the reseed counter.\n",
                "\n",
                "Example:\n",
                "\n",
                ".. code-block:: python\n",
                "\n",
                "   >>> from nist_drbg_py import ", $class_name, "\n",
                "   >>> drbg = ", $class_name, "(b\"\\x01\" * 32, b\"\\x02\" * 16, prediction_resistance=True)\n",
                "   >>> drbg.reseed(b\"\\x03\" * 32)\n",
                "   >>> out = drbg.generate(16)\n",
            )]
            #[pyo3(signature = (entropy, additional_input = None))]
            fn reseed(
                &mut self,
                entropy: PyBuffer<u8>,
                additional_input: Option<PyBuffer<u8>>,
            ) -> PyResult<()> {
                drbg_reseed(&mut self.drbg, entropy, additional_input)
            }

            fn __str__(&self) -> String {
                String::from($class_name)
            }
        }
    };
}

/* Hash DRBG */

#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "Sha1Drbg",
    drbg_name       = "Hash_DRBG using SHA-1",
    rust_drbg_name  = nist_drbg_rs::Sha1Drbg,
    rust_class_name = Sha1Drbg,
    max_output      = nist_drbg_rs::HASH_MAX_OUTPUT,
    example_output  = "'be0a8ed3bd00db78c24c9fd61e59eaa1'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "Sha224Drbg",
    drbg_name       = "Hash_DRBG using SHA-224",
    rust_drbg_name  = nist_drbg_rs::Sha224Drbg,
    rust_class_name = Sha224Drbg,
    max_output      = nist_drbg_rs::HASH_MAX_OUTPUT,
    example_output  = "'a4e284389e0afc1f46ac077d6c266487'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "Sha512_224Drbg",
    drbg_name       = "Hash_DRBG using SHA-512/224",
    rust_drbg_name  = nist_drbg_rs::Sha512_224Drbg,
    rust_class_name = Sha512_224Drbg,
    max_output      = nist_drbg_rs::HASH_MAX_OUTPUT,
    example_output  = "'a11e8b0dcd5c3576d135af8c23c6a2cb'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "Sha256Drbg",
    drbg_name       = "Hash_DRBG using SHA-256",
    rust_drbg_name  = nist_drbg_rs::Sha256Drbg,
    rust_class_name = Sha256Drbg,
    max_output      = nist_drbg_rs::HASH_MAX_OUTPUT,
    example_output  = "'9ccbf70437004abf543714e4d1b7eb91'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "Sha512_256Drbg",
    drbg_name       = "Hash_DRBG using SHA-512/256",
    rust_drbg_name  = nist_drbg_rs::Sha512_256Drbg,
    rust_class_name = Sha512_256Drbg,
    max_output      = nist_drbg_rs::HASH_MAX_OUTPUT,
    example_output  = "'d2860b6972bbe87e013c3a5e0d2b7134'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "Sha384Drbg",
    drbg_name       = "Hash_DRBG using SHA-384",
    rust_drbg_name  = nist_drbg_rs::Sha384Drbg,
    rust_class_name = Sha384Drbg,
    max_output      = nist_drbg_rs::HASH_MAX_OUTPUT,
    example_output  = "'e6c96fd91fae79e83604a9d3009a9830'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "Sha512Drbg",
    drbg_name       = "Hash_DRBG using SHA-512",
    rust_drbg_name  = nist_drbg_rs::Sha512Drbg,
    rust_class_name = Sha512Drbg,
    max_output      = nist_drbg_rs::HASH_MAX_OUTPUT,
    example_output  = "'bfb8707d0fb0de6884772cdefabc423b'",
);

/* HMAC DRBG */

#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "HmacSha1Drbg",
    drbg_name       = "HMAC_DRBG using SHA-1",
    rust_drbg_name  = nist_drbg_rs::HmacSha1Drbg,
    rust_class_name = HmacSha1Drbg,
    max_output      = nist_drbg_rs::HMAC_MAX_OUTPUT,
    example_output  = "'70c8bf3cc0a8df4e71c72a6519b4ff6d'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "HmacSha224Drbg",
    drbg_name       = "HMAC_DRBG using SHA-224",
    rust_drbg_name  = nist_drbg_rs::HmacSha224Drbg,
    rust_class_name = HmacSha224Drbg,
    max_output      = nist_drbg_rs::HMAC_MAX_OUTPUT,
    example_output  = "'a04d1d9842a447852273de628716cdd6'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "HmacSha512_224Drbg",
    drbg_name       = "HMAC_DRBG using SHA-512/224",
    rust_drbg_name  = nist_drbg_rs::HmacSha512_224Drbg,
    rust_class_name = HmacSha512_224Drbg,
    max_output      = nist_drbg_rs::HMAC_MAX_OUTPUT,
    example_output  = "'c8dd8d30ddb7188771a8dcb818df3100'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "HmacSha256Drbg",
    drbg_name       = "HMAC_DRBG using SHA-256",
    rust_drbg_name  = nist_drbg_rs::HmacSha256Drbg,
    rust_class_name = HmacSha256Drbg,
    max_output      = nist_drbg_rs::HMAC_MAX_OUTPUT,
    example_output  = "'8ac405c0fbe9b32e77400911c0fb9942'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "HmacSha512_256Drbg",
    drbg_name       = "HMAC_DRBG using SHA-512/256",
    rust_drbg_name  = nist_drbg_rs::HmacSha512_256Drbg,
    rust_class_name = HmacSha512_256Drbg,
    max_output      = nist_drbg_rs::HMAC_MAX_OUTPUT,
    example_output  = "'d6032275a75c42e3f741c6fa44b3dfe6'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "HmacSha384Drbg",
    drbg_name       = "HMAC_DRBG using SHA-384",
    rust_drbg_name  = nist_drbg_rs::HmacSha384Drbg,
    rust_class_name = HmacSha384Drbg,
    max_output      = nist_drbg_rs::HMAC_MAX_OUTPUT,
    example_output  = "'6c217db52df1544651213dc250ba6880'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind       = hash,
    pyclass_name    = "HmacSha512Drbg",
    drbg_name       = "HMAC_DRBG using SHA-512",
    rust_drbg_name  = nist_drbg_rs::HmacSha512Drbg,
    rust_class_name = HmacSha512Drbg,
    max_output      = nist_drbg_rs::HMAC_MAX_OUTPUT,
    example_output  = "'92a406548cf62ee048b5cb61a0d375bc'",
);

/* CTR DRBG */

#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind                 = ctr,
    pyclass_name              = "TdeaCtrDrbg",
    drbg_name                 = "CTR_DRBG using three-key TDEA",
    rust_drbg_name            = nist_drbg_rs::TdeaCtrDrbg,
    rust_class_name           = TdeaCtrDrbg,
    max_output                = <nist_drbg_rs::TdeaLimits as nist_drbg_rs::CtrModeLimits>::MAX_OUTPUT,
    seed_len                  = 29,
    example_output            = "'413375e6fe092b92da1932df62338cd8'",
    example_output_without_df = "'4c5e04b21f144799bc9a650cbcac415a'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind                 = ctr,
    pyclass_name              = "AesCtr128Drbg",
    drbg_name                 = "CTR_DRBG using AES-128",
    rust_drbg_name            = nist_drbg_rs::AesCtr128Drbg,
    rust_class_name           = AesCtr128Drbg,
    max_output                = <nist_drbg_rs::AesLimits as nist_drbg_rs::CtrModeLimits>::MAX_OUTPUT,
    seed_len                  = 32,
    example_output            = "'ae8302ff9474d1109aeef45072176a25'",
    example_output_without_df = "'296a7ac253e8260c4fa018fbd1f5889b'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind                 = ctr,
    pyclass_name              = "AesCtr192Drbg",
    drbg_name                 = "CTR_DRBG using AES-192",
    rust_drbg_name            = nist_drbg_rs::AesCtr192Drbg,
    rust_class_name           = AesCtr192Drbg,
    max_output                = <nist_drbg_rs::AesLimits as nist_drbg_rs::CtrModeLimits>::MAX_OUTPUT,
    seed_len                  = 40,
    example_output            = "'e355ad24e6b1382465f0aa7a27516590'",
    example_output_without_df = "'9aa2d9b3cffe4f4f642a071ca3dfdfca'",
);
#[rustfmt::skip]
impl_drbg_class!(
    drbg_kind                 = ctr,
    pyclass_name              = "AesCtr256Drbg",
    drbg_name                 = "CTR_DRBG using AES-256",
    rust_drbg_name            = nist_drbg_rs::AesCtr256Drbg,
    rust_class_name           = AesCtr256Drbg,
    max_output                = <nist_drbg_rs::AesLimits as nist_drbg_rs::CtrModeLimits>::MAX_OUTPUT,
    seed_len                  = 48,
    example_output            = "'692d51b5a8ca6b678f5af8ce61e27378'",
    example_output_without_df = "'447288916b4987cf94111f1585c65698'",
);

/// A Python package for the NIST SP 800-90A Rev. 1 Deterministic Random Bit
/// Generators (DRBGs): Hash DRBG, HMAC DRBG and CTR DRBG, built with pyO3
/// bindings to the nist-drbg-rs Rust crate.
#[pymodule]
fn nist_drbg_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("DrbgError", m.py().get_type::<DrbgError>())?;
    m.add(
        "ReseedRequiredError",
        m.py().get_type::<ReseedRequiredError>(),
    )?;
    m.add("InvalidInputError", m.py().get_type::<InvalidInputError>())?;

    m.add_class::<Sha1Drbg>()?;
    m.add_class::<Sha224Drbg>()?;
    m.add_class::<Sha512_224Drbg>()?;
    m.add_class::<Sha256Drbg>()?;
    m.add_class::<Sha512_256Drbg>()?;
    m.add_class::<Sha384Drbg>()?;
    m.add_class::<Sha512Drbg>()?;

    m.add_class::<HmacSha1Drbg>()?;
    m.add_class::<HmacSha224Drbg>()?;
    m.add_class::<HmacSha512_224Drbg>()?;
    m.add_class::<HmacSha256Drbg>()?;
    m.add_class::<HmacSha512_256Drbg>()?;
    m.add_class::<HmacSha384Drbg>()?;
    m.add_class::<HmacSha512Drbg>()?;

    m.add_class::<TdeaCtrDrbg>()?;
    m.add_class::<AesCtr128Drbg>()?;
    m.add_class::<AesCtr192Drbg>()?;
    m.add_class::<AesCtr256Drbg>()?;

    Ok(())
}
