# ML-DSA digital signatures

libzupt provides detached Pure ML-DSA signatures through an optional OpenSSL
3.5+ backend. ML-DSA authenticates messages and their signer. Existing
ML-KEM-768/X25519 encryption, ZKEY keys and ZUP2 envelopes are unchanged.
Signing keys are a separate key pair and cannot be used as recipient keys.

## Build

Install OpenSSL 3.5+ development headers and libcrypto, then build:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DLIBZUPT_ENABLE_MLDSA=ON
cmake --build build --config Release --parallel 2
ctest --test-dir build -C Release --output-on-failure
./build/examples/zupt_example_mldsa
cmake --install build --config Release --prefix "$PWD/install"
```

For a nonstandard installation add `-DOPENSSL_ROOT_DIR=/path/to/openssl`.
There is no build-time download of OpenSSL. The option defaults to OFF so
existing builds keep their dependency-free core. With OFF, signature API
symbols and size helpers are still present; cryptographic operations report
`ZUPT_MLDSA_ERR_UNSUPPORTED` / `ErrorCode::ERR_UNSUPPORTED`. An enabled build
requires a provider that implements the selected algorithm; use
`zupt_mldsa_is_supported()` or `SignatureGenerator::isSupported()` to check.

The installed CMake config exports `libzupt_MLDSA_ENABLED` and finds libcrypto
for both shared and static consumers. pkg-config declares the dependency in
`Requires.private`. A shared-library consumer must deploy the matching
libcrypto runtime. Public headers expose no OpenSSL types.

## Algorithms and encodings

| Algorithm | NIST category | Raw public key (pk) | Raw expanded secret key (sk) | Signature |
| --- | --- | --- | --- | --- |
| ML-DSA-44 | 2 | 1312 bytes | 2560 bytes | 2420 bytes |
| ML-DSA-65 (C++ default) | 3 | 1952 bytes | 4032 bytes | 3309 bytes |
| ML-DSA-87 | 5 | 2592 bytes | 4896 bytes | 4627 bytes |

Keys use FIPS 204 raw pk/sk encodings. Secret keys are **expanded keys**, not
32-byte generation seeds, PEM, DER or ZKEY files. Signatures are raw detached
bytes. The application must record and authenticate its algorithm choice,
protocol version, signer/public-key identity and context. No algorithm or
key identity is embedded in a signature. Check the public key against a
trusted source; successful verification proves possession of its secret
key, not the owner's identity by itself.

Sign the complete binary message. The backend performs the FIPS 204 Pure
ML-DSA encoding `0x00 || len(context) || context || message`. The optional
context is a binary string of at most 255 bytes and must match on both sides;
the empty context is the default. Signing uses OpenSSL's randomized default.
This API does not expose deterministic signing, test entropy, internal mu,
disabled message encoding, HashML-DSA or a streaming interface. Passing a
digest as the message signs those digest bytes using Pure ML-DSA; that does
not implement the standardized HashML-DSA variant.

## C++ API

```cpp
#include <zupt.hpp>

int main() {
    zupt::SignatureGenerator signer; // ML-DSA-65
    auto keys = signer.generateKeyPair();
    const std::vector<uint8_t> message{0, 1, 2, 255};
    const std::vector<uint8_t> context{'z', 'u', 'p', 't', '/', '1'};
    const auto signature = signer.sign(keys.secret_key, message, context);
    return signer.verify(keys.public_key, message, signature, context) ? 0 : 1;
}
```

Select another variant with
`zupt::SignatureGenerator(zupt::SignatureAlgorithm::ML_DSA_87)`.
`SignatureKeyPair` owns a public-key vector and a move-only `SecureBuffer`
for the secret key. Destruction and move assignment wipe secret storage.
The C++ `verify` method returns false for an invalid signature, including
incorrect lengths, and throws `ZuptError` for argument/backend failures.
It never turns backend errors into a valid result.

Use the existing `zupt_write_private_key()` helper when saving raw secret
bytes to disk. It reports failure if its secure-write checks fail. The new
ML-DSA API does not add an encrypted key store, PEM import/export or its own
key-file framing. Keep the variant with the file and protect key storage.

## C ABI and language bindings

Include `<zupt_mldsa.h>`. The exported functions are available to C and FFI
callers, including Python ctypes. Existing language-specific wrappers retain
their encryption APIs; this change does not add ML-DSA methods to those wrappers.

```c
#include <zupt_mldsa.h>

int main(void) {
    uint8_t pk[1952], sk[4032], signature[3309];
    const uint8_t message[] = {0, 1, 2, 255};
    size_t signature_len = sizeof(signature);
    if (zupt_mldsa_keypair(ZUPT_MLDSA_65, pk, sizeof(pk), sk, sizeof(sk)) != 0)
        return 1;
    int status = zupt_mldsa_sign(ZUPT_MLDSA_65, sk, sizeof(sk),
        message, sizeof(message), NULL, 0, signature, &signature_len);
    volatile uint8_t *wipe = sk;
    for (size_t i = 0; i < sizeof(sk); ++i) wipe[i] = 0;
    if (status != ZUPT_MLDSA_OK) return 1;
    return zupt_mldsa_verify(ZUPT_MLDSA_65, pk, sizeof(pk),
        message, sizeof(message), NULL, 0, signature, signature_len) ==
        ZUPT_MLDSA_OK ? 0 : 1;
}
```

Use the three `zupt_mldsa_*_bytes()` helpers for other variants. Keypair
capacities may exceed the required size; import lengths must match exactly.
Messages and contexts can contain zero bytes. NULL is allowed for either
only when its length is zero. Input/output buffers must not overlap.

For signing, `*signature_len` is capacity on entry and size on success.
A NULL signature requests its size without signing or validating key
contents. A small buffer is left untouched and returns the required size.
Other errors reset the output length to zero. A malformed expanded key or
a provider failure cannot produce a successful signature result.

| Return code | Meaning |
| --- | --- |
| `ZUPT_MLDSA_OK` (0) | Success; for verify, the signature is valid |
| `ZUPT_MLDSA_ERR_ARGUMENT` (-1) | Invalid algorithm, pointer, key length, overlapping key outputs or context |
| `ZUPT_MLDSA_ERR_BUFFER` (-2) | Output buffer too short |
| `ZUPT_MLDSA_ERR_UNSUPPORTED` (-3) | Backend disabled or algorithm unavailable |
| `ZUPT_MLDSA_ERR_CRYPTO` (-4) | Backend/key-import/signature-operation failure |
| `ZUPT_MLDSA_ERR_SIGNATURE` (-5) | Signature rejected, including wrong signature length |

Always compare verification status explicitly with `ZUPT_MLDSA_OK`. A
negative error is truthy in C. Callers own C secret-key buffers and must wipe
them before releasing storage.

## Validation

The ML-DSA C/C++ tests cover all variants, randomized signatures, independent
key pairs, binary and empty messages, a 1 MiB message, binary/255-byte contexts,
message/key/context/signature changes, malformed expanded keys, truncation,
NULL and short-buffer handling, output guards and the disabled backend.

The offline ACVP test runs 45 NIST external Pure ML-DSA verification cases,
including valid and invalid signatures. The fixture omits private keys and
pins the upstream commit and hashes in `tests/vectors/mldsa_sources.json`.
It does not cover HashML-DSA or the internal interface. This is regression
evidence, not CAVP/CMVP certification or an independent security audit.

For an independent implementation comparison (test dependency only):

```sh
python3 -m pip install pqcrypto==1.0.0
python3 scripts/check-mldsa-interop.py --library build/libzupt.so --iterations 25
```

The script signs in both directions, imports raw keys and rejects tampered
messages/signatures against pqcrypto's Rust ML-DSA implementation, including
empty and short binary contexts. pqcrypto 1.0.0 rejects long contexts; the
C/C++ suite separately covers the 255-byte maximum and the NIST fixtures
independently check nonempty context encoding. Installed shared/static package tests exercise the signature API
when the backend is enabled.

References:

- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [OpenSSL ML-DSA signatures](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
- [OpenSSL ML-DSA keys](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/)
- [NIST ACVP fixtures](https://github.com/usnistgov/ACVP-Server)
- [Português](pt-BR/MLDSA.md)
