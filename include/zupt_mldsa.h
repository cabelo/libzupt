/* SPDX-License-Identifier: MIT */
/** @file zupt_mldsa.h
 *  @brief Detached Pure ML-DSA signatures (FIPS 204).
 *
 *  Keys are raw FIPS 204 pk/sk bytes, not ZKEY, PEM, DER or 32-byte seeds.
 *  Enable the backend with -DLIBZUPT_ENABLE_MLDSA=ON (OpenSSL >= 3.5).
 *  Symbols and size helpers also exist without the backend; operations then
 *  return ZUPT_MLDSA_ERR_UNSUPPORTED. No encryption format is changed.
 */
#ifndef ZUPT_MLDSA_H
#define ZUPT_MLDSA_H

#include "zupt_cxx.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum zupt_mldsa_algorithm {
    ZUPT_MLDSA_44 = 44,
    ZUPT_MLDSA_65 = 65,
    ZUPT_MLDSA_87 = 87
} zupt_mldsa_algorithm;

typedef enum zupt_mldsa_status {
    ZUPT_MLDSA_OK = 0,
    ZUPT_MLDSA_ERR_ARGUMENT = -1,
    ZUPT_MLDSA_ERR_BUFFER = -2,
    ZUPT_MLDSA_ERR_UNSUPPORTED = -3,
    ZUPT_MLDSA_ERR_CRYPTO = -4,
    ZUPT_MLDSA_ERR_SIGNATURE = -5
} zupt_mldsa_status;

#define ZUPT_MLDSA_MAX_CONTEXT_BYTES 255
#define ZUPT_MLDSA_MAX_PUBLIC_KEY_BYTES 2592
#define ZUPT_MLDSA_MAX_SECRET_KEY_BYTES 4896
#define ZUPT_MLDSA_MAX_SIGNATURE_BYTES 4627

/** Size helpers return zero for an unknown algorithm, even without a backend. */
ZUPT_API size_t zupt_mldsa_public_key_bytes(zupt_mldsa_algorithm algorithm);
ZUPT_API size_t zupt_mldsa_secret_key_bytes(zupt_mldsa_algorithm algorithm);
ZUPT_API size_t zupt_mldsa_signature_bytes(zupt_mldsa_algorithm algorithm);
/** Return 1 if this build and the active OpenSSL provider support algorithm. */
ZUPT_API int zupt_mldsa_is_supported(zupt_mldsa_algorithm algorithm);

/** Generate fresh keys. Buffers must not overlap and must hold at least the
 *  sizes returned above. Only those bytes are written. On cryptographic failure,
 *  those bytes are wiped; argument/capacity failures leave buffers untouched.
 *  The caller must wipe the secret key before releasing its storage.
 */
ZUPT_API int zupt_mldsa_keypair(
    zupt_mldsa_algorithm algorithm,
    uint8_t *public_key, size_t public_key_capacity,
    uint8_t *secret_key, size_t secret_key_capacity);

/** Sign the complete message with randomized Pure ML-DSA (no external hash).
 *  A context of 0..255 binary bytes is authenticated; the verifier must use
 *  exactly the same context. A NULL message/context is allowed only at length 0.
 *  secret_key_len must equal the selected raw sk size.
 *
 *  *signature_len is capacity on entry and actual size on success. A NULL
 *  signature queries the required size without validating the key contents.
 *  A short buffer returns ERR_BUFFER and the required size without writing.
 *  Other failures set *signature_len to zero. Do not overlap inputs/outputs.
 */
ZUPT_API int zupt_mldsa_sign(
    zupt_mldsa_algorithm algorithm,
    const uint8_t *secret_key, size_t secret_key_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *context, size_t context_len,
    uint8_t *signature, size_t *signature_len);

/** Return OK (zero) only for a valid signature; ERR_SIGNATURE for a wrong,
 *  truncated or oversized signature; other negative codes for API/backend
 *  failures. public_key_len must equal the selected raw pk size. Always
 *  compare explicitly with ZUPT_MLDSA_OK; this is not a boolean API.
 */
ZUPT_API int zupt_mldsa_verify(
    zupt_mldsa_algorithm algorithm,
    const uint8_t *public_key, size_t public_key_len,
    const uint8_t *message, size_t message_len,
    const uint8_t *context, size_t context_len,
    const uint8_t *signature, size_t signature_len);

#ifdef __cplusplus
}
#endif
#endif
