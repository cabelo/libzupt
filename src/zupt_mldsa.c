/* SPDX-License-Identifier: MIT */
#include "zupt_mldsa.h"

#ifdef ZUPT_MLDSA_OPENSSL
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#endif

size_t zupt_mldsa_public_key_bytes(zupt_mldsa_algorithm algorithm) {
    switch (algorithm) {
        case ZUPT_MLDSA_44: return 1312;
        case ZUPT_MLDSA_65: return 1952;
        case ZUPT_MLDSA_87: return 2592;
        default: return 0;
    }
}

size_t zupt_mldsa_secret_key_bytes(zupt_mldsa_algorithm algorithm) {
    switch (algorithm) {
        case ZUPT_MLDSA_44: return 2560;
        case ZUPT_MLDSA_65: return 4032;
        case ZUPT_MLDSA_87: return 4896;
        default: return 0;
    }
}

size_t zupt_mldsa_signature_bytes(zupt_mldsa_algorithm algorithm) {
    switch (algorithm) {
        case ZUPT_MLDSA_44: return 2420;
        case ZUPT_MLDSA_65: return 3309;
        case ZUPT_MLDSA_87: return 4627;
        default: return 0;
    }
}

#ifdef ZUPT_MLDSA_OPENSSL
static const char *algorithm_name(zupt_mldsa_algorithm algorithm) {
    switch (algorithm) {
        case ZUPT_MLDSA_44: return "ML-DSA-44";
        case ZUPT_MLDSA_65: return "ML-DSA-65";
        case ZUPT_MLDSA_87: return "ML-DSA-87";
        default: return NULL;
    }
}

static EVP_PKEY *import_key(zupt_mldsa_algorithm algorithm,
                            const uint8_t *bytes, size_t size, int private_key) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm_name(algorithm), NULL);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(
        private_key ? OSSL_PKEY_PARAM_PRIV_KEY : OSSL_PKEY_PARAM_PUB_KEY,
        (void *)bytes, size);
    params[1] = OSSL_PARAM_construct_end();
    if (!ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &key,
            private_key ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

/* Both pointers are non-NULL; subtraction avoids address-addition overflow. */
static int buffers_overlap(const uint8_t *a, size_t a_size,
                            const uint8_t *b, size_t b_size) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < a_size : x - y < b_size;
}
#endif

int zupt_mldsa_is_supported(zupt_mldsa_algorithm algorithm) {
    if (!zupt_mldsa_public_key_bytes(algorithm)) return 0;
#ifdef ZUPT_MLDSA_OPENSSL
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm_name(algorithm), NULL);
    EVP_SIGNATURE *sig = EVP_SIGNATURE_fetch(NULL, algorithm_name(algorithm), NULL);
    int supported = ctx != NULL && sig != NULL;
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(sig);
    return supported;
#else
    return 0;
#endif
}

int zupt_mldsa_keypair(zupt_mldsa_algorithm algorithm,
                      uint8_t *public_key, size_t public_key_capacity,
                      uint8_t *secret_key, size_t secret_key_capacity) {
    size_t pk_size = zupt_mldsa_public_key_bytes(algorithm);
    size_t sk_size = zupt_mldsa_secret_key_bytes(algorithm);
    if (!pk_size || !public_key || !secret_key) return ZUPT_MLDSA_ERR_ARGUMENT;
    if (public_key_capacity < pk_size || secret_key_capacity < sk_size)
        return ZUPT_MLDSA_ERR_BUFFER;
#ifdef ZUPT_MLDSA_OPENSSL
    EVP_PKEY *key = NULL;
    size_t pk_written = 0, sk_written = 0;
    int status = ZUPT_MLDSA_ERR_CRYPTO;
    if (buffers_overlap(public_key, pk_size, secret_key, sk_size))
        return ZUPT_MLDSA_ERR_ARGUMENT;
    if (!zupt_mldsa_is_supported(algorithm)) return ZUPT_MLDSA_ERR_UNSUPPORTED;
    key = EVP_PKEY_Q_keygen(NULL, NULL, algorithm_name(algorithm));
    if (key && EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
            public_key, pk_size, &pk_written) > 0 && pk_written == pk_size &&
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
            secret_key, sk_size, &sk_written) > 0 && sk_written == sk_size)
        status = ZUPT_MLDSA_OK;
    if (status != ZUPT_MLDSA_OK) {
        OPENSSL_cleanse(public_key, pk_size);
        OPENSSL_cleanse(secret_key, sk_size);
    }
    EVP_PKEY_free(key);
    return status;
#else
    return ZUPT_MLDSA_ERR_UNSUPPORTED;
#endif
}

int zupt_mldsa_sign(zupt_mldsa_algorithm algorithm,
                    const uint8_t *secret_key, size_t secret_key_len,
                    const uint8_t *message, size_t message_len,
                    const uint8_t *context, size_t context_len,
                    uint8_t *signature, size_t *signature_len) {
    size_t required = zupt_mldsa_signature_bytes(algorithm), capacity;
    if (!signature_len) return ZUPT_MLDSA_ERR_ARGUMENT;
    capacity = *signature_len;
    *signature_len = 0;
    if (!required || !secret_key ||
        secret_key_len != zupt_mldsa_secret_key_bytes(algorithm) ||
        (!message && message_len) || (!context && context_len) ||
        context_len > ZUPT_MLDSA_MAX_CONTEXT_BYTES)
        return ZUPT_MLDSA_ERR_ARGUMENT;
#ifdef ZUPT_MLDSA_OPENSSL
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    static const uint8_t empty = 0;
    size_t written = required;
    int status = ZUPT_MLDSA_ERR_CRYPTO;
    if (!zupt_mldsa_is_supported(algorithm)) return ZUPT_MLDSA_ERR_UNSUPPORTED;
    if (!signature || capacity < required) {
        *signature_len = required;
        return signature ? ZUPT_MLDSA_ERR_BUFFER : ZUPT_MLDSA_OK;
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
        (void *)(context ? context : &empty), context_len);
    params[1] = OSSL_PARAM_construct_end();
    key = import_key(algorithm, secret_key, secret_key_len, 1);
    ctx = EVP_MD_CTX_new();
    /* NULL digest selects Pure ML-DSA, including FIPS 204 message encoding.
     * Keep the provider's randomized signing default. */
    if (key && ctx && EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) > 0 &&
        EVP_DigestSign(ctx, signature, &written,
            message ? message : &empty, message_len) > 0 && written == required) {
        *signature_len = written;
        status = ZUPT_MLDSA_OK;
    } else {
        OPENSSL_cleanse(signature, required);
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return status;
#else
    (void)signature;
    (void)capacity;
    return ZUPT_MLDSA_ERR_UNSUPPORTED;
#endif
}

int zupt_mldsa_verify(zupt_mldsa_algorithm algorithm,
                      const uint8_t *public_key, size_t public_key_len,
                      const uint8_t *message, size_t message_len,
                      const uint8_t *context, size_t context_len,
                      const uint8_t *signature, size_t signature_len) {
    size_t required = zupt_mldsa_signature_bytes(algorithm);
    if (!required || !public_key ||
        public_key_len != zupt_mldsa_public_key_bytes(algorithm) ||
        (!message && message_len) || (!context && context_len) ||
        context_len > ZUPT_MLDSA_MAX_CONTEXT_BYTES || (!signature && signature_len))
        return ZUPT_MLDSA_ERR_ARGUMENT;
#ifdef ZUPT_MLDSA_OPENSSL
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    static const uint8_t empty = 0;
    int status = ZUPT_MLDSA_ERR_CRYPTO, result;
    if (!zupt_mldsa_is_supported(algorithm)) return ZUPT_MLDSA_ERR_UNSUPPORTED;
    if (signature_len != required) return ZUPT_MLDSA_ERR_SIGNATURE;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
        (void *)(context ? context : &empty), context_len);
    params[1] = OSSL_PARAM_construct_end();
    key = import_key(algorithm, public_key, public_key_len, 0);
    ctx = EVP_MD_CTX_new();
    if (key && ctx && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) > 0) {
        result = EVP_DigestVerify(ctx, signature, signature_len,
                                  message ? message : &empty, message_len);
        status = result == 1 ? ZUPT_MLDSA_OK :
                 result == 0 ? ZUPT_MLDSA_ERR_SIGNATURE : ZUPT_MLDSA_ERR_CRYPTO;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return status;
#else
    return ZUPT_MLDSA_ERR_UNSUPPORTED;
#endif
}
