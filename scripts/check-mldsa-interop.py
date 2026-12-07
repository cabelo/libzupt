#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cross-implementation Pure ML-DSA checks using pqcrypto 1.0.0."""
import argparse
import ctypes
import importlib
import importlib.metadata
import json
import secrets
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", required=True)
    parser.add_argument("--iterations", type=int, default=25)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("iterations must be positive")
    lib = ctypes.CDLL(str(Path(args.library).resolve()))
    lib.zupt_mldsa_is_supported.argtypes = [ctypes.c_int]
    lib.zupt_mldsa_is_supported.restype = ctypes.c_int
    lib.zupt_mldsa_keypair.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.c_void_p, ctypes.c_size_t]
    lib.zupt_mldsa_keypair.restype = ctypes.c_int
    lib.zupt_mldsa_sign.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                                  ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                                  ctypes.c_size_t, ctypes.c_void_p,
                                  ctypes.POINTER(ctypes.c_size_t)]
    lib.zupt_mldsa_sign.restype = ctypes.c_int
    lib.zupt_mldsa_verify.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                                    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                                    ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    lib.zupt_mldsa_verify.restype = ctypes.c_int
    checks = 0

    def check(condition, message):
        nonlocal checks
        if not condition:
            raise AssertionError(message)
        checks += 1

    def own_sign(algorithm, sk, message, context, signature_size):
        output = ctypes.create_string_buffer(signature_size)
        length = ctypes.c_size_t(signature_size)
        check(lib.zupt_mldsa_sign(algorithm, sk, len(sk), message, len(message),
              context, len(context), output, ctypes.byref(length)) == 0,
              f"ML-DSA-{algorithm} sign failed")
        check(length.value == signature_size, "wrong signature size")
        return output.raw

    def own_verify(algorithm, pk, message, context, signature):
        return lib.zupt_mldsa_verify(algorithm, pk, len(pk), message, len(message),
                                    context, len(context), signature, len(signature))

    for algorithm in (44, 65, 87):
        reference = importlib.import_module(f"pqcrypto.sign.ml_dsa_{algorithm}")
        check(lib.zupt_mldsa_is_supported(algorithm) == 1, "backend unavailable")
        for iteration in range(args.iterations):
            message = b"" if iteration == 0 else secrets.token_bytes(17 * iteration)
            # pqcrypto 1.0.0 rejects long contexts; test its interoperable subset.
            # The C/C++ suite and NIST fixtures separately cover long contexts.
            context = (b"", b"zupt\x00\xff")[iteration % 2]
            pk, sk = reference.keygen()
            signature = reference.sign(sk, message, context=context)
            check(own_verify(algorithm, pk, message, context, signature) == 0,
                  "reference signature rejected by libzupt")
            generated = own_sign(algorithm, sk, message, context, reference.SIGNATURE_SIZE)
            # pqcrypto 1.0.0 returns None for success and raises on rejection.
            reference.verify(pk, message, generated, context=context)
            checks += 1
            own_pk = ctypes.create_string_buffer(reference.PUBLIC_KEY_SIZE)
            own_sk = ctypes.create_string_buffer(reference.SECRET_KEY_SIZE)
            try:
                check(lib.zupt_mldsa_keypair(algorithm, own_pk, len(own_pk),
                      own_sk, len(own_sk)) == 0, "key generation failed")
                generated = own_sign(algorithm, own_sk.raw, message, context,
                                     reference.SIGNATURE_SIZE)
                reference.verify(own_pk.raw, message, generated, context=context)
                checks += 1
                signature = reference.sign(own_sk.raw, message, context=context)
                check(own_verify(algorithm, own_pk.raw, message, context, signature) == 0,
                      "reference could not sign using libzupt key")
                changed = bytes([signature[0] ^ 1]) + signature[1:]
                check(own_verify(algorithm, own_pk.raw, message, context, changed) == -5,
                      "modified signature accepted")
                check(own_verify(algorithm, own_pk.raw, message + b"\x00", context,
                                 signature) == -5, "modified message accepted")
                wrong_context = b"wrong" if context != b"wrong" else b"different"
                check(own_verify(algorithm, own_pk.raw, message, wrong_context,
                                 signature) == -5, "wrong context accepted")
            finally:
                ctypes.memset(own_sk, 0, len(own_sk))
            # Python/reference copies of sk cannot be reliably wiped here.
            # Use only disposable test keys in this developer test harness.
    print(json.dumps({"suite": "Pure ML-DSA-44/65/87 interop", "reference": "pqcrypto",
                      "reference_version": importlib.metadata.version("pqcrypto"),
                      "iterations_per_algorithm": args.iterations,
                      "checks_passed": checks, "failed": 0}))


if __name__ == "__main__":
    main()
