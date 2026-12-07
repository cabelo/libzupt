#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline FIPS 204 external Pure ML-DSA signature verification fixtures."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    fixture = root / "tests/vectors/mldsa_sigver.json"
    sources = json.loads((root / "tests/vectors/mldsa_sources.json").read_text())
    raw = fixture.read_bytes()
    if hashlib.sha256(raw).hexdigest() != sources["fixture_sha256"]:
        raise AssertionError("ML-DSA fixture hash mismatch")
    data = json.loads(raw)
    lib = ctypes.CDLL(str(Path(args.library).resolve()))
    lib.zupt_mldsa_is_supported.argtypes = [ctypes.c_int]
    lib.zupt_mldsa_is_supported.restype = ctypes.c_int
    verify = lib.zupt_mldsa_verify
    verify.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                      ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                      ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    verify.restype = ctypes.c_int
    passed = 0
    for case in data["tests"]:
        algorithm = case["algorithm"]
        if lib.zupt_mldsa_is_supported(algorithm) != 1:
            raise AssertionError(f"ML-DSA-{algorithm} backend unavailable")
        pk, message, context, signature = (bytes.fromhex(case[k]) for k in
                                          ("pk", "message", "context", "signature"))
        status = verify(algorithm, pk, len(pk), message, len(message),
                        context, len(context), signature, len(signature))
        expected = 0 if case["testPassed"] else -5
        if status != expected:
            raise AssertionError(f"NIST tcId={case['tcId']}: status {status}, expected {expected}")
        passed += 1
    if passed != sources["cases"]:
        raise AssertionError("Unexpected number of ML-DSA fixtures")
    print(f"{passed} NIST ACVP Pure ML-DSA verification cases passed")


if __name__ == "__main__":
    main()
