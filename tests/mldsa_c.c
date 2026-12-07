/* SPDX-License-Identifier: MIT */
#include "zupt_mldsa.h"
#include <string.h>

int main(void) {
    uint8_t pk[1952], sk[4032], signature[3309];
    const uint8_t message[] = {0, 1, 255, 0};
    const uint8_t context[] = {'c', 0, 'a', 'p', 'i'};
    size_t size = sizeof(signature);
    if (zupt_mldsa_public_key_bytes(ZUPT_MLDSA_65) != sizeof(pk)) return 1;
    if (!zupt_mldsa_is_supported(ZUPT_MLDSA_65)) {
        if (EXPECT_MLDSA_SUPPORTED) return 1;
        return zupt_mldsa_keypair(ZUPT_MLDSA_65, pk, sizeof(pk), sk, sizeof(sk)) ==
               ZUPT_MLDSA_ERR_UNSUPPORTED ? 0 : 1;
    }
    if (zupt_mldsa_keypair(ZUPT_MLDSA_65, pk, sizeof(pk), sk, sizeof(sk)) != 0) return 1;
    int result = zupt_mldsa_sign(ZUPT_MLDSA_65, sk, sizeof(sk), message, sizeof(message),
        context, sizeof(context), signature, &size);
    /* A volatile wipe keeps this standalone C example independent of C++ types. */
    volatile uint8_t *wipe = sk;
    for (size_t i = 0; i < sizeof(sk); ++i) wipe[i] = 0;
    if (result != ZUPT_MLDSA_OK || size != sizeof(signature)) return 1;
    if (zupt_mldsa_verify(ZUPT_MLDSA_65, pk, sizeof(pk), message, sizeof(message),
        context, sizeof(context), signature, size) != ZUPT_MLDSA_OK) return 1;
    signature[0] ^= 1;
    return zupt_mldsa_verify(ZUPT_MLDSA_65, pk, sizeof(pk), message, sizeof(message),
        context, sizeof(context), signature, size) == ZUPT_MLDSA_ERR_SIGNATURE ? 0 : 1;
}
