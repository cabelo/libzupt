// SPDX-License-Identifier: MIT
#include "zupt.hpp"
#include <iostream>

int main() {
    try {
        const zupt::SignatureGenerator signer; // ML-DSA-65
        const auto keys = signer.generateKeyPair();
        const std::vector<uint8_t> transaction{'A', 'l', 'i', 'c', 'e', 0, 'B', 'o', 'b'};
        const std::vector<uint8_t> context{'z', 'u', 'p', 't', '/', 't', 'x', '/', '1'};
        const auto signature = signer.sign(keys.secret_key, transaction, context);
        if (!signer.verify(keys.public_key, transaction, signature, context)) return 1;
        auto changed = transaction;
        changed.back() ^= 1;
        if (signer.verify(keys.public_key, changed, signature, context)) return 1;
        std::cout << "ML-DSA-65: signature verified; changed transaction rejected\n"
                  << "Public key: " << keys.public_key.size() << " bytes; secret key: "
                  << keys.secret_key.size() << " bytes; signature: " << signature.size()
                  << " bytes\n";
    } catch (const zupt::ZuptError& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
