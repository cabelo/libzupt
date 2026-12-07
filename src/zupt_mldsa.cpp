// SPDX-License-Identifier: MIT
#include "zupt.hpp"

namespace zupt {
namespace {
zupt_mldsa_algorithm cAlgorithm(SignatureAlgorithm algorithm) {
    return static_cast<zupt_mldsa_algorithm>(algorithm);
}

void checkSignatureStatus(int status) {
    if (status == ZUPT_MLDSA_OK) return;
    if (status == ZUPT_MLDSA_ERR_UNSUPPORTED)
        throw ZuptError(ErrorCode::ERR_UNSUPPORTED,
            "ML-DSA unavailable; build with LIBZUPT_ENABLE_MLDSA=ON and OpenSSL >= 3.5");
    if (status == ZUPT_MLDSA_ERR_ARGUMENT || status == ZUPT_MLDSA_ERR_BUFFER)
        throw ZuptError(ErrorCode::ERR_INVALID, "Invalid ML-DSA key, buffer or context");
    throw ZuptError(ErrorCode::ERR_CRYPTO, "ML-DSA backend operation failed");
}
}

SignatureGenerator::SignatureGenerator(SignatureAlgorithm algorithm) : algorithm_(algorithm) {
    if (!zupt_mldsa_public_key_bytes(cAlgorithm(algorithm)))
        throw ZuptError(ErrorCode::ERR_INVALID, "Unknown ML-DSA algorithm");
}

bool SignatureGenerator::isSupported() const noexcept {
    return zupt_mldsa_is_supported(cAlgorithm(algorithm_)) == 1;
}

SignatureKeyPair SignatureGenerator::generateKeyPair() const {
    auto algorithm = cAlgorithm(algorithm_);
    SignatureKeyPair keys{
        std::vector<uint8_t>(zupt_mldsa_public_key_bytes(algorithm)),
        SecureBuffer(zupt_mldsa_secret_key_bytes(algorithm))};
    checkSignatureStatus(zupt_mldsa_keypair(algorithm,
        keys.public_key.data(), keys.public_key.size(),
        keys.secret_key.data(), keys.secret_key.size()));
    return keys;
}

std::vector<uint8_t> SignatureGenerator::sign(const SecureBuffer& secret_key,
    const std::vector<uint8_t>& message, const std::vector<uint8_t>& context) const {
    auto algorithm = cAlgorithm(algorithm_);
    std::vector<uint8_t> signature(zupt_mldsa_signature_bytes(algorithm));
    size_t size = signature.size();
    checkSignatureStatus(zupt_mldsa_sign(algorithm, secret_key.data(), secret_key.size(),
        message.data(), message.size(), context.data(), context.size(), signature.data(), &size));
    signature.resize(size);
    return signature;
}

bool SignatureGenerator::verify(const std::vector<uint8_t>& public_key,
    const std::vector<uint8_t>& message, const std::vector<uint8_t>& signature,
    const std::vector<uint8_t>& context) const {
    int status = zupt_mldsa_verify(cAlgorithm(algorithm_), public_key.data(), public_key.size(),
        message.data(), message.size(), context.data(), context.size(),
        signature.data(), signature.size());
    if (status == ZUPT_MLDSA_ERR_SIGNATURE) return false;
    checkSignatureStatus(status);
    return true;
}
}
