// SPDX-License-Identifier: MIT
#include "zupt.hpp"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <type_traits>

static_assert(!std::is_copy_constructible<zupt::SignatureKeyPair>::value,
              "Signing secrets must not be implicitly copied");
static_assert(std::is_move_constructible<zupt::SignatureKeyPair>::value,
              "Signing keys must be movable");

template<class Function>
static void throwsCode(Function fn, zupt::ErrorCode code) {
    bool caught = false;
    try { fn(); }
    catch (const zupt::ZuptError& error) { caught = error.code() == code; }
    assert(caught);
}

static void testAlgorithm(zupt::SignatureAlgorithm algorithm) {
    const auto c = static_cast<zupt_mldsa_algorithm>(algorithm);
    const zupt::SignatureGenerator signer(algorithm);
    assert(signer.isSupported() == bool(EXPECT_MLDSA_SUPPORTED));
    if (!signer.isSupported()) {
        throwsCode([&] { signer.generateKeyPair(); }, zupt::ErrorCode::ERR_UNSUPPORTED);
        std::vector<uint8_t> pk(zupt_mldsa_public_key_bytes(c), 0xa5);
        std::vector<uint8_t> sk(zupt_mldsa_secret_key_bytes(c), 0xa5);
        std::vector<uint8_t> sig(zupt_mldsa_signature_bytes(c), 0xa5);
        size_t size = sig.size();
        assert(zupt_mldsa_keypair(c, pk.data(), pk.size(), sk.data(), sk.size()) ==
               ZUPT_MLDSA_ERR_UNSUPPORTED);
        assert(zupt_mldsa_sign(c, sk.data(), sk.size(), nullptr, 0, nullptr, 0,
                              sig.data(), &size) == ZUPT_MLDSA_ERR_UNSUPPORTED);
        assert(size == 0);
        assert(zupt_mldsa_verify(c, pk.data(), pk.size(), nullptr, 0, nullptr, 0,
                                sig.data(), sig.size()) == ZUPT_MLDSA_ERR_UNSUPPORTED);
        return;
    }

    auto keys = signer.generateKeyPair();
    const auto other = signer.generateKeyPair();
    assert(keys.public_key != other.public_key);
    assert(keys.secret_key.size() == zupt_mldsa_secret_key_bytes(c));
    const std::vector<uint8_t> message{0, 1, 127, 255, 0, 42};
    const std::vector<uint8_t> context{'z', 'u', 'p', 't', 0, 255};
    auto signature = signer.sign(keys.secret_key, message, context);
    assert(signature.size() == zupt_mldsa_signature_bytes(c));
    assert(signer.verify(keys.public_key, message, signature, context));
    const auto randomized = signer.sign(keys.secret_key, message, context);
    assert(randomized != signature);
    assert(signer.verify(keys.public_key, message, randomized, context));
    assert(!signer.verify(other.public_key, message, signature, context));
    auto changed = message;
    changed.back() ^= 1;
    assert(!signer.verify(keys.public_key, changed, signature, context));
    assert(!signer.verify(keys.public_key, message, signature));
    auto changedContext = context;
    changedContext.back() ^= 1;
    assert(!signer.verify(keys.public_key, message, signature, changedContext));
    auto damaged = signature;
    damaged.back() ^= 1;
    assert(!signer.verify(keys.public_key, message, damaged, context));
    damaged = signature;
    damaged.pop_back();
    assert(!signer.verify(keys.public_key, message, damaged, context));
    damaged = signature;
    damaged.push_back(0);
    assert(!signer.verify(keys.public_key, message, damaged, context));
    assert(!signer.verify(keys.public_key, message, {}, context));

    const auto empty = signer.sign(keys.secret_key, {});
    assert(signer.verify(keys.public_key, {}, empty));
    std::vector<uint8_t> maximumContext(255, 0x80);
    const auto maximum = signer.sign(keys.secret_key, {}, maximumContext);
    assert(signer.verify(keys.public_key, {}, maximum, maximumContext));
    std::vector<uint8_t> largeMessage(1024 * 1024, 0x55);
    const auto large = signer.sign(keys.secret_key, largeMessage);
    assert(signer.verify(keys.public_key, largeMessage, large));
    maximumContext.push_back(0);
    throwsCode([&] { signer.sign(keys.secret_key, message, maximumContext); },
               zupt::ErrorCode::ERR_INVALID);
    throwsCode([&] { signer.verify(keys.public_key, message, signature, maximumContext); },
               zupt::ErrorCode::ERR_INVALID);
    throwsCode([&] { signer.sign(zupt::SecureBuffer(32), message); },
               zupt::ErrorCode::ERR_INVALID);
    throwsCode([&] { signer.verify({}, message, signature); }, zupt::ErrorCode::ERR_INVALID);

    size_t size = 0;
    assert(zupt_mldsa_sign(c, keys.secret_key.data(), keys.secret_key.size(),
        nullptr, 0, nullptr, 0, nullptr, &size) == ZUPT_MLDSA_OK);
    assert(size == signature.size());
    std::vector<uint8_t> guarded(size + 2, 0xa5);
    size_t capacity = size - 1;
    assert(zupt_mldsa_sign(c, keys.secret_key.data(), keys.secret_key.size(),
        nullptr, 0, nullptr, 0, guarded.data() + 1, &capacity) == ZUPT_MLDSA_ERR_BUFFER);
    assert(capacity == size);
    assert(std::all_of(guarded.begin(), guarded.end(), [](uint8_t x) { return x == 0xa5; }));
    capacity = size;
    assert(zupt_mldsa_sign(c, keys.secret_key.data(), keys.secret_key.size(),
        nullptr, 0, nullptr, 0, guarded.data() + 1, &capacity) == ZUPT_MLDSA_OK);
    assert(guarded.front() == 0xa5 && guarded.back() == 0xa5);
    assert(zupt_mldsa_verify(c, keys.public_key.data(), keys.public_key.size(),
        nullptr, 0, nullptr, 0, guarded.data() + 1, capacity) == ZUPT_MLDSA_OK);

    capacity = size;
    assert(zupt_mldsa_sign(c, keys.secret_key.data(), keys.secret_key.size(),
        nullptr, 1, nullptr, 0, guarded.data() + 1, &capacity) == ZUPT_MLDSA_ERR_ARGUMENT);
    assert(capacity == 0);
    assert(zupt_mldsa_sign(c, keys.secret_key.data(), keys.secret_key.size(),
        nullptr, 0, nullptr, 0, nullptr, nullptr) == ZUPT_MLDSA_ERR_ARGUMENT);
    capacity = size;
    assert(zupt_mldsa_sign(c, keys.secret_key.data(), keys.secret_key.size(),
        nullptr, 0, nullptr, 1, guarded.data() + 1, &capacity) == ZUPT_MLDSA_ERR_ARGUMENT);
    assert(capacity == 0);
    assert(zupt_mldsa_verify(c, keys.public_key.data(), keys.public_key.size(),
        nullptr, 1, nullptr, 0, signature.data(), signature.size()) == ZUPT_MLDSA_ERR_ARGUMENT);
    assert(zupt_mldsa_verify(c, keys.public_key.data(), keys.public_key.size(),
        nullptr, 0, nullptr, 1, signature.data(), signature.size()) == ZUPT_MLDSA_ERR_ARGUMENT);
    assert(zupt_mldsa_verify(c, keys.public_key.data(), keys.public_key.size(),
        nullptr, 0, nullptr, 0, nullptr, size) == ZUPT_MLDSA_ERR_ARGUMENT);
    assert(zupt_mldsa_verify(c, keys.public_key.data(), keys.public_key.size() - 1,
        nullptr, 0, nullptr, 0, signature.data(), signature.size()) == ZUPT_MLDSA_ERR_ARGUMENT);

    std::vector<uint8_t> pk(keys.public_key.size() + 2, 0xa5);
    std::vector<uint8_t> sk(keys.secret_key.size() + 2, 0xa5);
    assert(zupt_mldsa_keypair(c, pk.data() + 1, keys.public_key.size() - 1,
        sk.data() + 1, keys.secret_key.size()) == ZUPT_MLDSA_ERR_BUFFER);
    assert(std::all_of(sk.begin(), sk.end(), [](uint8_t x) { return x == 0xa5; }));
    assert(std::all_of(pk.begin(), pk.end(), [](uint8_t x) { return x == 0xa5; }));
    assert(zupt_mldsa_keypair(c, pk.data() + 1, keys.public_key.size(),
        sk.data() + 1, keys.secret_key.size()) == ZUPT_MLDSA_OK);
    assert(pk.front() == 0xa5 && pk.back() == 0xa5);
    assert(sk.front() == 0xa5 && sk.back() == 0xa5);
    assert(zupt_mldsa_keypair(c, sk.data(), keys.public_key.size(),
        sk.data() + 1, keys.secret_key.size()) == ZUPT_MLDSA_ERR_ARGUMENT);
    zupt::secureWipe(sk.data(), sk.size());

    // The expanded sk encoding has constrained coefficients: reject invalid input.
    zupt::SecureBuffer invalid(keys.secret_key.size());
    std::fill(invalid.data(), invalid.data() + invalid.size(), 0xff);
    throwsCode([&] { signer.sign(invalid, message); }, zupt::ErrorCode::ERR_CRYPTO);
    auto moved = std::move(keys);
    assert(keys.secret_key.size() == 0);
    assert(signer.verify(moved.public_key, message,
                         signer.sign(moved.secret_key, message)));
}

int main() {
    assert(zupt::SignatureGenerator().algorithm() == zupt::SignatureAlgorithm::ML_DSA_65);
    const auto unknown = static_cast<zupt_mldsa_algorithm>(0);
    assert(!zupt_mldsa_is_supported(unknown));
    assert(zupt_mldsa_public_key_bytes(unknown) == 0);
    assert(zupt_mldsa_secret_key_bytes(unknown) == 0);
    assert(zupt_mldsa_signature_bytes(unknown) == 0);
    throwsCode([] { zupt::SignatureGenerator(static_cast<zupt::SignatureAlgorithm>(0)); },
               zupt::ErrorCode::ERR_INVALID);
    for (auto algorithm : {zupt::SignatureAlgorithm::ML_DSA_44,
                           zupt::SignatureAlgorithm::ML_DSA_65,
                           zupt::SignatureAlgorithm::ML_DSA_87}) testAlgorithm(algorithm);
    std::cout << "ML-DSA C/C++ checks passed (backend " << EXPECT_MLDSA_SUPPORTED << ")\n";
}
