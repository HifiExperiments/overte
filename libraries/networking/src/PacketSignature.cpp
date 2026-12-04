//
//  PacketSignature.cpp
//  libraries/networking/src
//
//  Copyright 2026 Overte contributors.
//
//  Distributed under the Apache License, Version 2.0.
//  See the accompanying file LICENSE or http://www.apache.org/licenses/LICENSE-2.0.html
//

#include "PacketSignature.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <QtCore/QMutexLocker>

PacketSignature::PacketSignature() = default;

PacketSignature::~PacketSignature() {
    if (_privateKey) {
        EVP_PKEY_free(_privateKey);
    }
}

bool PacketSignature::generate() {
    unsigned char seed[PUBLIC_KEY_SIZE];
    if (RAND_bytes(seed, sizeof(seed)) != 1) {
        return false;
    }

    EVP_PKEY* key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed, sizeof(seed));
    OPENSSL_cleanse(seed, sizeof(seed));
    if (!key) {
        return false;
    }

    unsigned char publicKey[PUBLIC_KEY_SIZE];
    size_t publicKeyLength = sizeof(publicKey);
    if (EVP_PKEY_get_raw_public_key(key, publicKey, &publicKeyLength) != 1 || publicKeyLength != PUBLIC_KEY_SIZE) {
        EVP_PKEY_free(key);
        return false;
    }

    QMutexLocker lock(&_lock);
    if (_privateKey) {
        EVP_PKEY_free(_privateKey);
    }
    _privateKey = key;
    _publicKey = QByteArray(reinterpret_cast<const char*>(publicKey), PUBLIC_KEY_SIZE);
    return true;
}

QByteArray PacketSignature::sign(const QByteArray& data) const {
    QMutexLocker lock(&_lock);
    if (!_privateKey) {
        return QByteArray();
    }

    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) {
        return QByteArray();
    }

    QByteArray signature(SIGNATURE_SIZE, 0);
    size_t signatureLength = SIGNATURE_SIZE;
    bool ok = EVP_DigestSignInit(context, nullptr, nullptr, nullptr, _privateKey) == 1
        && EVP_DigestSign(context, reinterpret_cast<unsigned char*>(signature.data()), &signatureLength,
                          reinterpret_cast<const unsigned char*>(data.constData()), data.size()) == 1
        && signatureLength == SIGNATURE_SIZE;
    EVP_MD_CTX_free(context);
    return ok ? signature : QByteArray();
}

bool PacketSignature::verify(const QByteArray& publicKey, const QByteArray& data, const QByteArray& signature) {
    if (publicKey.size() != PUBLIC_KEY_SIZE || signature.size() != SIGNATURE_SIZE) {
        return false;
    }

    EVP_PKEY* key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
        reinterpret_cast<const unsigned char*>(publicKey.constData()), publicKey.size());
    if (!key) {
        return false;
    }

    EVP_MD_CTX* context = EVP_MD_CTX_new();
    bool ok = false;
    if (context) {
        ok = EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1
            && EVP_DigestVerify(context, reinterpret_cast<const unsigned char*>(signature.constData()), signature.size(),
                                reinterpret_cast<const unsigned char*>(data.constData()), data.size()) == 1;
        EVP_MD_CTX_free(context);
    }
    EVP_PKEY_free(key);
    return ok;
}
