//
//  PacketSignature.h
//  libraries/networking/src
//
//  Copyright 2026 Overte contributors.
//
//  Distributed under the Apache License, Version 2.0.
//  See the accompanying file LICENSE or http://www.apache.org/licenses/LICENSE-2.0.html
//

#ifndef hifi_PacketSignature_h
#define hifi_PacketSignature_h

#include <QtCore/QByteArray>
#include <QtCore/QMutex>

struct evp_pkey_st;

class PacketSignature {
public:
    static const int PUBLIC_KEY_SIZE = 32;
    static const int SIGNATURE_SIZE = 64;

    PacketSignature();
    ~PacketSignature();

    PacketSignature(const PacketSignature&) = delete;
    PacketSignature& operator=(const PacketSignature&) = delete;

    bool generate();
    QByteArray getPublicKey() const { return _publicKey; }

    QByteArray sign(const QByteArray& data) const;
    static bool verify(const QByteArray& publicKey, const QByteArray& data, const QByteArray& signature);

private:
    mutable QMutex _lock;
    evp_pkey_st* _privateKey { nullptr };
    QByteArray _publicKey;
};

#endif
