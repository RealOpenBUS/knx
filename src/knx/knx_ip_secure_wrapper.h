/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "knx_crypto.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE) && defined(KNX_CRYPTO_AVAILABLE)

/**
 * @brief SECURE_WRAPPER (03_08_09 2.2.1.3, Figure 7 p.10): header, session ID, sequence information, KNX serial
 *        number, message tag, the encapsulated frame encrypted, 16-octet MAC. CCM per 2.2.1.3.2 p.11-12:
 *        A = header | session ID (a = 8), B0 = SeqInf | SerialNr | Tag | Q, Ctr_i = SeqInf | SerialNr | Tag | FFh | i.
 */
namespace KnxIpSecureWrapper
{
    constexpr uint16_t SecurityInfoLength = 16; // session ID 2 + sequence 6 + serial 6 + tag 2
    constexpr uint16_t Overhead = 6 + SecurityInfoLength + 16;
    constexpr uint16_t MinLength = Overhead + 6; // 2.2.1.3.3 p.12: 44 octets

    /** @brief out receives innerLength + Overhead octets. False if innerLength exceeds the CCM limit. */
    bool encode(const KnxCrypto::Aes128& key, uint16_t sessionId, uint64_t sequence, const uint8_t serial[6], uint16_t tag,
                const uint8_t* inner, uint16_t innerLength, uint8_t* out);

    uint16_t sessionId(const uint8_t* frame);
    uint64_t sequence(const uint8_t* frame);

    /** @brief inner receives length - Overhead octets; false if the length or the MAC does not fit (inner zeroed). */
    bool decode(const KnxCrypto::Aes128& key, const uint8_t* frame, uint16_t length, uint8_t* inner);
}
#endif
