/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_secure_wrapper.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE) && defined(KNX_CRYPTO_AVAILABLE)

#include <string.h>

#include "bits.h"
#include "knx_ccm.h"
#include "knx_ip_frame.h"

namespace KnxIpSecureWrapper
{
    namespace
    {
        // B0 and Ctr0 from the security information at frame offset 8 (sequence, serial, tag)
        void blocks(const uint8_t* securityInfo, uint16_t q, uint8_t b0[16], uint8_t ctr0[16])
        {
            memcpy(b0, securityInfo, 14);
            b0[14] = (uint8_t)(q >> 8);
            b0[15] = (uint8_t)q;
            memcpy(ctr0, securityInfo, 14);
            ctr0[14] = 0xFF;
            ctr0[15] = 0x00;
        }
    }

    bool encode(const KnxCrypto::Aes128& key, uint16_t sessionId, uint64_t sequence, const uint8_t serial[6], uint16_t tag,
                const uint8_t* inner, uint16_t innerLength, uint8_t* out)
    {
        if (innerLength > KnxCrypto::CcmMaxPayload)
            return false;
        const uint16_t total = innerLength + Overhead;
        out[0] = LEN_KNXIP_HEADER;
        out[1] = KnxIp1_0;
        pushWord(SecureWrapper, out + 2);
        pushWord(total, out + 4);
        pushWord(sessionId, out + 6);
        sixBytesFromUInt64(sequence, out + 8);
        memcpy(out + 14, serial, 6);
        pushWord(tag, out + 20);
        uint8_t b0[16], ctr0[16];
        blocks(out + 8, innerLength, b0, ctr0);
        return KnxCrypto::ccmEncrypt(key, b0, ctr0, out, 8, inner, innerLength, out + 22, out + 22 + innerLength);
    }

    uint16_t sessionId(const uint8_t* frame)
    {
        return getWord(frame + 6);
    }

    uint64_t sequence(const uint8_t* frame)
    {
        return sixBytesToUInt64(const_cast<uint8_t*>(frame + 8));
    }

    bool decode(const KnxCrypto::Aes128& key, const uint8_t* frame, uint16_t length, uint8_t* inner)
    {
        if (length < MinLength || getWord(frame + 4) != length)
            return false;
        const uint16_t n = length - Overhead;
        uint8_t b0[16], ctr0[16];
        blocks(frame + 8, n, b0, ctr0);
        return KnxCrypto::ccmDecrypt(key, b0, ctr0, frame, 8, frame + 22, n, inner, frame + 22 + n);
    }
}
#endif
