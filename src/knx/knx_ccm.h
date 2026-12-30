/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "knx_crypto.h"

/**
 * @brief KNX CCM with a 16-octet MAC and HMAC_DRBG over SHA-256, both on the primitives of knx_crypto.h.
 * Built only where the crypto facade is available (KNX_IP_SECURE or the host).
 */

#ifdef KNX_CRYPTO_AVAILABLE

namespace KnxCrypto
{
    /** @brief Longest payload of one CCM call: the block counter is one octet, 255 blocks (03_08_09 2.2.1.3.2 Note, p.11). */
    static const size_t CcmMaxPayload = 255 * 16;

    /**
     * @brief KNX CCM encryption (03_08_09 2.2.1.3.2, Figures 8/9, p.11-12). The caller builds B0 and Ctr0.
     * CBC-MAC over B0 || len(A) (2 octets, big-endian, also for aLen 0) || A || P, zero-padded once at the end;
     * mac = that value xor E(Ctr0). c = P xor E(Ctr1..Ctrn), Ctri = Ctr0 with octet 15 counting up. c may be p;
     * a, p and c may be null with length 0.
     * @return false when pLen > CcmMaxPayload or aLen > 0xFFFF; then c and mac are not written.
     */
    bool ccmEncrypt(const Aes128& aes, const uint8_t b0[16], const uint8_t ctr0[16],
                    const uint8_t* a, size_t aLen, const uint8_t* p, size_t pLen, uint8_t* c, uint8_t mac[16]);

    /**
     * @brief KNX CCM decryption and MAC check in constant time over the MAC octets. p may be c; null with length 0.
     * @return false on a MAC mismatch (then the cLen octets of p are zero) or a length out of range (p not written).
     */
    bool ccmDecrypt(const Aes128& aes, const uint8_t b0[16], const uint8_t ctr0[16],
                    const uint8_t* a, size_t aLen, const uint8_t* c, size_t cLen, uint8_t* p, const uint8_t mac[16]);

    /**
     * @brief HMAC_DRBG with SHA-256 (NIST SP 800-90A Rev.1 10.1.2), without prediction resistance.
     * An empty additional input counts as none (10.1.2.5 step 2, p.47). No reseed counter: reseed_interval 2^48
     * (Table 2, p.38) is out of reach; the caller supplies entropy of the required strength (A4 seed).
     */
    class Drbg
    {
      public:
        Drbg() = default;
        ~Drbg();
        Drbg(const Drbg&) = delete;
        Drbg& operator=(const Drbg&) = delete;

        void instantiate(const uint8_t* entropy, size_t eLen, const uint8_t* nonce, size_t nLen, const uint8_t* pers, size_t pLen);
        void reseed(const uint8_t* entropy, size_t eLen, const uint8_t* add, size_t aLen);
        /** @return false for more than 65536 octets (Table 2 p.38, out not written) or before instantiate() (out zeroed). */
        bool generate(uint8_t* out, size_t len, const uint8_t* add = nullptr, size_t aLen = 0);

      private:
        struct Part
        {
            const uint8_t* data;
            size_t len;
        };
        void update(const Part* parts, uint8_t count);
        void hmac(uint8_t out[32], const Part* parts, uint8_t count) const;

        uint8_t _k[32] = {};
        uint8_t _v[32] = {};
        bool _instantiated = false;
    };
} // namespace KnxCrypto

#endif
