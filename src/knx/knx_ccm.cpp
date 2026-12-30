/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ccm.h"

#ifdef KNX_CRYPTO_AVAILABLE

#include <string.h>

namespace KnxCrypto
{
    namespace
    {
        /** @brief CBC-MAC over B0 and a stream of octets; the last partial block is zero-padded. */
        class CbcMac
        {
          public:
            CbcMac(const Aes128& aes, const uint8_t b0[16]) : _aes(aes)
            {
                _aes.encryptBlock(b0, _y);
            }

            ~CbcMac()
            {
                secureZero(_y, sizeof(_y));
            }

            void feed(const uint8_t* data, size_t len)
            {
                for (size_t i = 0; i < len; i++)
                {
                    _y[_fill++] ^= data[i];

                    if (_fill == 16)
                    {
                        _aes.encryptBlock(_y, _y);
                        _fill = 0;
                    }
                }
            }

            void finish(uint8_t out[16])
            {
                // xor with the zero padding leaves the octets unchanged
                if (_fill != 0)
                {
                    _aes.encryptBlock(_y, _y);
                    _fill = 0;
                }

                memcpy(out, _y, 16);
            }

          private:
            const Aes128& _aes;
            uint8_t _y[16];
            uint8_t _fill = 0;
        };

        /** @brief T over B0 || len(A) || A || P (03_08_09 Figure 8, p.11). */
        void cbcMac(const Aes128& aes, const uint8_t b0[16], const uint8_t* a, size_t aLen, const uint8_t* p, size_t pLen, uint8_t t[16])
        {
            CbcMac mac(aes, b0);
            const uint8_t lenA[2] = {(uint8_t)(aLen >> 8), (uint8_t)aLen};
            mac.feed(lenA, 2);

            if (aLen != 0)
                mac.feed(a, aLen);

            if (pLen != 0)
                mac.feed(p, pLen);

            mac.finish(t);
        }

        /** @brief out = in xor E(Ctr1..Ctrn); in and out may be the same buffer (03_08_09 Figure 9, p.12). */
        void ctrCrypt(const Aes128& aes, const uint8_t ctr0[16], const uint8_t* in, size_t len, uint8_t* out)
        {
            uint8_t ctr[16];
            uint8_t s[16];
            memcpy(ctr, ctr0, 16);

            for (size_t pos = 0, block = 1; pos < len; pos += 16, block++)
            {
                ctr[15] = (uint8_t)(ctr0[15] + block);
                aes.encryptBlock(ctr, s);
                const size_t n = (len - pos < 16) ? len - pos : 16;

                for (size_t i = 0; i < n; i++)
                    out[pos + i] = in[pos + i] ^ s[i];
            }

            secureZero(s, sizeof(s));
        }

        /** @brief mac = T xor E(Ctr0). */
        void encryptTag(const Aes128& aes, const uint8_t ctr0[16], const uint8_t t[16], uint8_t mac[16])
        {
            uint8_t s0[16];
            aes.encryptBlock(ctr0, s0);

            for (uint8_t i = 0; i < 16; i++)
                mac[i] = t[i] ^ s0[i];

            secureZero(s0, sizeof(s0));
        }
    } // namespace

    bool ccmEncrypt(const Aes128& aes, const uint8_t b0[16], const uint8_t ctr0[16],
                    const uint8_t* a, size_t aLen, const uint8_t* p, size_t pLen, uint8_t* c, uint8_t mac[16])
    {
        if (pLen > CcmMaxPayload || aLen > 0xFFFF)
            return false;

        // the MAC is taken over P before c is written, so c may be p
        uint8_t t[16];
        cbcMac(aes, b0, a, aLen, p, pLen, t);

        if (pLen != 0)
            ctrCrypt(aes, ctr0, p, pLen, c);

        encryptTag(aes, ctr0, t, mac);
        secureZero(t, sizeof(t));
        return true;
    }

    bool ccmDecrypt(const Aes128& aes, const uint8_t b0[16], const uint8_t ctr0[16],
                    const uint8_t* a, size_t aLen, const uint8_t* c, size_t cLen, uint8_t* p, const uint8_t mac[16])
    {
        // a length out of range may be garbage, so p is not written
        if (cLen > CcmMaxPayload || aLen > 0xFFFF)
            return false;

        if (cLen != 0)
            ctrCrypt(aes, ctr0, c, cLen, p);

        uint8_t t[16];
        uint8_t expected[16];
        cbcMac(aes, b0, a, aLen, p, cLen, t);
        encryptTag(aes, ctr0, t, expected);

        uint8_t diff = 0;

        for (uint8_t i = 0; i < 16; i++)
            diff |= expected[i] ^ mac[i];

        secureZero(t, sizeof(t));
        secureZero(expected, sizeof(expected));

        if (diff != 0)
        {
            if (cLen != 0)
                secureZero(p, cLen);

            return false;
        }

        return true;
    }

    Drbg::~Drbg()
    {
        secureZero(_k, sizeof(_k));
        secureZero(_v, sizeof(_v));
    }

    void Drbg::hmac(uint8_t out[32], const Part* parts, uint8_t count) const
    {
        // HMAC-SHA-256 with the 32-octet key K (FIPS 198-1); out may alias _v, which is read before out is written
        uint8_t pad[64];
        uint8_t inner[32];
        Sha256 h;

        for (uint8_t i = 0; i < 64; i++)
            pad[i] = (i < 32 ? _k[i] : 0) ^ 0x36;

        h.init();
        h.update(pad, 64);

        for (uint8_t i = 0; i < count; i++)
            if (parts[i].len != 0)
                h.update(parts[i].data, parts[i].len);

        h.final(inner);

        for (uint8_t i = 0; i < 64; i++)
            pad[i] = (i < 32 ? _k[i] : 0) ^ 0x5C;

        h.init();
        h.update(pad, 64);
        h.update(inner, 32);
        h.final(out);
        secureZero(pad, sizeof(pad));
        secureZero(inner, sizeof(inner));
    }

    void Drbg::update(const Part* parts, uint8_t count)
    {
        // SP 800-90A 10.1.2.2, p.44: provided_data is the concatenation of the parts (at most three)
        if (count > 3)
            count = 3;

        size_t provided = 0;

        for (uint8_t i = 0; i < count; i++)
            provided += parts[i].len;

        uint8_t separator = 0x00;
        Part all[5] = {{_v, 32}, {&separator, 1}};

        for (uint8_t i = 0; i < count; i++)
            all[2 + i] = parts[i];

        for (uint8_t round = 0; round < 2; round++)
        {
            uint8_t k[32];
            hmac(k, all, 2 + count);
            memcpy(_k, k, 32);
            secureZero(k, sizeof(k));
            const Part v = {_v, 32};
            hmac(_v, &v, 1);

            if (provided == 0)
                return;

            separator = 0x01;
        }
    }

    void Drbg::instantiate(const uint8_t* entropy, size_t eLen, const uint8_t* nonce, size_t nLen, const uint8_t* pers, size_t pLen)
    {
        // 10.1.2.3, p.45: seed_material = entropy || nonce || personalization, K = 0x00.., V = 0x01..
        memset(_k, 0x00, sizeof(_k));
        memset(_v, 0x01, sizeof(_v));
        const Part seed[3] = {{entropy, entropy ? eLen : 0}, {nonce, nonce ? nLen : 0}, {pers, pers ? pLen : 0}};
        update(seed, 3);
        _instantiated = true;
    }

    void Drbg::reseed(const uint8_t* entropy, size_t eLen, const uint8_t* add, size_t aLen)
    {
        // 10.1.2.4, p.46: seed_material = entropy || additional_input
        const Part seed[2] = {{entropy, entropy ? eLen : 0}, {add, add ? aLen : 0}};
        update(seed, 2);
    }

    bool Drbg::generate(uint8_t* out, size_t len, const uint8_t* add, size_t aLen)
    {
        if (!_instantiated || len > 65536)
        {
            if (out != nullptr && len <= 65536)
                memset(out, 0, len);

            return false;
        }

        // 10.1.2.5, p.47: an empty additional input is the same as none
        const Part extra = {add, add ? aLen : 0};
        const uint8_t extraCount = extra.len != 0 ? 1 : 0;

        if (extraCount != 0)
            update(&extra, 1);

        const Part v = {_v, 32};

        for (size_t pos = 0; pos < len; pos += 32)
        {
            hmac(_v, &v, 1);
            const size_t n = (len - pos < 32) ? len - pos : 32;
            memcpy(out + pos, _v, n);
        }

        update(&extra, extraCount);
        return true;
    }
} // namespace KnxCrypto

#endif
