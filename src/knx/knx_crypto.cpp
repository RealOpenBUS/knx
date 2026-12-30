/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_crypto.h"

#ifdef KNX_CRYPTO_AVAILABLE

#include <string.h>

#ifdef KNX_CRYPTO_BACKEND_MBEDTLS
    #include <esp_random.h>
    #include <mbedtls/ecp.h>
#endif

namespace KnxCrypto
{
    void secureZero(void* buf, size_t len)
    {
        volatile uint8_t* p = static_cast<volatile uint8_t*>(buf);

        while (len--)
            *p++ = 0;
    }

    static bool isAllZero(const uint8_t* buf, size_t len)
    {
        uint8_t acc = 0;

        for (size_t i = 0; i < len; i++)
            acc |= buf[i];

        return acc == 0;
    }

    static const uint8_t basePoint[32] = {9};

#ifdef KNX_CRYPTO_BACKEND_BEARSSL

    // Cortex-M0+ has no 32x32->64 multiply: the 15-bit implementation is the faster one there
    #if defined(__ARM_ARCH_6M__)
    static const br_ec_impl& curve25519 = br_ec_c25519_m15;
    #else
    static const br_ec_impl& curve25519 = br_ec_c25519_m31;
    #endif

    Aes128::Aes128()
    {
        memset(&_keys, 0, sizeof(_keys));
    }

    Aes128::~Aes128()
    {
        secureZero(&_keys, sizeof(_keys));
    }

    void Aes128::setKey(const uint8_t key[16])
    {
        br_aes_ct_cbcenc_init(&_keys, key, 16);
    }

    void Aes128::encryptBlock(const uint8_t in[16], uint8_t out[16]) const
    {
        // one CBC block with a zero IV is the plain cipher; the IV is written back, so it is fresh per call
        uint8_t iv[16] = {0};

        if (out != in)
            memcpy(out, in, 16);

        br_aes_ct_cbcenc_run(&_keys, iv, out, 16);
    }

    Sha256::Sha256()
    {
        br_sha256_init(&_ctx);
    }

    Sha256::~Sha256()
    {
        secureZero(&_ctx, sizeof(_ctx));
    }

    void Sha256::init()
    {
        br_sha256_init(&_ctx);
    }

    void Sha256::update(const uint8_t* data, size_t len)
    {
        br_sha256_update(&_ctx, data, len);
    }

    void Sha256::final(uint8_t digest[32])
    {
        br_sha256_out(&_ctx, digest);
    }

    bool x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32])
    {
        // BearSSL reads the scalar big-endian (RFC 7748 encodes it little-endian) and clamps it itself;
        // it computes in place on the point buffer
        uint8_t k[32];

        for (uint8_t i = 0; i < 32; i++)
            k[i] = scalar[31 - i];

        memmove(out, u, 32);
        uint32_t ok = curve25519.mul(out, 32, k, 32, BR_EC_curve25519);
        secureZero(k, sizeof(k));

        if (ok != 1 || isAllZero(out, 32))
        {
            memset(out, 0, 32);
            return false;
        }

        return true;
    }

#else // KNX_CRYPTO_BACKEND_MBEDTLS

    Aes128::Aes128()
    {
        mbedtls_aes_init(&_ctx);
    }

    Aes128::~Aes128()
    {
        mbedtls_aes_free(&_ctx);
    }

    void Aes128::setKey(const uint8_t key[16])
    {
        mbedtls_aes_setkey_enc(&_ctx, key, 128);
    }

    void Aes128::encryptBlock(const uint8_t in[16], uint8_t out[16]) const
    {
        uint8_t block[16];
        memcpy(block, in, 16);
        mbedtls_aes_crypt_ecb(&_ctx, MBEDTLS_AES_ENCRYPT, block, out);
        secureZero(block, sizeof(block));
    }

    Sha256::Sha256()
    {
        mbedtls_sha256_init(&_ctx);
        mbedtls_sha256_starts(&_ctx, 0);
    }

    Sha256::~Sha256()
    {
        mbedtls_sha256_free(&_ctx);
    }

    void Sha256::init()
    {
        mbedtls_sha256_free(&_ctx);
        mbedtls_sha256_init(&_ctx);
        mbedtls_sha256_starts(&_ctx, 0);
    }

    void Sha256::update(const uint8_t* data, size_t len)
    {
        mbedtls_sha256_update(&_ctx, data, len);
    }

    void Sha256::final(uint8_t digest[32])
    {
        mbedtls_sha256_finish(&_ctx, digest);
    }

    // randomizes the projective coordinates only (side-channel blinding); the result does not depend on it
    static int blindingRandom(void*, unsigned char* buf, size_t len)
    {
        esp_fill_random(buf, len);
        return 0;
    }

    bool x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32])
    {
        uint8_t k[32];
        uint8_t x[32];
        memcpy(k, scalar, 32);
        k[0] &= 0xF8;
        k[31] &= 0x7F;
        k[31] |= 0x40;
        memcpy(x, u, 32);
        x[31] &= 0x7F;

        mbedtls_ecp_group grp;
        mbedtls_ecp_point P, R;
        mbedtls_mpi m;
        mbedtls_ecp_group_init(&grp);
        mbedtls_ecp_point_init(&P);
        mbedtls_ecp_point_init(&R);
        mbedtls_mpi_init(&m);

        // low-order and zero points are refused as invalid public keys: their result would be zero anyway
        int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
        if (ret == 0)
            ret = mbedtls_mpi_read_binary_le(&m, k, 32);
        if (ret == 0)
            ret = mbedtls_mpi_read_binary_le(&P.MBEDTLS_PRIVATE(X), x, 32);
        if (ret == 0)
            ret = mbedtls_mpi_lset(&P.MBEDTLS_PRIVATE(Z), 1);
        if (ret == 0)
            ret = mbedtls_ecp_mul(&grp, &R, &m, &P, blindingRandom, nullptr);
        if (ret == 0)
            ret = mbedtls_mpi_write_binary_le(&R.MBEDTLS_PRIVATE(X), out, 32);

        mbedtls_mpi_free(&m);
        mbedtls_ecp_point_free(&R);
        mbedtls_ecp_point_free(&P);
        mbedtls_ecp_group_free(&grp);
        secureZero(k, sizeof(k));

        if (ret != 0 || isAllZero(out, 32))
        {
            memset(out, 0, 32);
            return false;
        }

        return true;
    }

#endif

    void sha256(const uint8_t* data, size_t len, uint8_t digest[32])
    {
        Sha256 ctx;
        ctx.update(data, len);
        ctx.final(digest);
    }

    bool x25519Public(uint8_t pub[32], const uint8_t priv[32])
    {
        return x25519(pub, priv, basePoint);
    }
} // namespace KnxCrypto

#endif
