/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/**
 * @brief Crypto primitives for KNX IP Secure: AES-128 forward cipher, SHA-256, X25519.
 * Backend: BearSSL on RP2040/RP2350 (core library) and on the host (KNX_CRYPTO_BEARSSL), mbedTLS on ESP32.
 * Built only with KNX_IP_SECURE or USE_DATASECURE (Random/Challenge from the DRBG): ESP32 keeps the .eh_frame even
 * of unused functions (KEEP in sections.ld).
 * Without it KNX_CRYPTO_AVAILABLE stays undefined and nothing is declared.
 */

#if defined(KNX_CRYPTO_BEARSSL) || ((defined(KNX_IP_SECURE) || defined(USE_DATASECURE)) && defined(ARDUINO_ARCH_RP2040))
    #define KNX_CRYPTO_AVAILABLE
    #define KNX_CRYPTO_BACKEND_BEARSSL
    #include <bearssl/bearssl.h>
#elif (defined(KNX_IP_SECURE) || defined(USE_DATASECURE)) && defined(ARDUINO_ARCH_ESP32)
    #define KNX_CRYPTO_AVAILABLE
    #define KNX_CRYPTO_BACKEND_MBEDTLS
    #include <mbedtls/aes.h>
    #include <mbedtls/sha256.h>
#endif

#ifdef KNX_CRYPTO_AVAILABLE

namespace KnxCrypto
{
    /**
     * @brief AES-128 forward cipher on single blocks; setKey() keeps the key schedule (BearSSL expands it again per block).
     */
    class Aes128
    {
      public:
        Aes128();
        ~Aes128();
        Aes128(const Aes128&) = delete;
        Aes128& operator=(const Aes128&) = delete;

        /** @brief Must be called before encryptBlock(); without a key the result differs by backend. */
        void setKey(const uint8_t key[16]);
        /** @brief Encrypts one block; in and out may be the same buffer. */
        void encryptBlock(const uint8_t in[16], uint8_t out[16]) const;

      private:
#ifdef KNX_CRYPTO_BACKEND_BEARSSL
        br_aes_ct_cbcenc_keys _keys;
#else
        mutable mbedtls_aes_context _ctx;
#endif
    };

    /**
     * @brief Incremental SHA-256; after final() the state is undefined until init() is called.
     */
    class Sha256
    {
      public:
        Sha256();
        ~Sha256();
        Sha256(const Sha256&) = delete;
        Sha256& operator=(const Sha256&) = delete;

        void init();
        void update(const uint8_t* data, size_t len);
        void final(uint8_t digest[32]);

      private:
#ifdef KNX_CRYPTO_BACKEND_BEARSSL
        br_sha256_context _ctx;
#else
        mbedtls_sha256_context _ctx;
#endif
    };

    /** @brief SHA-256 of one buffer. */
    void sha256(const uint8_t* data, size_t len, uint8_t digest[32]);

    /**
     * @brief X25519 (RFC 7748 section 5): out = scalar * u, all values little-endian, the scalar is clamped.
     * @return false when the result is all zero (RFC 7748 section 6.1) or the backend fails; out is then zero.
     */
    bool x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);

    /** @brief X25519 public key of priv: priv * base point u = 9. */
    bool x25519Public(uint8_t pub[32], const uint8_t priv[32]);

    /** @brief Overwrites len octets with zero in a way the compiler does not remove. */
    void secureZero(void* buf, size_t len);
} // namespace KnxCrypto

#endif
