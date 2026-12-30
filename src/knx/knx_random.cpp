/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_random.h"

#ifdef KNX_CRYPTO_AVAILABLE

#include <string.h>

#include "knx_ccm.h"
#include "platform.h"

namespace KnxRandom
{
    namespace
    {
        // Reseed after this many secure frames: cheap enough (a few HMAC-SHA256 blocks) not to block the loop.
        constexpr uint8_t kReseedEvents = 8;

        KnxCrypto::Drbg& drbg()
        {
            static KnxCrypto::Drbg instance;
            return instance;
        }

        Platform* _platform = nullptr;
        EntropySource _override = nullptr;
        ProvisioningSeedSource _seedSource = nullptr;
        bool _instantiated = false;
        uint32_t _events[kReseedEvents] = {0};
        uint8_t _eventCount = 0;

        bool entropy(uint8_t* out, size_t len)
        {
            if (_override != nullptr)
                return _override(out, len);
            return _platform != nullptr && _platform->entropy(out, len);
        }
    }

    void platform(Platform* platform)
    {
        _platform = platform;
    }

    void entropySourceOverride(EntropySource source)
    {
        _override = source;
    }

    void provisioningSeedSource(ProvisioningSeedSource source)
    {
        _seedSource = source;
    }

    bool instantiate(const uint8_t* serial, size_t serialLen)
    {
        uint8_t entropyInput[32];
        uint8_t nonce[16];
        if (!entropy(entropyInput, sizeof(entropyInput)) || !entropy(nonce, sizeof(nonce)))
        {
            KnxCrypto::secureZero(entropyInput, sizeof(entropyInput));
            KnxCrypto::secureZero(nonce, sizeof(nonce));
            return false;
        }

        // Personalization: the serial number makes the sequence device-specific; the slot seed adds the secret part.
        uint8_t pers[6 + 16];
        size_t persLen = 0;
        if (serial != nullptr)
        {
            persLen = serialLen > 6 ? 6 : serialLen;
            memcpy(pers, serial, persLen);
        }
        uint8_t seed[16];
        if (_seedSource != nullptr && _seedSource(seed))
        {
            memcpy(pers + persLen, seed, sizeof(seed));
            persLen += sizeof(seed);
        }

        drbg().instantiate(entropyInput, sizeof(entropyInput), nonce, sizeof(nonce), pers, persLen);
        _instantiated = true;
        _eventCount = 0;

        KnxCrypto::secureZero(entropyInput, sizeof(entropyInput));
        KnxCrypto::secureZero(nonce, sizeof(nonce));
        KnxCrypto::secureZero(seed, sizeof(seed));
        KnxCrypto::secureZero(pers, sizeof(pers));
        return true;
    }

    bool instantiated()
    {
        return _instantiated;
    }

    void frameEvent(uint32_t timestamp)
    {
        if (!_instantiated)
            return;

        _events[_eventCount++] = timestamp;
        if (_eventCount < kReseedEvents)
            return;
        _eventCount = 0;

        // Fresh platform entropy if there is any, the frame timing as additional input (03_08_09 2.2.4.1 p.36).
        uint8_t fresh[32];
        const bool haveFresh = entropy(fresh, sizeof(fresh));
        drbg().reseed(haveFresh ? fresh : reinterpret_cast<const uint8_t*>(_events), haveFresh ? sizeof(fresh) : sizeof(_events),
                      reinterpret_cast<const uint8_t*>(_events), sizeof(_events));
        KnxCrypto::secureZero(fresh, sizeof(fresh));
    }

    void reset()
    {
        drbg().instantiate(nullptr, 0, nullptr, 0, nullptr, 0); // overwrite K and V
        _instantiated = false;
        _eventCount = 0;
    }

    bool generate(uint8_t* out, size_t len)
    {
        if (!_instantiated)
        {
            memset(out, 0, len);
            return false;
        }
        return drbg().generate(out, len);
    }
}

bool knxRandom(uint8_t* out, size_t len)
{
    return KnxRandom::generate(out, len);
}

#endif
