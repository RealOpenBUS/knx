/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "knx_crypto.h"

/**
 * @brief Random numbers for KNX Secure from one HMAC_DRBG (knx_ccm.h), seeded from platform entropy.
 * 03_08_09 2.2.4.1 p.36: a CSPRNG with a device-specific seed of at least 128 bit and an additional seed that changes
 * with every power cycle; runtime entropy (system timer at frame reception) is fed in. Without entropy there is no
 * random number: callers send nothing instead of falling back to a fixed value.
 */

#ifdef KNX_CRYPTO_AVAILABLE

class Platform;

namespace KnxRandom
{
    /** @brief Fills out with len octets of entropy; false if there is none. */
    using EntropySource = bool (*)(uint8_t* out, size_t len);
    /** @brief Device-specific 16-octet random seed from the provisioning slot; false if the slot has none. */
    using ProvisioningSeedSource = bool (*)(uint8_t seed[16]);

    /** @brief Platform whose entropy() seeds the DRBG; set by the BAU. */
    void platform(Platform* platform);
    /** @brief Entropy source that takes precedence over the platform (host cases); nullptr removes it. */
    void entropySourceOverride(EntropySource source);
    /** @brief Source of the provisioning-slot seed, set by ProvisioningSlot::apply(); without it or without a seed the
     *  personalization is the serial number only. */
    void provisioningSeedSource(ProvisioningSeedSource source);

    /** @brief Seeds the DRBG once: 32 octets entropy, 16 octets nonce, personalization = serial (+ slot seed). */
    bool instantiate(const uint8_t* serial, size_t serialLen);
    bool instantiated();

    /** @brief Timestamp of a received secure frame; every few frames the DRBG is reseeded with them. */
    void frameEvent(uint32_t timestamp);

    /** @brief Host cases: forget the state, as a power cycle does. */
    void reset();

    /** @brief len octets from the DRBG; false (and out zeroed) if it is not seeded. */
    bool generate(uint8_t* out, size_t len);
}

/** @brief len octets from the DRBG; false (and out zeroed) if it is not seeded. */
bool knxRandom(uint8_t* out, size_t len);

#endif
