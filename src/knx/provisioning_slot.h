/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "platform.h"

/**
 * @brief Provisioning slot (FDSK, KNX serial number) written by a PC tool and read once at start-up; without a valid slot no FDSK.
 * Layout: "KSEC" | version | flags (bit 0 serial override) | serial[6] | FDSK[16] | [02h: seed[16]] | CRC-16/CCITT-FALSE, high first.
 */

#ifdef KNX_PROVISIONING_SLOT

class DeviceObject;
#ifdef KNX_IP_SECURE
class IpParameterObject;
#endif

/** @brief Result of the slot read at start-up; none of them carries key material. */
enum class ProvisioningState : uint8_t
{
    NotRead,        // apply() has not run
    Absent,         // the platform has no slot or the slot is erased
    Invalid,        // magic, version, flags, CRC or manufacturer code do not match
    SerialMismatch, // the slot belongs to another serial number
    Provisioned     // FDSK of the slot set
};

namespace ProvisioningSlot
{
    constexpr size_t kHeaderSize = 48; // octets read: the longest known header
    constexpr uint8_t kFlagSerialOverride = 0x01;

    /**
     * @brief Checks a slot header against the device serial number; on success copies serial number and FDSK out.
     * @param serialOut serial number to run with (6 octets); fdskOut 16 octets. Both untouched unless Provisioned.
     */
    ProvisioningState parse(const uint8_t* slot, const uint8_t* deviceSerial, uint8_t* serialOut, uint8_t* fdskOut);

    /** @brief Reads the slot, sets serial number and FDSK (also as ex-factory PID 92), or no FDSK; call once before readMemory().
     *  With the crypto facade it also sets the DRBG seed source (knx_random.h) to the seed of a valid version 02h slot. */
    ProvisioningState apply(Platform& platform, DeviceObject& deviceObject);

#ifdef KNX_IP_SECURE
    /** @brief The KNXnet/IP Parameter Object whose ex-factory PID 92 apply() sets to the FDSK of a valid slot; its constructor calls it. */
    void attachIpParameters(IpParameterObject* ip);
    /** @brief Undoes attachIpParameters() for ip; its destructor calls it. */
    void detachIpParameters(IpParameterObject* ip);
#endif

    /** @brief Result of the last apply(). */
    ProvisioningState state();

    /** @brief Short text of a state for log and console, e.g. "not provisioned". */
    const char* stateText(ProvisioningState state);
}

#endif
