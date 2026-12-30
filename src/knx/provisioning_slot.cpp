/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "provisioning_slot.h"
#include "config.h"

// platform.h above saw no config.h: a USE_DATASECURE from config.h only would give Platform two layouts.
#if defined(USE_DATASECURE) && !defined(KNX_PROVISIONING_SLOT)
#error "USE_DATASECURE must be set as a build flag, not in config.h"
#endif

#ifdef KNX_PROVISIONING_SLOT

#include <string.h>

#include "device_object.h"
#include "knx_random.h"
#include "security_interface_object.h"
#if defined(KNX_IP_SECURE) && defined(USE_IP)
#include "ip_parameter_object.h"
#endif

namespace ProvisioningSlot
{
    namespace
    {
        ProvisioningState _state = ProvisioningState::NotRead;
#if defined(KNX_IP_SECURE) && defined(USE_IP)
        IpParameterObject* _ipParameters = nullptr;
#endif
#ifdef KNX_CRYPTO_AVAILABLE
        Platform* _platform = nullptr;
        DeviceObject* _deviceObject = nullptr;
#endif

        /** @brief CRC-16/CCITT-FALSE: polynomial 1021h, init FFFFh, no reflection, xorout 0000h. */
        uint16_t crc16(const uint8_t* data, size_t length)
        {
            uint16_t crc = 0xFFFF;
            for (size_t i = 0; i < length; i++)
            {
                crc ^= (uint16_t)(data[i] << 8);
                for (uint8_t bit = 0; bit < 8; bit++)
                    crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
            }
            return crc;
        }

        /** @brief Overwrites a copy of key material before its stack frame is left. */
        void wipe(uint8_t* data, size_t length)
        {
            volatile uint8_t* p = data;
            while (length--)
                *p++ = 0;
        }

#ifdef KNX_CRYPTO_AVAILABLE
        /** @brief DRBG seed source: octets 28-43 of a version 02h slot that parse() accepts; false for any other slot. */
        bool slotSeed(uint8_t seed[16])
        {
            uint8_t slot[kHeaderSize];
            uint8_t serial[6];
            uint8_t fdsk[16];
            const uint8_t* deviceSerial = _deviceObject->propertyData(PID_SERIAL_NUMBER);
            const bool ok = deviceSerial != nullptr && _platform->readProvisioningSlot(slot, sizeof(slot)) &&
                            parse(slot, deviceSerial, serial, fdsk) == ProvisioningState::Provisioned && slot[4] == 0x02;
            if (ok)
                memcpy(seed, slot + 28, 16);
            wipe(slot, sizeof(slot));
            wipe(fdsk, sizeof(fdsk));
            return ok;
        }
#endif
    }

    ProvisioningState parse(const uint8_t* slot, const uint8_t* deviceSerial, uint8_t* serialOut, uint8_t* fdskOut)
    {
        bool erased = true;
        for (size_t i = 0; i < kHeaderSize; i++)
            erased = erased && slot[i] == 0xFF;
        if (erased)
            return ProvisioningState::Absent;

        // An unknown version or flag is a format this firmware does not know: no key from it.
        if (memcmp(slot, "KSEC", 4) != 0 || (slot[4] != 0x01 && slot[4] != 0x02) || (slot[5] & (uint8_t)~kFlagSerialOverride) != 0)
            return ProvisioningState::Invalid;
        const size_t crcAt = slot[4] == 0x01 ? 28 : 44; // version 02h carries a 16-octet seed before the CRC
        if (crc16(slot, crcAt) != (uint16_t)((slot[crcAt] << 8) | slot[crcAt + 1]))
            return ProvisioningState::Invalid;

        const uint8_t* serial = slot + 6;
        if (slot[5] & kFlagSerialOverride)
        {
            // The override replaces the 32-bit part only; the manufacturer code stays.
            if (memcmp(serial, deviceSerial, 2) != 0)
                return ProvisioningState::Invalid;
        }
        else if (memcmp(serial, deviceSerial, 6) != 0)
            return ProvisioningState::SerialMismatch;

        memcpy(serialOut, serial, 6);
        memcpy(fdskOut, slot + 12, 16);
        return ProvisioningState::Provisioned;
    }

    ProvisioningState apply(Platform& platform, DeviceObject& deviceObject)
    {
        uint8_t slot[kHeaderSize];
        uint8_t serial[6];
        uint8_t fdsk[16];
        ProvisioningState result = ProvisioningState::Absent;
        if (platform.readProvisioningSlot(slot, sizeof(slot)))
        {
            const uint8_t* deviceSerial = deviceObject.propertyData(PID_SERIAL_NUMBER);
            result = deviceSerial != nullptr ? parse(slot, deviceSerial, serial, fdsk) : ProvisioningState::Invalid;
        }

        if (result == ProvisioningState::Provisioned)
        {
            deviceObject.bauNumber(((uint32_t)serial[2] << 24) | ((uint32_t)serial[3] << 16) | ((uint32_t)serial[4] << 8) | serial[5]);
            SecurityInterfaceObject::setFdsk(fdsk);
#if defined(KNX_IP_SECURE) && defined(USE_IP)
            // ex-factory and after every factory reset PID 92 is the FDSK (03_08_09 2.3.1.3.3 p.38)
            if (_ipParameters != nullptr)
                _ipParameters->factoryDeviceAuthenticationCode(fdsk);
#endif
        }
        else
            SecurityInterfaceObject::setFdsk(nullptr);

        wipe(slot, sizeof(slot));
        wipe(fdsk, sizeof(fdsk));
        _state = result;
#ifdef KNX_CRYPTO_AVAILABLE
        // device-specific DRBG seed (03_08_09 2.2.4.1 p.36): the slot is read and checked again when the DRBG is seeded
        _platform = &platform;
        _deviceObject = &deviceObject;
        KnxRandom::provisioningSeedSource(slotSeed);
#endif
        return result;
    }

#if defined(KNX_IP_SECURE) && defined(USE_IP)
    void attachIpParameters(IpParameterObject* ip)
    {
        _ipParameters = ip;
    }

    void detachIpParameters(IpParameterObject* ip)
    {
        if (_ipParameters == ip)
            _ipParameters = nullptr;
    }
#endif

    ProvisioningState state()
    {
        return _state;
    }

    const char* stateText(ProvisioningState state)
    {
        switch (state)
        {
            case ProvisioningState::Absent:
                return "not provisioned";
            case ProvisioningState::Invalid:
                return "slot invalid";
            case ProvisioningState::SerialMismatch:
                return "serial mismatch";
            case ProvisioningState::Provisioned:
                return "provisioned";
            default:
                return "not read";
        }
    }
}

#endif
