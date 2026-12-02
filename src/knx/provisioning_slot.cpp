#include "provisioning_slot.h"
#include "config.h"

// platform.h above saw no config.h: a USE_DATASECURE from config.h only would give Platform two layouts.
#if defined(USE_DATASECURE) && !defined(KNX_PROVISIONING_SLOT)
#error "USE_DATASECURE must be set as a build flag, not in config.h"
#endif

#ifdef KNX_PROVISIONING_SLOT

#include <string.h>

#include "device_object.h"
#include "security_interface_object.h"

namespace ProvisioningSlot
{
    namespace
    {
        ProvisioningState _state = ProvisioningState::NotRead;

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
        }
        else
            SecurityInterfaceObject::setFdsk(nullptr);

        wipe(slot, sizeof(slot));
        wipe(fdsk, sizeof(fdsk));
        _state = result;
        return result;
    }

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
