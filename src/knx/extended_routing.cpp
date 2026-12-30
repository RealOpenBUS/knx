/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "extended_routing.h"
#ifdef KNX_SECURITY_PROXY

#include "bits.h"
#include "callback_property.h"
#include "device_object.h"
#include "memory.h"

/** @brief PID_PTP_ROUTING_TEMP: Function Property (Type BEh) without data of its own (AN192 2.3.1.3 p.26). */
class PtpRoutingTempProperty : public Property
{
  public:
    explicit PtpRoutingTempProperty(ExtendedRouting& er)
        : Property(PID_PTP_ROUTING_TEMP, true, PDT_FUNCTION, 1, ReadLv2 | WriteLv2), _er(er)
    {}
    uint8_t read(uint16_t, uint8_t, uint8_t*) const override { return 0; }
    uint8_t write(uint16_t, uint8_t, const uint8_t*) override { return 0; }
    void command(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override
    {
        _er.ptpTempCommand(data, length, resultData, resultLength);
    }
    void state(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override
    {
        _er.ptpTempState(data, length, resultData, resultLength);
    }

  private:
    ExtendedRouting& _er;
};

/** @brief PID_BC_ROUTING_TEMP of one Router Object: Function Property (Type BEh), access levels 3/2 (AN192 2.3.1.4 p.35). */
class BcRoutingTempProperty : public Property
{
  public:
    BcRoutingTempProperty(ExtendedRouting& er, uint8_t side)
        : Property(PID_BC_ROUTING_TEMP, true, PDT_FUNCTION, 1, ReadLv3 | WriteLv2), _er(er), _side(side)
    {}
    uint8_t read(uint16_t, uint8_t, uint8_t*) const override { return 0; }
    uint8_t write(uint16_t, uint8_t, const uint8_t*) override { return 0; }
    void command(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override
    {
        _er.bcTempCommand(_side, data, length, resultData, resultLength);
    }
    void state(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override
    {
        _er.bcTempState(_side, data, length, resultData, resultLength);
    }

  private:
    ExtendedRouting& _er;
    uint8_t _side;
};

ExtendedRouting::ExtendedRouting(Memory& memory, DeviceObject& deviceObject, bool sbcPrimary, bool sbcSecondary)
    : _memory(memory), _deviceObject(deviceObject), _sbc{sbcPrimary, sbcSecondary}
{}

Property* ExtendedRouting::createPtpConfigProperty(Side side)
{
    // PDT_BITSET8, one element, access levels 2/2 (AN192 2.3.1.1 p.22)
    return new CallbackProperty<ExtendedRouting>(this, PID_PTP_CONFIG, true, PDT_BITSET8, 1, ReadLv2 | WriteLv2,
                                                 side == Side::Primary ? readPtpPrimary : readPtpSecondary,
                                                 side == Side::Primary ? writePtpPrimary : writePtpSecondary);
}

Property* ExtendedRouting::createBcConfigProperty(Side side)
{
    // PDT_BITSET8, one element, access levels 2/2 (AN192 2.3.1.2 p.24)
    return new CallbackProperty<ExtendedRouting>(this, PID_BC_CONFIG, true, PDT_BITSET8, 1, ReadLv2 | WriteLv2,
                                                 side == Side::Primary ? readBcPrimary : readBcSecondary,
                                                 side == Side::Primary ? writeBcPrimary : writeBcSecondary);
}

Property* ExtendedRouting::createPtpRoutingTempProperty()
{
    return new PtpRoutingTempProperty(*this);
}

Property* ExtendedRouting::createBcRoutingTempProperty(Side side)
{
    return new BcRoutingTempProperty(*this, (uint8_t)side);
}

uint8_t ExtendedRouting::readConfig(const uint8_t& value, uint16_t start, uint8_t* data)
{
    if (start == 0)
    {
        pushWord(1, data);
        return 1;
    }
    data[0] = value;
    return 1;
}

uint8_t ExtendedRouting::writeConfig(uint8_t& value, uint8_t written)
{
    // Field values 2 and 3 are reserved (AN192 p.23, p.25): refused, the value stays.
    if ((written & 0x03) > kRule)
        return 0;
    if (value != written)
    {
        value = written;
        _memory.scheduleSave();
    }
    return 1;
}

uint8_t ExtendedRouting::readPtpPrimary(ExtendedRouting* er, uint16_t start, uint8_t, uint8_t* data) { return readConfig(er->_ptp[0], start, data); }
uint8_t ExtendedRouting::readPtpSecondary(ExtendedRouting* er, uint16_t start, uint8_t, uint8_t* data) { return readConfig(er->_ptp[1], start, data); }
uint8_t ExtendedRouting::readBcPrimary(ExtendedRouting* er, uint16_t start, uint8_t, uint8_t* data) { return readConfig(er->_bc[0], start, data); }
uint8_t ExtendedRouting::readBcSecondary(ExtendedRouting* er, uint16_t start, uint8_t, uint8_t* data) { return readConfig(er->_bc[1], start, data); }
// PID 80 bits 7..2 "shall not be modified" (AN192 p.23): kept as written. PID 82 bits 7..2: "The MaS shall ignore these
// reserved bits" (AN192 p.25): masked on write.
uint8_t ExtendedRouting::writePtpPrimary(ExtendedRouting* er, uint16_t, uint8_t, const uint8_t* data) { return er->writeConfig(er->_ptp[0], data[0]); }
uint8_t ExtendedRouting::writePtpSecondary(ExtendedRouting* er, uint16_t, uint8_t, const uint8_t* data) { return er->writeConfig(er->_ptp[1], data[0]); }
uint8_t ExtendedRouting::writeBcPrimary(ExtendedRouting* er, uint16_t, uint8_t, const uint8_t* data) { return er->writeConfig(er->_bc[0], data[0] & 0x03); }
uint8_t ExtendedRouting::writeBcSecondary(ExtendedRouting* er, uint16_t, uint8_t, const uint8_t* data) { return er->writeConfig(er->_bc[1], data[0] & 0x03); }

bool ExtendedRouting::routes(Side to, FrameClass cls, uint16_t source, uint16_t destination) const
{
    const uint8_t s = (uint8_t)to;
    const uint32_t now = millis();
    if (cls == FrameClass::Ptp)
    {
        // PTP_CONFIG of the side the frame is sent onto; BLOCK passes a frame of a white list (AN192 2.2.2.5 p.15-17)
        if ((_ptp[s] & 0x03) == kRule)
            return true;
        return whiteListed(source, destination, now);
    }
    // BC_CONFIG of the side the frame is sent onto; BLOCK passes it in the temporary mode (AN192 2.2.2.6 p.19)
    if ((_bc[s] & 0x03) == kRule)
        return true;
    const uint8_t m = modes(s, now);
    if (cls == FrameClass::Bc || !_sbc[s])
        return (m & kModeBc) != 0; // onto TP1 the BC mode passes system broadcasts too (AN192 Figure 4 p.20)
    return (m & kModeSbc) != 0;    // onto KNX IP a system broadcast needs the SBC mode (AN192 2.3.1.4.4.2 p.38)
}

bool ExtendedRouting::whiteListed(uint16_t source, uint16_t destination, uint32_t now) const
{
    // User -> partner and partner -> user, independent of the side of reception (AN192 2.2.2.5 p.16-17)
    for (const Entry& e : _entries)
    {
        if (!live(e, now))
            continue;
        const uint32_t last = (uint32_t)e.start + e.count - 1;
        if ((source == e.user && destination >= e.start && destination <= last) ||
            (destination == e.user && source >= e.start && source <= last))
            return true;
    }
    return false;
}

bool ExtendedRouting::hasUser(uint16_t user, uint32_t now) const
{
    for (const Entry& e : _entries)
        if (live(e, now) && e.user == user)
            return true;
    return false;
}

bool ExtendedRouting::covers(uint16_t user, uint32_t first, uint32_t last, uint32_t now) const
{
    // Walks the range from first: each step jumps past a range holding the current address (adjacent ranges join)
    uint32_t cur = first;
    while (cur <= last)
    {
        bool found = false;
        for (const Entry& e : _entries)
        {
            if (!live(e, now) || e.user != user)
                continue;
            const uint32_t end = (uint32_t)e.start + e.count - 1;
            if (cur >= e.start && cur <= end)
            {
                cur = end + 1;
                found = true;
                break;
            }
        }
        if (!found)
            return false;
    }
    return true;
}

void ExtendedRouting::ptpTempCommand(const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    // data[0] reserved, data[1] WriteServiceID, data[2..] ServiceInfo (AN192 2.3.1.3.5 p.27); the response repeats the
    // ServiceID, also with an error (2.3.1.3.7 p.35).
    const uint8_t serviceId = length >= 2 ? data[1] : 0;
    resultData[1] = serviceId;
    resultLength = 2;
    if (length < 2 || data[0] != 0x00)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    const uint32_t now = millis();
    const uint16_t own = _deviceObject.individualAddress();
    switch (serviceId)
    {
        case 0x00: // Add: User Address, Start Address, Count (Figure 8 p.28)
        {
            if (length != 8)
            {
                resultData[0] = ReturnCodes::DataVoid;
                return;
            }
            const uint16_t user = getWord(data + 2);
            const uint16_t start = getWord(data + 4);
            const uint16_t count = getWord(data + 6);
            const uint32_t last = (uint32_t)start + count - 1;
            // p.29: user or range holding the coupler IA -> E_DATA_VOID; a range past FFFFh too (EXAMPLE 2, implementation specific)
            if (user == own || (count != 0 && (last > 0xFFFF || (own >= start && own <= last))))
            {
                resultData[0] = ReturnCodes::DataVoid;
                return;
            }
            if (count == 0)
            {
                resultData[0] = ReturnCodes::Success; // adds nothing and starts no timer (p.28)
                return;
            }
            Entry* slot = nullptr;
            for (Entry& e : _entries)
                if (live(e, now) && e.user == user && e.start == start && e.count == count)
                    slot = &e; // the same range again takes no new place
            if (slot == nullptr)
            {
                for (Entry& e : _entries)
                    if (!live(e, now))
                    {
                        slot = &e;
                        break;
                    }
                if (slot == nullptr)
                {
                    resultData[0] = ReturnCodes::ImpossibleCommand; // no more resources, lists unchanged (p.29)
                    return;
                }
                slot->user = user;
                slot->start = start;
                slot->count = count;
            }
            // One Remaining Time per user (Figure 7 p.27): accepting the list (re)starts it for all its ranges (p.29)
            slot->until = now + kTempTimeoutMs;
            for (Entry& e : _entries)
                if (live(e, now) && e.user == user)
                    e.until = slot->until;
            resultData[0] = ReturnCodes::Success;
            return;
        }
        case 0x01: // Revoke: User Address (Figure 10 p.29); an unknown user is no error (p.30)
        {
            if (length != 4)
            {
                resultData[0] = ReturnCodes::DataVoid;
                return;
            }
            const uint16_t user = getWord(data + 2);
            for (Entry& e : _entries)
                if (e.user == user)
                    e.count = 0;
            resultData[0] = ReturnCodes::Success;
            return;
        }
        case 0x02: // Retrigger: User Address (Figure 12 p.31); an unknown user -> E_DATA_VOID (p.32)
        {
            if (length != 4 || !hasUser(getWord(data + 2), now))
            {
                resultData[0] = ReturnCodes::DataVoid;
                return;
            }
            const uint16_t user = getWord(data + 2);
            for (Entry& e : _entries)
                if (live(e, now) && e.user == user)
                    e.until = now + kTempTimeoutMs;
            resultData[0] = ReturnCodes::Success;
            return;
        }
        default:
            resultData[0] = ReturnCodes::InvalidCommand;
            return;
    }
}

void ExtendedRouting::ptpTempState(const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    const uint8_t serviceId = length >= 2 ? data[1] : 0;
    resultData[1] = serviceId;
    resultLength = 2;
    if (length < 2 || data[0] != 0x00)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    if (serviceId != 0x00)
    {
        resultData[0] = ReturnCodes::InvalidCommand; // p.34
        return;
    }
    // Check: User Address, Start Address, Count (Figure 14 p.32)
    if (length != 8)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    const uint32_t now = millis();
    const uint16_t user = getWord(data + 2);
    const uint16_t start = getWord(data + 4);
    const uint16_t count = getWord(data + 6);
    const uint32_t last = (uint32_t)start + count - 1;
    if (count != 0 && last > 0xFFFF)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    // Count 0: TRUE for any list of the user, Start Address don't care (p.35); else every searched partner (p.33)
    resultData[0] = ReturnCodes::Success;
    resultData[2] = (count == 0 ? hasUser(user, now) : covers(user, start, last, now)) ? 1 : 0;
    resultLength = 3;
}

void ExtendedRouting::bcTempCommand(uint8_t side, const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    // Set BC (00h) / SBC (01h) Temporary Routing Mode, ServiceInfo = Mode (AN192 Figures 16 and 18 p.37-38)
    const uint8_t serviceId = length >= 2 ? data[1] : 0;
    resultData[1] = serviceId;
    resultLength = 2;
    if (length < 2 || data[0] != 0x00)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    // Unknown ServiceID, and SBC on a TP1 Router Object, E_COMMAND_INVALID (Table 7 p.41)
    if (serviceId > 0x01 || (serviceId == 0x01 && !_sbc[side]))
    {
        resultData[0] = ReturnCodes::InvalidCommand;
        return;
    }
    if (length != 3 || data[2] > 0x01)
    {
        resultData[0] = ReturnCodes::DataVoid; // a failed write starts no timer (p.41)
        return;
    }
    const uint32_t now = millis();
    const uint8_t bit = serviceId == 0x00 ? kModeBc : kModeSbc;
    uint8_t m = modes(side, now);
    if (data[2] == 0x01)
    {
        m |= bit;
        _tempUntil[side] = now + kTempTimeoutMs; // one timer per instance for both modes, (re)started by Enable (p.35)
    }
    else
        m &= (uint8_t)~bit;
    _tempModes[side] = m;
    resultData[0] = ReturnCodes::Success;
}

void ExtendedRouting::bcTempState(uint8_t side, const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    // Get BC (00h) / SBC (01h) Temporary Routing Mode (Figures 20 and 22 p.39-40); reads do not retrigger the timer
    const uint8_t serviceId = length >= 2 ? data[1] : 0;
    resultData[1] = serviceId;
    resultLength = 2;
    if (length < 2 || data[0] != 0x00)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    if (serviceId > 0x01 || (serviceId == 0x01 && !_sbc[side]))
    {
        resultData[0] = ReturnCodes::InvalidCommand;
        return;
    }
    if (length != 2)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    const uint8_t bit = serviceId == 0x00 ? kModeBc : kModeSbc;
    resultData[0] = ReturnCodes::Success;
    resultData[2] = (modes(side, millis()) & bit) ? 0x01 : 0x00;
    resultLength = 3;
}

void ExtendedRouting::loop()
{
    // Expiry is read from the deadlines everywhere; clearing here keeps a deadline from wrapping into the future.
    const uint32_t now = millis();
    for (Entry& e : _entries)
        if (e.count != 0 && !live(e, now))
            e.count = 0;
    for (uint8_t s = 0; s < 2; s++)
        if (_tempModes[s] != 0 && modes(s, now) == 0)
            _tempModes[s] = 0;
}

void ExtendedRouting::masterReset(EraseCode eraseCode)
{
    // PID 80 and 82: KNX default by 02h only (AN192 tables p.24, p.26); a local reset erases the image. White lists and
    // temporary modes (KNX default by every erase code, p.35, p.41) are volatile and a restart follows every Master Reset.
    if (eraseCode == EraseCode::FactoryReset)
    {
        _ptp[0] = _ptp[1] = kRule;
        _bc[0] = _bc[1] = kRule;
    }
}

uint8_t* ExtendedRouting::save(uint8_t* buffer)
{
    buffer = pushByte(_ptp[0], buffer);
    buffer = pushByte(_ptp[1], buffer);
    buffer = pushByte(_bc[0], buffer);
    return pushByte(_bc[1], buffer);
}

const uint8_t* ExtendedRouting::restore(const uint8_t* buffer)
{
    uint8_t* const values[] = {&_ptp[0], &_ptp[1], &_bc[0], &_bc[1]};
    for (uint8_t* v : values)
    {
        buffer = popByte(*v, buffer);
        if ((*v & 0x03) > kRule)
            *v = kRule; // a reserved field value is never written (writeConfig)
    }
    return buffer;
}

#endif
