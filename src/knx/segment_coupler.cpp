/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "segment_coupler.h"
#ifdef KNX_SEGMENT_COUPLER

#include <string.h>
#include "bits.h"
#include "callback_property.h"
#include "memory.h"

/**
 * @brief PID_TEMP_DA_FILTER_CONTROL: a Function Property whose description carries the write flag (08_TSSR 3.6.1 p.17,
 *        Type BEh); it keeps no data, so it adds nothing to the NVM layout (saveSize 0).
 */
class TempDaFilterControlProperty : public Property
{
  public:
    explicit TempDaFilterControlProperty(SegmentCoupler& sc)
        : Property(PID_TEMP_DA_FILTER_CONTROL, true, PDT_FUNCTION, 1, ReadLv3 | WriteLv2), _sc(sc)
    {}
    uint8_t read(uint16_t, uint8_t, uint8_t*) const override { return 0; }
    uint8_t write(uint16_t, uint8_t, const uint8_t*) override { return 0; }
    void command(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override
    {
        _sc.tempCommand(data, length, resultData, resultLength);
    }
    void state(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override
    {
        // No ReadServiceID is defined (AN195 2.4.2.2.3 Table 3 p.19): E_COMMAND_INVALID (2.4.2.2.4 p.21), ServiceID echoed.
        resultData[0] = ReturnCodes::InvalidCommand;
        resultData[1] = length >= 2 ? data[1] : 0;
        resultLength = 2;
    }

  private:
    SegmentCoupler& _sc;
};

Property* SegmentCoupler::createCouplerTypeProperty()
{
    // Access: AN195 2.4.2.3 p.22 gives 2/2, the profile table 2.8.4.1.3 p.38 (3/2); read level 3 as the other Router Object properties.
    return new CallbackProperty<SegmentCoupler>(this, PID_L2_COUPLER_TYPE, true, PDT_ENUM8, 1, ReadLv3 | WriteLv2,
                                                readCouplerType, writeCouplerType);
}

Property* SegmentCoupler::createLoadStateProperty()
{
    return new CallbackProperty<SegmentCoupler>(this, PID_LOAD_STATE_CONTROL, true, PDT_CONTROL, 1, ReadLv3 | WriteLv2,
                                                readLoadState, writeLoadState);
}

Property* SegmentCoupler::createDaFilterTableProperty()
{
    return new CallbackProperty<SegmentCoupler>(this, PID_DA_FILTER_TABLE, true, PDT_BITSET8, kDaTableSize, ReadLv3 | WriteLv2,
                                                readDaTable, writeDaTable);
}

Property* SegmentCoupler::createTempDaFilterControlProperty()
{
    return new TempDaFilterControlProperty(*this);
}

Property* SegmentCoupler::createSegmentStatusProperty(uint8_t side)
{
    return new CallbackProperty<SegmentCoupler>(this, PID_SEGMENT_STATUS, false, PDT_GENERIC_01, 1, ReadLv3 | WriteLv0,
                                                side == 1 ? readStatusPrimary : readStatusSecondary);
}

uint8_t SegmentCoupler::readLoadState(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data)
{
    if (start == 0)
    {
        pushWord(1, data);
        return 1;
    }
    data[0] = sc->_loadState;
    return 1;
}

uint8_t SegmentCoupler::writeLoadState(SegmentCoupler* sc, uint16_t start, uint8_t count, const uint8_t* data)
{
    sc->loadEvent(data[0]);
    return 1;
}

// Load State Machine of 03_05_01 4.23.2, Table 94 p.296, for an object with nothing to load: LoadCompleted needs no
// allocation, an Additional Load Control keeps Loading and has nothing to act on. Unknown events change nothing (p.294).
void SegmentCoupler::loadEvent(uint8_t event)
{
    uint8_t next = _loadState;
    switch (_loadState)
    {
        case LS_UNLOADED:
            if (event == LE_START_LOADING)
                next = LS_LOADING;
            break;
        case LS_LOADING:
            if (event == LE_LOAD_COMPLETED)
                next = LS_LOADED;
            else if (event == LE_UNLOAD)
                next = LS_UNLOADED;
            break;
        case LS_LOADED:
            if (event == LE_START_LOADING)
                next = LS_LOADING;
            else if (event == LE_UNLOAD)
                next = LS_UNLOADED;
            else if (event == LE_ADDITIONAL_LOAD_CONTROLS)
                next = LS_ERROR;
            break;
        case LS_ERROR:
            if (event == LE_UNLOAD)
                next = LS_UNLOADED;
            break;
        default:
            break;
    }
    if (next != _loadState)
    {
        _loadState = next;
        _memory.scheduleSave(); // the Load State is kept in NVM (03_05_01 4.23.2.1 p.293)
    }
}

uint8_t SegmentCoupler::readCouplerType(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data)
{
    if (start == 0)
    {
        pushWord(1, data);
        return 1;
    }
    data[0] = sc->_couplerType;
    return 1;
}

uint8_t SegmentCoupler::writeCouplerType(SegmentCoupler* sc, uint16_t start, uint8_t count, const uint8_t* data)
{
    // Any value is accepted and read back (AN195 2.4.2.3.4 "Not supported values" p.25); 091Ah routes as Segment Coupler
    // for every value (NOTE 9 p.24: TP1 Bridge and TP1 Repeater are n/a), so a change needs no re-evaluation.
    if (sc->_couplerType != data[0])
    {
        sc->_couplerType = data[0];
        sc->_memory.scheduleSave();
    }
    return 1;
}

uint8_t SegmentCoupler::readDaTable(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data)
{
    if (start == 0)
    {
        pushWord(kDaTableSize, data);
        return 1;
    }
    // CallbackProperty bounds start and count by the 32 elements.
    memcpy(data, sc->_daTable + (start - 1), count);
    return count;
}

uint8_t SegmentCoupler::writeDaTable(SegmentCoupler* sc, uint16_t start, uint8_t count, const uint8_t* data)
{
    // Element 0 never arrives here (CallbackProperty refuses it): fixed length, AN195 2.4.2.1.3 p.17.
    if (memcmp(sc->_daTable + (start - 1), data, count) != 0)
    {
        memcpy(sc->_daTable + (start - 1), data, count);
        sc->_memory.scheduleSave();
    }
    return count;
}

uint8_t SegmentCoupler::readStatusPrimary(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data)
{
    return sc->readStatus(1, start, count, data);
}

uint8_t SegmentCoupler::readStatusSecondary(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data)
{
    return sc->readStatus(2, start, count, data);
}

uint8_t SegmentCoupler::readStatus(uint8_t side, uint16_t start, uint8_t count, uint8_t* data)
{
    if (start == 0)
    {
        pushWord(1, data);
        return 1;
    }
    // Bit 0 COMMUNICATION_IMPOSSIBLE, bits 1 to 7 shall be 0 (AN195 2.4.2.4.3 p.27).
    data[0] = (_statusFn != nullptr && _statusFn(_statusCtx, side)) ? 0x01 : 0x00;
    return 1;
}

void SegmentCoupler::loop()
{
    // Revoked 60 s after the last Set command (AN195 2.4.2.2.3.1 p.20); cleared here only, the TP receive path just reads it.
    if (_tempDa != 0 && (int32_t)(millis() - _tempUntil) >= 0)
        _tempDa = 0;
}

void SegmentCoupler::tempCommand(const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    // data[0] reserved (00h), data[1] WriteServiceID, data[2..] ServiceInfo (AN195 2.4.2.2.3 p.19). The response repeats
    // the ServiceID; an error is a Return Code > 7Fh (2.4.2.2.4 p.21).
    const uint8_t serviceId = length >= 2 ? data[1] : 0;
    resultData[1] = serviceId;
    resultLength = 2;
    if (length < 2 || data[0] != 0x00)
    {
        resultData[0] = ReturnCodes::DataVoid;
        return;
    }
    switch (serviceId)
    {
        case 0x00: // Set temporary IA, ServiceInfo = Device Address (Figure 3 p.19)
            if (length != 3 || data[2] == 0)
            {
                resultData[0] = ReturnCodes::DataVoid; // DA 0: E_DATA_VOID, the current temporary IA stays (p.20)
                return;
            }
            _tempUntil = millis() + kTempTimeoutMs;
            _tempDa = data[2];
            resultData[0] = ReturnCodes::Success;
            return;
        case 0x01: // Clear all temporary IAs (Figure 5 p.20)
            if (length != 2)
            {
                resultData[0] = ReturnCodes::DataVoid;
                return;
            }
            _tempDa = 0;
            resultData[0] = ReturnCodes::Success;
            return;
        default:
            resultData[0] = ReturnCodes::InvalidCommand; // E_COMMAND_INVALID (p.21)
            return;
    }
}

bool SegmentCoupler::routesIndividual(uint16_t destination, uint16_t ownAddress, bool fromPrimary)
{
    // ZS != own Subnetwork Address: P->S IGNORE_TOTALLY, S->P routed (AN195 2.3.3.2.2.2 p.12, 2.3.3.2.2.3 p.13).
    if ((destination & 0xFF00) != (ownAddress & 0xFF00))
        return !fromPrimary;

    // Table 2 p.17: the table counts only while its Router Object is Loaded; the temporary IA regardless (p.21).
    const uint8_t da = (uint8_t)destination;
    const bool loaded = _loadState == LS_LOADED;
    const bool onSecondary = (_daTable[da >> 3] >> (da & 0x07)) & 0x01; // DA = (index - 1) x 8 + bit (Figure 1 p.16)
    const bool temp = _tempDa == da && da != 0;

    if (fromPrimary)
        return (loaded && onSecondary) || temp; // DA filter P->S Pass or Temporary IA filter P->S Pass
    return loaded && !onSecondary && !temp;     // DA filter S->P Pass and Temporary IA filter S->P Pass
}

void SegmentCoupler::masterReset(EraseCode eraseCode)
{
    // AN195 p.18 (table), p.25 (coupler type: 02h only); a local reset erases the image. The temporary IA (p.22: every code)
    // is volatile and a restart follows every Master Reset.
    // The Load State of instance 2 stays: AN195 3.4.1.1 p.40 sets no dependency between it and a Master Reset.
    if (eraseCode == EraseCode::FactoryReset || eraseCode == EraseCode::FactoryResetWithoutIA)
        memset(_daTable, 0, sizeof(_daTable));
    if (eraseCode == EraseCode::FactoryReset)
        _couplerType = kCouplerTypeDefault;
}

uint8_t* SegmentCoupler::save(uint8_t* buffer)
{
    buffer = pushByte(_couplerType, buffer);
    buffer = pushByte(_loadState, buffer);
    return pushByteArray(_daTable, kDaTableSize, buffer);
}

const uint8_t* SegmentCoupler::restore(const uint8_t* buffer)
{
    buffer = popByte(_couplerType, buffer);
    uint8_t loadState = LS_UNLOADED;
    buffer = popByte(loadState, buffer);
    // Clamped to the states loadEvent() handles, as TableObject::restore() does
    _loadState = (loadState == LS_UNLOADED || loadState == LS_LOADED || loadState == LS_LOADING || loadState == LS_ERROR)
                     ? loadState : (uint8_t)LS_UNLOADED;
    return popByteArray(_daTable, kDaTableSize, buffer);
}

#endif
