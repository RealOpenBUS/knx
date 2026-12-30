/**
 * @copyright   Copyright (c) 2018-2020, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "config.h"
#ifdef USE_DATASECURE

#include <cstring>
#include "security_interface_object.h"
#include "secure_application_layer.h"
#include "bits.h"
#include "data_property.h"
#include "callback_property.h"
#include "function_property.h"
#include "memory.h"

// Our FDSK. It is never changed from ETS. It is the tool key while PID_TOOL_KEY holds none, again after master reset 02h.
uint8_t SecurityInterfaceObject::_fdsk[16] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F };
bool SecurityInterfaceObject::_fdskSet = true;
uint8_t SecurityInterfaceObject::_secReport[] = { 0x00, 0x00, 0x00 };
uint8_t SecurityInterfaceObject::_secReportCtrl[] = { 0x00, 0x00, 0x00 };

/**
 * @brief Checks [reserved 00h][ServiceID 00h][ServiceInfo] of length n, ServiceInfo up to maxInfo (03_05_01 6.3.5.1 p.328).
 * Answers an error with its return code and the ServiceID; true leaves Success and the ServiceID.
 */
static bool serviceZero(const uint8_t* data, uint8_t length, uint8_t n, uint8_t maxInfo, uint8_t* resultData, uint8_t& resultLength)
{
    if (length < 2)
    {
        resultData[0] = ReturnCodes::GenericError;
        resultLength = 1;
        return false;
    }
    resultData[1] = data[1];
    resultLength = 2;
    if (data[1] != 0x00)
        resultData[0] = ReturnCodes::InvalidCommand;
    else if (length != n || data[0] != 0x00 || (n > 2 && data[2] > maxInfo))
        resultData[0] = ReturnCodes::DataVoid;
    else
    {
        resultData[0] = ReturnCodes::Success;
        return true;
    }
    return false;
}

SecurityInterfaceObject::SecurityInterfaceObject(Memory& memory) : _memory(memory)
{
    Property* properties[] =
    {
        new DataProperty( PID_OBJECT_TYPE, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t)OT_SECURITY ),
        new CallbackProperty<SecurityInterfaceObject>(this, PID_LOAD_STATE_CONTROL, true, PDT_CONTROL, 1, ReadLv2 | WriteLv2, // 6.3.4 p.327
            // ReadCallback of PID_LOAD_STATE_CONTROL
            [](SecurityInterfaceObject* obj, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t {
                if (start == 0)
                {
                    // 03_03_07 3.4.4.1 p.64: element index 0 answers with the current number of elements, and
                    // 03_05_01 p.172 gives that field as two octets.
                    // Returning 1 without writing it sent whatever the response buffer happened to hold;
                    // TableObject's twin callback does it this way.
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                data[0] = obj->_state;
                return 1;
            },
            // WriteCallback of PID_LOAD_STATE_CONTROL
            [](SecurityInterfaceObject* obj, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t {
                obj->loadEvent(data);
                return 1;
            }),
        new FunctionProperty<SecurityInterfaceObject>(this, PID_SECURITY_MODE,
            // Command Callback of PID_SECURITY_MODE
            [](SecurityInterfaceObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                if (serviceZero(data, length, 3, 1, resultData, resultLength))
                    obj->setSecurityMode(data[2] == 1);
            },
            // State Callback of PID_SECURITY_MODE
            [](SecurityInterfaceObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                if (serviceZero(data, length, 2, 0, resultData, resultLength))
                {
                    resultData[2] = obj->isSecurityModeEnabled() ? 1 : 0;
                    resultLength = 3;
                }
            }),
        // access level 2/2 (03_05_01 6.3.6 p.330, 6.3.7 p.333, 6.3.8 p.334); written by ETS
        new DataProperty( PID_P2P_KEY_TABLE, true, PDT_GENERIC_20, P2PKeyTableEntries, ReadLv2 | WriteLv2 ),
        new DataProperty( PID_GRP_KEY_TABLE, true, PDT_GENERIC_18, GroupKeyTableEntries, ReadLv2 | WriteLv2 ),
        new DataProperty( PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE, true, PDT_GENERIC_08, IndividualAddressTableEntries, ReadLv2 | WriteLv2 ),
        // 03_05_01 6.3.9.3 p.337-342: [reserved 00h][ServiceID][ServiceInfo]; an error answers its return code and the ServiceID
        new FunctionProperty<SecurityInterfaceObject>(this, PID_SECURITY_FAILURES_LOG,
            // Command Callback of PID_SECURITY_FAILURES_LOG: WriteServiceID 00h Clear (ServiceInfo 00h)
            [](SecurityInterfaceObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                if (serviceZero(data, length, 3, 0, resultData, resultLength))
                    obj->clearFailureLog();
            },
            // State Callback of PID_SECURITY_FAILURES_LOG: ReadServiceID 00h counters (Figure 77), 01h latest failure (Figure 78)
            [](SecurityInterfaceObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                if (length < 2)
                {
                    resultData[0] = ReturnCodes::GenericError;
                    resultLength = 1;
                    return;
                }
                const uint8_t id = data[1];
                resultData[1] = id;
                resultLength = 2;
                if (id > 0x01)
                {
                    resultData[0] = ReturnCodes::InvalidCommand;
                    return;
                }
                if (length != 3 || data[0] != 0x00 || (id == 0x00 && data[2] != 0x00))
                {
                    resultData[0] = ReturnCodes::DataVoid;
                    return;
                }
                resultData[2] = data[2];
                if (id == 0x00)
                {
                    obj->getFailureCounters(&resultData[3]);
                    resultData[0] = ReturnCodes::Success;
                    resultLength = 3 + 8;
                    return;
                }
                const uint8_t n = obj->getFromFailureLogByIndex(data[2], &resultData[3], 12);
                if (n == 0)
                {
                    resultData[0] = ReturnCodes::DataVoid; // only the latest failure is kept (n = 0)
                    return;
                }
                resultData[0] = ReturnCodes::Success;
                resultLength = 3 + n;
            }),
        // access level X/2: not readable (6.3.10 p.342), X as level 0; no element until ETS programs the tool key, until then the FDSK applies
        new DataProperty( PID_TOOL_KEY, true, PDT_GENERIC_16, 1, ReadLv0 | WriteLv2 ),
        new DataProperty( PID_SECURITY_REPORT, true, PDT_BITSET8, 1, ReadLv3 | WriteLv2, _secReport ), // 6.3.11 p.344
        new DataProperty( PID_SECURITY_REPORT_CONTROL, true, PDT_BINARY_INFORMATION, 1, ReadLv2 | WriteLv2, _secReportCtrl ), // 6.3.12 p.345
        // the SeqNr of the next frame; a write is used at once (03_05_01 6.3.13.3 p.347), 0 is refused (TSSJ 3.8.15.8 p.177)
        new CallbackProperty<SecurityInterfaceObject>(this, PID_SEQUENCE_NUMBER_SENDING, true, PDT_GENERIC_06, 1, ReadLv2 | WriteLv2, // 6.3.13 p.346
            [](SecurityInterfaceObject* obj, uint16_t start, uint8_t, uint8_t* data) -> uint8_t {
                if (start == 0)
                {
                    pushWord(1, data);
                    return 1;
                }
                sixBytesFromUInt64(obj->_sequenceNumberSending, data);
                return 1;
            },
            [](SecurityInterfaceObject* obj, uint16_t start, uint8_t, const uint8_t* data) -> uint8_t {
                return start == 1 && obj->writeSequenceNumberSending(sixBytesToUInt64((uint8_t*)data)) ? 1 : 0;
            }),
        new DataProperty( PID_ZONE_KEY_TABLE, true, PDT_GENERIC_19, 1, ReadLv2 | WriteLv2 ), // 6.3.14 p.347; written by ETS
        new DataProperty( PID_GO_SECURITY_FLAGS, true, PDT_GENERIC_01, KNX_GO_SECURITY_FLAGS_MAX, ReadLv2 | WriteLv2 ), // 6.3.15 p.348; written by ETS, one per group object
        new DataProperty( PID_ROLE_TABLE, true, PDT_GENERIC_01, 1, ReadLv3 | WriteLv0 ), // written by ETS
        new DataProperty( PID_ERROR_CODE, false, PDT_ENUM8, 1, ReadLv3 | WriteLv0, (uint8_t)E_NO_FAULT)
    };
    initializeProperties(sizeof(properties), properties);

    static_assert(1 + 15 + IndividualAddressTableEntries * 8 <= SecureStateSource::MaxSize, "state of the security object exceeds SecureStateSource::MaxSize");
    _stateSource.context = this;
    _stateSource.write = [](void* context, uint8_t* out) -> uint16_t { return static_cast<SecurityInterfaceObject*>(context)->writeState(out); };
    _stateSource.read = [](void* context, const uint8_t* in, uint16_t length) { static_cast<SecurityInterfaceObject*>(context)->readState(in, length); };
    _stateSource.writeReport = [](void* context) -> uint8_t {
        uint8_t value = 0;
        static_cast<SecurityInterfaceObject*>(context)->property(PID_SECURITY_REPORT)->read(value);
        return value;
    };
    _stateSource.readReport = [](void* context, uint8_t value) {
        SecurityInterfaceObject* obj = static_cast<SecurityInterfaceObject*>(context);
        if (!obj->_reportTouched)
            obj->property(PID_SECURITY_REPORT)->write(value); // never older than the knx image: every change is stored at once
    };
}

uint8_t* SecurityInterfaceObject::save(uint8_t* buffer)
{
    _modeSavePending = false; // this write of the knx memory holds the mode
    buffer = pushByte(_state, buffer);
    buffer = pushByte(_securityModeEnabled, buffer);

    return InterfaceObject::save(buffer);
}

const uint8_t* SecurityInterfaceObject::restore(const uint8_t* buffer)
{
    uint8_t state = 0;
    buffer = popByte(state, buffer);
    _state = (LoadState)state;

    uint8_t securityModeEnabled = 0;
    buffer = popByte(securityModeEnabled, buffer);
    _securityModeEnabled = securityModeEnabled;

    return InterfaceObject::restore(buffer);
}

uint16_t SecurityInterfaceObject::saveSize()
{
    return 2 + InterfaceObject::saveSize();
}

void SecurityInterfaceObject::setSecurityMode(bool enabled)
{
    print("Security mode set to: ");
    println(enabled ? "enabled" : "disabled");
    if (enabled != _securityModeEnabled)
    {
        _modeSavePending = true;
        _modeChangedAt = millis();
    }
    _securityModeEnabled = enabled;
}

bool SecurityInterfaceObject::securityModeSaveDue(uint32_t now)
{
    return _modeSavePending && now - _modeChangedAt >= SecurityModeSaveDelayMs;
}

void SecurityInterfaceObject::securityModeSaving(uint32_t)
{
    _modeSavePending = false;
}

bool SecurityInterfaceObject::isSecurityModeEnabled()
{
    return _securityModeEnabled;
}

void SecurityInterfaceObject::clearFailureLog()
{
    const bool any = _failureCount[0] || _failureCount[1] || _failureCount[2] || _lastFailureType != 0;
    memset(_failureCount, 0, sizeof(_failureCount));
    _lastFailureIa = 0;
    _lastFailureSeq = 0;
    _lastFailureType = 0;
    _logReset = true;
    // stored at once: a power cut must not bring the old counts back; either way the failures after it are saved soon
    stateChanged(any ? SecureCounterStorage::StateCleared : SecureCounterStorage::StateQuota);
}

void SecurityInterfaceObject::getFailureCounters(uint8_t* data)
{
    // reserved 0000h, SeqNr, cryptographic, access or roles errors (03_05_01 Figure 77 p.339)
    data = pushWord(0, data);
    for (uint8_t i = 0; i < 3; i++)
        data = pushWord(_failureCount[i], data);
}

uint8_t SecurityInterfaceObject::getFromFailureLogByIndex(uint8_t index, uint8_t* data, uint8_t maxDataLen)
{
    // Sender IA, not used 1 (2), not used 2 (1), Sender SeqNr (6), Error Type (03_05_01 Figure 78 p.340)
    if (index != 0 || _lastFailureType == 0 || maxDataLen < 12)
        return 0;
    data = pushWord(_lastFailureIa, data);
    data = pushWord(0, data);
    data = pushByte(0, data);
    sixBytesFromUInt64(_lastFailureSeq, data);
    data[6] = _lastFailureType;
    return 12;
}

void SecurityInterfaceObject::securityFailure(FailureType type, uint16_t senderIa, uint64_t seqNum)
{
    if (type < SeqNrFailure || type > AccessFailure)
        return;
    uint16_t& count = _failureCount[type - SeqNrFailure];
    if (count < 0xFFFF)
        count++; // no wrap around (03_05_01 p.339)
    _lastFailureIa = senderIa;
    _lastFailureSeq = seqNum & 0xFFFFFFFFFFFFull;
    _lastFailureType = type;
    // 6.3.11.4 p.344: every failure sets Security Failure (DPT 21.1002 b0) and is reported while PID 58 is Enabled
    uint8_t value = 0;
    Property* report = property(PID_SECURITY_REPORT);
    report->read(value);
    const uint8_t before = value;
    report->write((uint8_t)(value | 0x01));
    property(PID_SECURITY_REPORT_CONTROL)->read(value);
    if ((value & 0x01) && _reportsPending < 0xFF)
        _reportsPending++;
    _reportTouched = true;
    // the log soon, also without a SAVE signal (03_05_01 6.3.9.2 p.337); PID 57 set at once: the knx image may be written next
    stateChanged((before & 0x01) ? SecureCounterStorage::StateSoon : SecureCounterStorage::StateNow);
}

bool SecurityInterfaceObject::takeSecurityReport(uint8_t& report)
{
    if (_reportsPending == 0)
        return false;
    // 6.3.12.4 p.346: while Disabled none is sent, also none queued before
    uint8_t enabled = 0;
    property(PID_SECURITY_REPORT_CONTROL)->read(enabled);
    if (!(enabled & 0x01))
    {
        _reportsPending = 0;
        return false;
    }
    _reportsPending--;
    property(PID_SECURITY_REPORT)->read(report);
    return true;
}

void SecurityInterfaceObject::stateChanged(uint8_t when, bool reset)
{
    if (_counterStorage != nullptr && _counterStorage->stateChanged != nullptr)
        _counterStorage->stateChanged(_counterStorage->context, when, reset);
}

uint16_t SecurityInterfaceObject::writeState(uint8_t* out)
{
    // format 1: log (SeqNr, crypto, access counters, latest: type, IA, SeqNr), then IA | Last Valid SeqNr per entry of PID 54
    uint8_t* p = out;
    p = pushByte(1, p);
    for (uint8_t i = 0; i < 3; i++)
        p = pushWord(_failureCount[i], p);
    p = pushByte(_lastFailureType, p);
    p = pushWord(_lastFailureIa, p);
    sixBytesFromUInt64(_lastFailureSeq, p);
    p += 6;
    const uint16_t n = getNumberOfElements(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);
    for (uint16_t i = 1; i <= n && i <= IndividualAddressTableEntries; i++)
    {
        property(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE)->read(i, 1, p);
        p += 8;
    }
    return (uint16_t)(p - out);
}

void SecurityInterfaceObject::readState(const uint8_t* in, uint16_t length)
{
    if (in == nullptr || length < 16 || in[0] != 1)
        return;
    const uint8_t* p = in + 1;
    // a log cleared in this start (Clear, Master Reset 02h/07h) is not taken back from the record a safe start carries
    if (!_logReset)
    {
        // the higher count of each: taking the same record twice (a save in a safe start carries it) changes nothing
        for (uint8_t i = 0; i < 3; i++)
        {
            const uint16_t v = (uint16_t)(p[2 * i] << 8 | p[2 * i + 1]);
            if (v > _failureCount[i])
                _failureCount[i] = v;
        }
        const uint8_t type = p[6];
        if (_lastFailureType == 0 && type >= SeqNrFailure && type <= AccessFailure)
        {
            _lastFailureType = type;
            _lastFailureIa = (uint16_t)(p[7] << 8 | p[8]);
            _lastFailureSeq = sixBytesToUInt64((uint8_t*)p + 9);
        }
    }
    p += 15;
    // Last Valid SeqNr: only for an IA the table holds now, never lowered (a value taken before a power loss stays refused)
    const uint8_t* end = in + length;
    const uint16_t n = getNumberOfElements(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);
    uint8_t entry[8];
    for (uint16_t i = 1; i <= n && i <= IndividualAddressTableEntries; i++)
    {
        property(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE)->read(i, 1, entry);
        for (const uint8_t* q = p; q + 8 <= end; q += 8)
        {
            if (q[0] != entry[0] || q[1] != entry[1] || sixBytesToUInt64((uint8_t*)q + 2) <= sixBytesToUInt64(entry + 2))
                continue;
            memcpy(entry + 2, q + 2, 6);
            property(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE)->write(i, 1, entry);
        }
    }
}

bool SecurityInterfaceObject::isLoaded()
{
    return _state == LS_LOADED;
}

LoadState SecurityInterfaceObject::loadState()
{
    return _state;
}

void SecurityInterfaceObject::loadEvent(const uint8_t* data)
{
    switch (_state)
    {
        case LS_UNLOADED:
            loadEventUnloaded(data);
            break;
        case LS_LOADING:
            loadEventLoading(data);
            break;
        case LS_LOADED:
            loadEventLoaded(data);
            break;
        case LS_ERROR:
            loadEventError(data);
            break;
        default:
            /* do nothing */
            break;
    }
}

void SecurityInterfaceObject::loadEventUnloaded(const uint8_t* data)
{
    uint8_t event = data[0];
    switch (event)
    {
        case LE_NOOP:
        case LE_LOAD_COMPLETED:
        case LE_ADDITIONAL_LOAD_CONTROLS:
        case LE_UNLOAD:
            break;
        case LE_START_LOADING:
            loadState(LS_LOADING);
            break;
        default:
            break; // 03_05_01 4.23.2.3.2 p.294: unknown events shall be ignored, without a change of state
    }
}

void SecurityInterfaceObject::loadEventLoading(const uint8_t* data)
{
    uint8_t event = data[0];
    switch (event)
    {
        case LE_NOOP:
        case LE_START_LOADING:
            break;
        case LE_LOAD_COMPLETED:
            loadState(LS_LOADED);
            break;
        case LE_UNLOAD:
            loadState(LS_UNLOADED);
            break;
        case LE_ADDITIONAL_LOAD_CONTROLS: // no segment to load: ignored, Loading stays (TSSG 2.4.4 p.18)
        default:
            break; // 03_05_01 4.23.2.3.2 p.294: unknown events shall be ignored, without a change of state
    }
}

void SecurityInterfaceObject::loadEventLoaded(const uint8_t* data)
{
    uint8_t event = data[0];
    switch (event)
    {
        case LE_NOOP:
        case LE_LOAD_COMPLETED:
            break;
        case LE_START_LOADING:
            loadState(LS_LOADING);
            break;
        case LE_UNLOAD:
            loadState(LS_UNLOADED);
            break;
        case LE_ADDITIONAL_LOAD_CONTROLS:
            loadState(LS_ERROR);
            errorCode(E_INVALID_OPCODE);
            break;
        default:
            break; // 03_05_01 4.23.2.3.2 p.294: unknown events shall be ignored, without a change of state
    }
}

void SecurityInterfaceObject::loadEventError(const uint8_t* data)
{
    uint8_t event = data[0];
    switch (event)
    {
        case LE_NOOP:
        case LE_LOAD_COMPLETED:
        case LE_ADDITIONAL_LOAD_CONTROLS:
        case LE_START_LOADING:
            break;
        case LE_UNLOAD:
            loadState(LS_UNLOADED);
            break;
        default:
            break; // 03_05_01 4.23.2.3.2 p.294: unknown events shall be ignored, without a change of state
    }
}

void SecurityInterfaceObject::loadState(LoadState newState)
{
    if (newState == _state)
        return;
    //beforeStateChange(newState);
    _state = newState;
    _memory.scheduleSave(); // 03_05_01 4.23.2.1 p.293: the Load State is kept in non-volatile memory
}

void SecurityInterfaceObject::errorCode(ErrorCode errorCode)
{
    uint8_t data = errorCode;
    Property* prop = property(PID_ERROR_CODE);
    prop->write(data);
}

void SecurityInterfaceObject::clearResource(PropertyID id)
{
    static_cast<DataProperty*>(property(id))->clear(); // wipes the octets before the memory is given back
}

void SecurityInterfaceObject::masterReset(EraseCode eraseCode, uint8_t channel)
{
    const bool factory = eraseCode == FactoryReset || eraseCode == FactoryResetWithoutIA;
    // 03_05_01 6.3.6-6.3.15 p.332-349: 02h and 07h clear the P2P keys and the Security IA Table; with 06h as well the
    // group keys, the zone keys and the Group Object Security Flags; 01h and 05h change none of them
    if (factory)
    {
        clearResource(PID_P2P_KEY_TABLE);
        clearResource(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);
        property(PID_SECURITY_REPORT_CONTROL)->write((uint8_t)0); // 6.3.12.4 p.346: Disable on 02h and 07h
    }
    if (factory || eraseCode == ResetLinks)
    {
        clearResource(PID_GRP_KEY_TABLE);
        clearResource(PID_ZONE_KEY_TABLE);
        clearResource(PID_GO_SECURITY_FLAGS);
        uint8_t report = 0;
        property(PID_SECURITY_REPORT)->read(report);
        property(PID_SECURITY_REPORT)->write((uint8_t)0); // 6.3.11.4 p.345: cleared by 02h, 06h, 07h
        _reportTouched = true;
        if (report != 0 && !factory)
            stateChanged(true, true); // 06h reached without beforeRestart(06h) first, which clears PID 57: save the cleared value
    }
    // 03_05_01 6.1.4 p.324: 02h and 07h make the FDSK active again, 01h, 05h and 06h leave it
    if (factory)
    {
        println("Factory reset of security interface object requested.");
        // 6.3.5.4 p.330: only 02h disables the Security Mode, 07h leaves it
        if (eraseCode == FactoryReset)
            setSecurityMode(false);
        clearResource(PID_TOOL_KEY);
        // 03_05_01 6.3.9.2 p.337: 02h and 07h clear the Security Failures Log; the save before the restart ran already
        memset(_failureCount, 0, sizeof(_failureCount));
        _lastFailureIa = 0;
        _lastFailureSeq = 0;
        _lastFailureType = 0;
        _logReset = true;
        _reinitDue = eraseCode == FactoryReset; // lowered only once the knx memory without the keys is written
        stateChanged(true, true);
    }
}

void SecurityInterfaceObject::afterMasterReset()
{
    if (!_reinitDue)
        return;
    _reinitDue = false;
    if (reinitCounters())
        stateChanged(true, true);
}

void SecurityInterfaceObject::writeProperty(PropertyID id, uint16_t start, uint8_t* data, uint8_t& count)
{
    uint8_t before = 0;
    if (id == PID_SECURITY_REPORT)
        property(id)->read(before);
    const bool fdskKey = id == PID_TOOL_KEY && propertyData(PID_TOOL_KEY) == nullptr; // may end an FDSK phase (03_05_01 6.1.4 p.324)
    InterfaceObject::writeProperty(id, start, data, count);
    if (fdskKey && count != 0 && raiseSendFloor(true))
        stateChanged(SecureCounterStorage::StateNow); // stored before the answer and before a knx memory with the Tool Key
    if (id != PID_SECURITY_REPORT || count == 0)
        return;
    uint8_t after = 0;
    property(id)->read(after);
    _reportTouched = true;
    if (after != before)
        stateChanged(SecureCounterStorage::StateNow); // stored at once: the knx image may be written next
}

bool SecurityInterfaceObject::reinitCounters()
{
    // 03_03_07 5.3.1 p.157: 02h and the local reset (02h here) re-initialise a Sequence Number Sending of FF0000000000h
    // or more; 03_05_01 6.2 p.325 the Tool Access SeqNr, left unchanged below that (NOTE 95)
    constexpr uint64_t high = 0xFF0000000000ull;
    if (!countersReady() || (_sequenceNumberSending < high && _lastValidToolSequenceNumber < high))
        return false;
    // the stored value of the last re-initialisation + 20, without one the ex-factory initial value + 20 (p.156-157, NOTE 33)
    uint64_t base = 0;
    base = (_counterStorage->stored(_counterStorage->context, SecureCounterStorage::ReinitBase, base) ? base : InitialSequenceNumber) + 20;
    if (_lastValidToolSequenceNumber >= high)
        _lastValidToolSequenceNumber = base;
    // SNS also above every SeqNr below FloorCap sent under the FDSK, active again (03_03_07 5.1.3.2 p.147; 03_05_01 6.1.4 p.324)
    const uint64_t floor = _sendFloor < FloorCap ? _sendFloor : FloorCap;
    if (_sequenceNumberSending >= high)
        _sequenceNumberSending = base = base > floor ? base : floor;
    _counterStorage->request(_counterStorage->context, SecureCounterStorage::ReinitBase, base);
    beforeRestart(); // the next start takes them as they are
    return true;
}

bool SecurityInterfaceObject::raiseSendFloor(bool fdsk)
{
    // from FF0000000000h on no re-initialisation (at most FFFFh) reaches the SeqNrs sent
    if (!fdsk || !countersReady() || _sequenceNumberSending <= _sendFloor || _sequenceNumberSending >= 0xFF0000000000ull)
        return false;
    _sendFloor = _sequenceNumberSending;
    _counterStorage->request(_counterStorage->context, SecureCounterStorage::SendingFloor, _sendFloor);
    return true;
}

void SecurityInterfaceObject::setFdsk(const uint8_t* key)
{
    if (key != nullptr)
        memcpy(_fdsk, key, sizeof(_fdsk));
    else
        memset(_fdsk, 0, sizeof(_fdsk));
    _fdskSet = key != nullptr;
}

const uint8_t* SecurityInterfaceObject::toolKey()
{
    // There is only one tool key; 03_05_01 6.1.4 p.324: the FDSK while none is programmed
    const uint8_t* toolKey = propertyData(PID_TOOL_KEY);
    if (toolKey != nullptr)
        return toolKey;
    return _fdskSet ? _fdsk : nullptr;
}

const uint8_t* SecurityInterfaceObject::p2pEntry(uint16_t addressIndex)
{
    // Load State other than Loaded: not found (03_03_07 5.5.2 item 2 p.166; 03_05_01 6.3.6.4 p.332)
    if (!isLoaded())
        return nullptr;

    // IA_Index | Key | Roles, sorted by IA_Index (03_05_01 Figure 72 p.331); read in place, no copy of the key
    const uint16_t numElements = getNumberOfElements(PID_P2P_KEY_TABLE);
    for (uint16_t i = 1; i <= numElements; i++)
    {
        const uint8_t* entry = propertyData(PID_P2P_KEY_TABLE, i);
        if (entry == nullptr)
            return nullptr;
        const uint16_t index = (entry[0] << 8) | entry[1];
        if (index > addressIndex)
            return nullptr;
        if (index == addressIndex)
            return entry;
    }
    return nullptr;
}

const uint8_t* SecurityInterfaceObject::p2pKey(uint16_t addressIndex)
{
    const uint8_t* entry = p2pEntry(addressIndex);
    return entry != nullptr ? entry + 2 : nullptr;
}

uint16_t SecurityInterfaceObject::p2pRoles(uint16_t addressIndex)
{
    const uint8_t* entry = p2pEntry(addressIndex);
    return entry != nullptr ? (uint16_t)((entry[18] << 8) | entry[19]) : 0;
}

const uint8_t* SecurityInterfaceObject::groupKey(uint16_t addressIndex)
{
    if (!isLoaded())
        return nullptr;

    // GA_Index | Key, sorted by GA_Index (03_05_01 Figure 74 p.333); read in place, no copy of the key
    const uint16_t numElements = getNumberOfElements(PID_GRP_KEY_TABLE);
    for (uint16_t i = 1; i <= numElements; i++)
    {
        const uint8_t* entry = propertyData(PID_GRP_KEY_TABLE, i);
        if (entry == nullptr)
            return nullptr;
        const uint16_t index = (entry[0] << 8) | entry[1];
        if (index > addressIndex)
            return nullptr;
        if (index == addressIndex)
            return entry + 2;
    }
    return nullptr;
}

uint16_t SecurityInterfaceObject::indAddressIndex(uint16_t indAddr)
{
    // Get number of entries for this property
    uint16_t numElements = getNumberOfElements(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);

    if (numElements > 0)
    {
        uint8_t elementSize = propertySize(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);

        // Search for individual address
        uint8_t entry[elementSize]; // 2 bytes address + 6 bytes seqno = 8 bytes
        for (int i = 1; i <= numElements; i++)
        {
            property(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE)->read(i, 1, entry);
            uint16_t addr = (entry[0] << 8) | entry[1];
            if (addr == indAddr)
            {
                return i;
            }
        }
    }

    // Not found
    return 0;
}

void SecurityInterfaceObject::counterStorage(const SecureCounterStorage* storage)
{
    if (_counterStorage != nullptr && _counterStorage != storage && _counterStorage->stateSource != nullptr)
        _counterStorage->stateSource(_counterStorage->context, nullptr);
    _counterStorage = storage;
    if (storage != nullptr && storage->stateSource != nullptr)
        storage->stateSource(storage->context, &_stateSource);
    _sendReservation = SecureCounterReservation(storage, SecureCounterStorage::SequenceNumberSending, CounterInterval, CounterLead);
    _toolReservation = SecureCounterReservation(storage, SecureCounterStorage::SequenceNumberToolAccess, CounterInterval, CounterLead);
    _sendStarted = false;
    _toolStarted = false;
}

bool SecurityInterfaceObject::countersReady()
{
    if (_sendStarted && _toolStarted)
        return true;
    // values up to stored + D may have been used before a power loss: the start lies above them; PID 59 holds 48 bits;
    // nothing stored: the initial value (p.156), stored before its first use as every start value
    constexpr uint64_t max = 0xFFFFFFFFFFFFull;
    uint64_t first = 0;
    if (!_sendStarted && _sendReservation.start(InitialSequenceNumber, first, true))
    {
        _sequenceNumberSending = first < max ? first : max;
        _sendStarted = true;
        _sendFirst = true;
        // no floor stored: at 1 nothing was sent yet (ex-works); else a record of a firmware before it, or a downgrade: the cap
        if (!_counterStorage->stored(_counterStorage->context, SecureCounterStorage::SendingFloor, _sendFloor))
        {
            _sendFloor = first == InitialSequenceNumber ? InitialSequenceNumber : FloorCap;
            _counterStorage->request(_counterStorage->context, SecureCounterStorage::SendingFloor, _sendFloor); // with the start value
        }
    }
    if (!_toolStarted && _toolReservation.start(0, first))
    {
        _lastValidToolSequenceNumber = first - 1; // first >= 1: a value above every one taken before; above 48 bits nothing is taken
        _toolStarted = true;
    }
    return _sendStarted && _toolStarted;
}

bool SecurityInterfaceObject::sendable()
{
    // FFFFFFFFFFFFh is never sent and never left (03_03_07 5.3.1 p.155)
    if (!countersReady() || _sequenceNumberSending >= 0xFFFFFFFFFFFFull)
        return false;
    const bool first = _sendFirst; // the first frame of this start
    _sendFirst = false;
    if (_sendReservation.covered(_sequenceNumberSending))
        return true;
    _sendReservation.reached(_sequenceNumberSending); // stored before it is used; this frame is not sent
    if (!first && (!_sendReservation.exactStored() || !takeSyncSave()))
        return false;
    // saved at once, the frame goes: the first of a start (the start save of the store loop moved here, so outside SyncSavesPerHour),
    // or at an exact stored value (a PID 59 write, a controlled restart)
    stateChanged(SecureCounterStorage::StateNow);
    return _sendReservation.covered(_sequenceNumberSending);
}

bool SecurityInterfaceObject::takeSyncSave()
{
    const uint32_t now = millis();
    if (now - _syncHourAt >= 3600000u)
    {
        _syncHourAt = now;
        _syncSaves = 0;
    }
    if (_syncSaves >= SyncSavesPerHour)
        return false;
    _syncSaves++;
    return true;
}

void SecurityInterfaceObject::sequenceNumberSent()
{
    _sendReservation.reached(_sequenceNumberSending);
    if (_sequenceNumberSending < 0xFFFFFFFFFFFFull)
        _sequenceNumberSending++;
}

bool SecurityInterfaceObject::sequenceNumberSending(uint64_t seqNum)
{
    if (seqNum == 0 || seqNum > 0xFFFFFFFFFFFFull || !countersReady())
        return false;
    if (seqNum < _sequenceNumberSending || seqNum >= 0xFF0000000000ull) // lowered, or the value before a re-initialisation
        raiseSendFloor(propertyData(PID_TOOL_KEY) == nullptr);       // the SeqNrs below it were sent, maybe under the FDSK
    _sequenceNumberSending = seqNum;
    _sendReservation.reached(seqNum); // above stored + D - lead: asked to be stored, sent once it is
    return true;
}

bool SecurityInterfaceObject::writeSequenceNumberSending(uint64_t seqNum)
{
    if (!sequenceNumberSending(seqNum))
        return false;
    if (!takeSyncSave())
        return true; // past the budget: a reservation of the store loop, as S-A_Sync
    // a power cut leaves it unchanged (TSSJ 3.8.15.7 p.173): the answer leaves with seqNum, the next start takes the one after
    _sendReservation.storeExact(seqNum + 1);
    stateChanged(SecureCounterStorage::StateNow);
    _sendReservation.exactSaved(seqNum);
    return true;
}

void SecurityInterfaceObject::lastValidToolSequenceNumber(uint64_t seqNum)
{
    if (!_toolStarted || seqNum <= _lastValidToolSequenceNumber)
        return;
    _lastValidToolSequenceNumber = seqNum;
    _toolReservation.reached(seqNum); // above stored + D: stored at once
}

void SecurityInterfaceObject::beforeRestart(EraseCode eraseCode)
{
    // 6.3.11.4 p.345: 02h, 06h and 07h clear PID 57; cleared before the save before the restart, so that save holds it
    if (eraseCode == FactoryReset || eraseCode == ResetLinks || eraseCode == FactoryResetWithoutIA)
    {
        property(PID_SECURITY_REPORT)->write((uint8_t)0);
        _reportTouched = true;
    }
    if (_counterStorage == nullptr || _counterStorage->requestExact == nullptr)
        return;
    // the next start takes these as they are: the SeqNr of the next frame, the first SeqNr not taken from the tool
    if (_sendStarted)
        _counterStorage->requestExact(_counterStorage->context, SecureCounterStorage::SequenceNumberSending, _sequenceNumberSending);
    if (_toolStarted && _lastValidToolSequenceNumber < 0xFFFFFFFFFFFFull) // the record holds 48 bits: MAX stays a reservation
        _counterStorage->requestExact(_counterStorage->context, SecureCounterStorage::SequenceNumberToolAccess, _lastValidToolSequenceNumber + 1);
}

uint16_t SecurityInterfaceObject::getNumberOfElements(PropertyID propId)
{
    // Get number of entries for this property
    uint16_t numElements = 0;

    uint8_t data[sizeof(uint16_t)]; // is sizeof(_currentElements) which is uint16_t
    uint8_t count = property(propId)->read(0, 1, data);

    if (count > 0)
    {
        popWord(numElements, data);
    }

    return numElements;
}

uint64_t SecurityInterfaceObject::getLastValidSequenceNumber(uint16_t deviceAddr)
{
    // Get number of entries for this property
    uint16_t numElements = getNumberOfElements(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);

    if (numElements > 0)
    {
        uint8_t elementSize = propertySize(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);

        // Search for individual address
        uint8_t entry[elementSize]; // 2 bytes address + 6 bytes seqno = 8 bytes
        for (int i = 1; i <= numElements; i++)
        {
            property(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE)->read(i, 1, entry);
            uint16_t addr = (entry[0] << 8) | entry[1];
            if (addr == deviceAddr)
            {
                return sixBytesToUInt64(&entry[2]);
            }
        }
    }
    return 0;
}

void SecurityInterfaceObject::setLastValidSequenceNumber(uint16_t deviceAddr, uint64_t seqNum)
{
    // Get number of entries for this property
    uint16_t numElements = getNumberOfElements(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);

    if (numElements > 0)
    {
        uint8_t elementSize = propertySize(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE);

        // Search for individual address
        uint8_t entry[elementSize]; // 2 bytes address + 6 bytes seqno = 8 bytes
        for (int i = 1; i <= numElements; i++)
        {
            property(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE)->read(i, 1, entry);
            uint16_t addr = (entry[0] << 8) | entry[1];
            if (addr == deviceAddr)
            {
                sixBytesFromUInt64(seqNum, &entry[2]);
                property(PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE)->write(i, 1, entry);
                stateChanged(false);
            }
        }
    }
}

DataSecurity SecurityInterfaceObject::getGroupObjectSecurity(uint16_t index)
{
    // security table uses same index as group object table

    uint8_t data[propertySize(PID_GO_SECURITY_FLAGS)];

    uint8_t count = property(PID_GO_SECURITY_FLAGS)->read(index, 1, data);

    if (count > 0)
    {
        // write access flags, approved spec. AN158, p.97
        bool conf = (data[0] & 2) == 2;
        bool auth = (data[0] & 1) == 1;
        return conf ? DataSecurity::AuthConf : auth ? DataSecurity::Auth : DataSecurity::None;
    }

    return DataSecurity::None;
}

uint8_t SecurityInterfaceObject::groupObjectSecurityFlags(uint16_t index)
{
    // index 0 would answer the element count (two octets): no object has it
    if (index == 0)
        return 0;
    uint8_t data[propertySize(PID_GO_SECURITY_FLAGS)];
    if (property(PID_GO_SECURITY_FLAGS)->read(index, 1, data) == 0)
        return 0;
    return data[0] & 0x03; // b7-b2 reserved
}

bool SecurityInterfaceObject::groupObjectAccess(uint16_t index, DataSecurity dataSecurity)
{
    switch (groupObjectSecurityFlags(index))
    {
        case 0x00:
            return dataSecurity == DataSecurity::None;
        case 0x01:
            return dataSecurity == DataSecurity::Auth;
        case 0x03:
            return dataSecurity == DataSecurity::AuthConf;
        default:
            return false; // C only: never sent nor taken (03_03_07 5.2.1.4 Example 3 p.154; 08_TSSJ 3.2.19 p.48-49)
    }
}

#ifdef KNX_ACCESS_POLICY
AccessPolicy SecurityInterfaceObject::accessPolicy(PropertyID id) const
{
    // 03_05_01 6.3 p.326-348 and AN193 p.16, Object Type 17
    switch (id)
    {
        case PID_LOAD_STATE_CONTROL:
        case PID_SECURITY_MODE:
        case PID_ROLE_TABLE: // AN193 p.16 only
            return Policy::SecCtrl;
        case PID_P2P_KEY_TABLE:
        case PID_GRP_KEY_TABLE:
        case PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE:
        case PID_SECURITY_REPORT_CONTROL:
        case PID_SEQUENCE_NUMBER_SENDING:
        case PID_ZONE_KEY_TABLE:
        case PID_GO_SECURITY_FLAGS:
            return Policy::ToolOnly;
        case PID_SECURITY_FAILURES_LOG:
        case PID_SECURITY_REPORT:
            return Policy::Log;
        case PID_TOOL_KEY:
            return Policy::ToolWrite;
        default:
            return Policy::Default;
    }
}
#endif

#endif
