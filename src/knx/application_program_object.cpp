/**
 * @copyright   Copyright (c) 2018-2024, Thomas Kunze, OutOfSync1, ali esmaeilpour and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "application_program_object.h"
#include "bits.h"
#include "data_property.h"
#include "callback_property.h"
#include "dptconvert.h"
#ifdef KNX_GO_DIAGNOSTICS
#include "function_property.h"
#include "group_object.h"
#endif
#include <cstring>

ApplicationProgramObject::ApplicationProgramObject(Memory& memory, ObjectType objectType)
#if MASK_VERSION == 0x091A
    : TableObject(memory, KNX_091A_APPLICATION_PROGRAM_ADDR, KNX_091A_APPLICATION_PROGRAM_SIZE)
#else
    : TableObject(memory)
#endif
{
    Property* properties[] =
    {
        new DataProperty(PID_OBJECT_TYPE, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t)objectType),
        new DataProperty(PID_PROG_VERSION, true, PDT_GENERIC_05, 1, ReadLv3 | WriteLv3),
        // Profiles A.2.6 p.146: 3/3. Kept in RAM, not evaluated; 00h after a restart.
        new CallbackProperty<ApplicationProgramObject>(this, PID_PEI_TYPE, true, PDT_UNSIGNED_CHAR, 1, ReadLv3 | WriteLv3,
            [](ApplicationProgramObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t {
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                data[0] = io->_peiType;
                return 1;
            },
            [](ApplicationProgramObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t {
                io->_peiType = data[0];
                return 1;
            }),
        // Run state machine, 03_05_01 4.24 p.298. Writable rather than the read-only minimum, so a
        // device can be silenced "for diagnostic purposes" (p.299) without unloading its configuration.
        new CallbackProperty<ApplicationProgramObject>(this, PID_RUN_STATE_CONTROL, true, PDT_CONTROL, 1, ReadLv3 | WriteLv3,
            [](ApplicationProgramObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t {
                if (start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                // Table 95 p.299. Terminated implies Loaded: Stop sets it only then and leaving Loaded clears it.
                if (io->applicationStopped()) { data[0] = 3; return 1; }
                if (io->loadState() != LS_LOADED) { data[0] = 0; return 1; }
                data[0] = 1;
                return 1;
            },
            [](ApplicationProgramObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t {
                // Redundant with CallbackProperty::write; kept because data[0] is read below.
                if (start == 0 || count == 0)
                    return 0;

                // Table 96 p.299. Only the state-changing events are gated: 08_TSSI 2.2.1 p.5 sends FFh
                // and still requires nr_of_elem 1 with the current state.
                switch (data[0])
                {
                    case 1: // Restart
                        if (!io->runControlWritable()) return 0;
                        io->applicationStopped(false);
                        return 1;
                    case 2: // Stop, Terminated only when Loaded (4.24.2.3.3 c) p.300; 08_TSSI 2.2.4 p.10)
                        if (!io->runControlWritable()) return 0;
                        if (io->loadState() == LS_LOADED) io->applicationStopped(true);
                        return 1;
                    case 0: return 1;                                  // NOP
                    default: return 1;                                 // ignored, state unchanged
                }
            }),
#ifdef KNX_GO_DIAGNOSTICS
        // 03_05_01 4.4.1 p.86: Application Program 1 only (4.4.1.1 Constraints), access level 3/3.
        objectType == OT_APPLICATION_PROG
            ? new SelfFramedFunctionProperty<ApplicationProgramObject>(this, PID_OPERATION_MODE, ReadLv3 | WriteLv3,
                                                                       operationModeCommand, operationModeState)
            : nullptr,
#endif
    };

#ifdef KNX_GO_DIAGNOSTICS
    size_t propertiesSize = sizeof(properties);
    if (properties[sizeof(properties) / sizeof(properties[0]) - 1] == nullptr)
        propertiesSize -= sizeof(Property*);
    TableObject::initializeProperties(propertiesSize, properties);
    // A new program object starts in Normal Mode (4.4.1.1 p.86), so the application has access.
    if (objectType == OT_APPLICATION_PROG)
        GroupObject::applicationLocked(false);
#else
    TableObject::initializeProperties(sizeof(properties), properties);
#endif

    if (objectType == OT_INTERFACE_PROG)
    {
        // A.2.7 p.148: PID 13 is mandatory for 07B0h; a full download never writes it, so it starts at zero.
        const uint8_t noVersion[5] = {0};
        property(PID_PROG_VERSION)->write(noVersion);
    }
}

uint8_t* ApplicationProgramObject::save(uint8_t* buffer)
{
    uint8_t programVersion[5] = {0}; // an unwritten version reads nothing
    property(PID_PROG_VERSION)->read(programVersion);
    buffer = pushByteArray(programVersion, 5, buffer);

    return TableObject::save(buffer);
}

const uint8_t* ApplicationProgramObject::restore(const uint8_t* buffer)
{
    uint8_t programVersion[5];
    buffer = popByteArray(programVersion, 5, buffer);
    property(PID_PROG_VERSION)->write(programVersion);

    return TableObject::restore(buffer);
}

uint16_t ApplicationProgramObject::saveSize()
{
    return TableObject::saveSize() + 5; // sizeof(programVersion)
}

uint8_t * ApplicationProgramObject::data(uint32_t addr)
{
    return TableObject::data() + addr;
}

uint8_t ApplicationProgramObject::getByte(uint32_t addr)
{
    return *(TableObject::data() + addr);
}

uint16_t ApplicationProgramObject::getWord(uint32_t addr)
{
    return ::getWord(TableObject::data() + addr);
}

uint32_t ApplicationProgramObject::getInt(uint32_t addr)
{
    return ::getInt(TableObject::data() + addr);
}

// Table 97 p.301: Unload leaves Terminated for Halted. On an already unloaded object no load state
// changes, so beforeStateChange() alone would let Terminated stand.
void ApplicationProgramObject::loadEvent(const uint8_t* data)
{
    if (data[0] == LE_UNLOAD)
        _applicationStopped = false;

    TableObject::loadEvent(data);
}

// 08_TSSI 2.5.5 p.26: Terminated plus an unload reads back as Halted. Without this the state would
// survive a download and hold group communication for good.
void ApplicationProgramObject::beforeStateChange(LoadState& newState)
{
    TableObject::beforeStateChange(newState);

    if (newState != LS_LOADED)
        _applicationStopped = false;
}

double ApplicationProgramObject::getFloat(uint32_t addr, ParameterFloatEncodings encoding)
{
    switch (encoding)
    {
        case Float_Enc_DPT9:
            return float16FromPayload(TableObject::data() + addr, 0);
            break;
        case Float_Enc_IEEE754Single:
            return float32FromPayload(TableObject::data() + addr, 0);
            break;
        case Float_Enc_IEEE754Double:
            return float64FromPayload(TableObject::data() + addr, 0);
            break;
        default:
            return 0;
            break;
    }
}

#ifdef KNX_GO_DIAGNOSTICS
// 03_05_01 4.4.1.4 p.89: the time-out is at least 30 s after each write access.
static constexpr uint32_t kDiagnosticModeMs = 30000;

void ApplicationProgramObject::operationMode(bool diagnostic, uint32_t now)
{
    _diagnosticMode = diagnostic;
    _diagnosticSince = now;
    // 4.8.1.3.6 p.140: the sender limit ends with Diagnostic Mode.
    if (!diagnostic)
        _senderLimited = false;
    // 4.4.1.1 2.a p.86: in Diagnostic Mode the application has no access to the GO values and runtime flags.
    GroupObject::applicationLocked(diagnostic);
}

void ApplicationProgramObject::updateOperationMode(uint32_t now)
{
    if (!_diagnosticMode)
        return;
    // 4.4.1.1 p.86: effective only while Loaded and Running.
    if (now - _diagnosticSince >= kDiagnosticModeMs || loadState() != LS_LOADED || _applicationStopped)
        operationMode(false, now);
}

bool ApplicationProgramObject::diagnosticMode()
{
    updateOperationMode();
    return _diagnosticMode;
}

void ApplicationProgramObject::limitGroupSenders(uint16_t source)
{
    _senderLimit = source;
    _senderLimited = true;
}

bool ApplicationProgramObject::groupSenderAllowed(uint16_t source)
{
    if (!_senderLimited)
        return true;
    updateOperationMode();
    return !_senderLimited || source == _senderLimit;
}

// Figure 13 p.88 and Figure 15 p.89: return code, ServiceID, Operation Mode, Time Left (FFh = no time-out).
// now: one reading of the clock for the write, the time-out and the rest, so the rest stays within 0 to 30 s.
void ApplicationProgramObject::operationModeResult(uint8_t returnCode, uint8_t serviceId, uint32_t now, uint8_t* resultData,
                                                   uint8_t& resultLength)
{
    updateOperationMode(now);
    uint8_t timeLeft = 0xFF;
    // Whole seconds left, rounded down: never more than remains.
    if (_diagnosticMode)
        timeLeft = (uint8_t)((kDiagnosticModeMs - (now - _diagnosticSince)) / 1000);
    resultData[0] = returnCode;
    resultData[1] = serviceId;
    resultData[2] = _diagnosticMode ? 1 : 0;
    resultData[3] = timeLeft;
    resultLength = 4;
}

// 4.4.1.2.1 p.87: reserved 00h, WriteServiceID 00h, mode 0 (Normal) or 1 (Diagnostic). 4.4.1.3 p.89: every error is
// E_OM_ERROR A0h with the ServiceID of the request; without one 00h is echoed.
void ApplicationProgramObject::operationModeCommand(ApplicationProgramObject* io, uint8_t* data, uint8_t length, uint8_t* resultData,
                                                    uint8_t& resultLength)
{
    const uint32_t now = millis();
    const uint8_t serviceId = length >= 2 ? data[1] : 0x00;
    const bool running = io->loadState() == LS_LOADED && !io->_applicationStopped;
    if (length != 3 || data[0] != 0x00 || serviceId != 0x00 || data[2] > 1 || !running)
    {
        io->operationModeResult(0xA0, serviceId, now, resultData, resultLength);
        return;
    }
    io->operationMode(data[2] == 1, now);
    io->operationModeResult(0x20, serviceId, now, resultData, resultLength);
}

// 4.4.1.2.2 p.88: reserved 00h, ReadServiceID 00h, no ServiceInfo.
void ApplicationProgramObject::operationModeState(ApplicationProgramObject* io, uint8_t* data, uint8_t length, uint8_t* resultData,
                                                  uint8_t& resultLength)
{
    const uint8_t serviceId = length >= 2 ? data[1] : 0x00;
    const bool valid = length == 2 && data[0] == 0x00 && serviceId == 0x00;
    io->operationModeResult(valid ? 0x20 : 0xA0, serviceId, millis(), resultData, resultLength);
}
#endif
