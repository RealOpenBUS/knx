/**
 * @copyright   Copyright (c) 2018-2024, nanosonde, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "bau_systemB.h"
#include "knx_random.h"
#include "bits.h"
#include <string.h>
#include <stdio.h>

#ifdef KNX_LOG_REFUSED_WRITES
/** @brief Diagnostic line for a refused write: service, address or object / property (pid < 0: none), label=value, return code
 *         (code < 0: the service has none); never data. */
static void logRefused(const char* what, uint32_t a, int32_t pid, const char* label, uint32_t value, int16_t code)
{
    print("Write refused: ");
    print(what);
    print(" 0x");
    print((unsigned long)a, HEX);
    if (pid >= 0)
    {
        print(" / 0x");
        print((unsigned long)pid, HEX);
    }
    print(" ");
    print(label);
    print("=");
    if (code < 0)
    {
        println((unsigned long)value);
        return;
    }
    print((unsigned long)value);
    print(" code 0x");
    println((unsigned int)code, HEX);
}
    #define LOG_REFUSED(what, address, count, code) logRefused(what, address, -1, "count", count, code)
    #define LOG_REFUSED_PROP(what, object, pid, start, code) logRefused(what, object, (int32_t)(pid), "start", start, code)
#else
    #define LOG_REFUSED(what, address, count, code) do {} while (0)
    #define LOG_REFUSED_PROP(what, object, pid, start, code) do {} while (0)
#endif

enum NmReadSerialNumberType
{
    NM_Read_SerialNumber_By_ProgrammingMode = 0x01,
    NM_Read_SerialNumber_By_ExFactoryState = 0x02,
    NM_Read_SerialNumber_By_PowerReset = 0x03,
    NM_Read_SerialNumber_By_ManufacturerSpecific = 0xFE,
};

static constexpr auto kFunctionPropertyResultBufferMaxSize = 0xFF;
// What the response frames can actually carry. CemiFrame::buffer holds indices 0..263 and apdu.data()
// is buffer+10, so the plain response writes from buffer+13 (<= 251 octets) and the extended one from
// buffer+16 (<= 248). Telling a callee it may write 0xFF let it overrun the frame it is built into.
static constexpr uint8_t kFunctionPropertyResultMax = 251;

// Index 0 addresses the element count, not an array element: DataProperty::write() tests data[0] and
// data[1] there and clears the property on two zero octets. 03_03_07 3.4.4.1 p.64 defines index 0 for the
// READ only; the write is the de-facto counterpart this stack implements. Two octets are needed whatever
// ElementSize reports, and on TP the frame buffer ends right behind the declared payload.
// `length` is uint32_t: the cEMI feeder passes a uint16_t-derived size, which a uint8_t would truncate.
static inline bool propertyPayloadFits(const Property* prop, uint16_t startIndex, uint8_t count, uint32_t length)
{
    if (startIndex == 0)
        return length >= 2;

    return (uint32_t)count * prop->ElementSize() <= length;
}

static constexpr uint8_t kFunctionPropertyResultMaxExt = 248;

/**
 * @brief Octets of a plain answer limit left when the S-AL secures the answer: L + 13 (03_03_07 Figure 104 p.149).
 * Function property clamps after the callee stay plain: a secured result above the grant is refused by the S-AL, not cut.
 */
#ifdef USE_DATASECURE
__attribute__((noinline)) static uint8_t secureFit(uint8_t plain, const SecurityControl& secCtrl)
{
    return secCtrl.dataSecurity != DataSecurity::None ? plain - 13 : plain;
}
#else
static inline uint8_t secureFit(uint8_t plain, const SecurityControl&) { return plain; }
#endif
// 03_05_02 3.7.3 p.89: the client takes this as the TIME-OUT after which contact counts as failed, so
// too small declares a booting device dead. Measured after a master reset: TP 3.5 s, IP 8.0 to 9.8 s.
#ifdef USE_IP
static constexpr auto kRestartProcessTime = 20;
#else
static constexpr auto kRestartProcessTime = 10;
#endif
// Time the queued A_Restart_Response gets before the device resets: one TP1 frame with three repetitions and
// the partner's T_ACK take well under this, and it stays inside the announced process time.
static constexpr uint32_t kSelfResetDelayMs = 1000;

BauSystemB::BauSystemB(Platform& platform): _memory(platform, _deviceObj),
     _appProgram(_memory),
    _platform(platform)
{
    _memory.addSaveRestore(&_appProgram);
#ifdef KNX_CRYPTO_AVAILABLE
    KnxRandom::platform(&platform);
#endif
}

void BauSystemB::readMemory()
{
#if defined(USE_DATASECURE) || defined(KNX_IP_SECURE)
    _nvmErased = nvmBlank();
#endif
    _memory.readMemory();
}

#if defined(USE_DATASECURE) || defined(KNX_IP_SECURE)
bool BauSystemB::nvmBlank()
{
    // with KNX_FLASH_CALLBACK the mapped flash itself: a write that did not reach the flash counts as not written
    const uint8_t* nvm = _platform.getNonVolatileMemoryStart();
    const size_t size = nvm != nullptr ? _platform.getNonVolatileMemorySize() : 0;
    bool blank = size > 0;
    for (size_t i = 0; i < size && blank; i++)
        blank = nvm[i] == 0xFF;
    return blank;
}

void BauSystemB::factoryResetIfErased()
{
    if (!_nvmErased)
        return;
    resetAndWrite(0x02);
    // no knx image written (writeMemory() refused it, or the flash write failed): a restart would reset again on every start
    if (nvmBlank())
    {
        println("NVM still erased after the factory reset -- no restart");
        return;
    }
#ifdef KNX_TCP
    beforePlatformRestart();
#endif
    _platform.restart();
}
#endif

void BauSystemB::writeMemory()
{
    _memory.writeMemory();
}

#ifdef KNX_ACCESS_POLICY
uint8_t BauSystemB::refusedFunctionData(InterfaceObject* obj, uint16_t propertyId, const uint8_t* data, uint8_t length, uint8_t* result)
{
    result[0] = ReturnCodes::AccessDenied;
    // PID 51 and 55 of the Security Interface Object and PID 94 of the KNXnet/IP Parameter Object repeat the ServiceID
    // (03_05_01 6.3.5.3 p.329, 6.3.9.3.3 p.341; 03_08_09 2.3.1.5.6 p.43; 08_TSSJ 3.8.8.3 p.113, 3.8.12.1 p.134)
    uint16_t type = 0;
    if (obj == nullptr || length < 2 || obj->property(PID_OBJECT_TYPE) == nullptr || obj->property(PID_OBJECT_TYPE)->read(type) != 1)
        return 1;
    bool echo = type == OT_SECURITY && (propertyId == PID_SECURITY_MODE || propertyId == PID_SECURITY_FAILURES_LOG);
#ifdef KNX_IP_SECURE
    echo = echo || (type == OT_IP_PARAMETER && propertyId == PID_SECURED_SERVICE_FAMILIES);
#endif
    if (!echo)
        return 1;
    result[1] = data[1];
    return 2;
}
#endif

#ifdef USE_DATASECURE
bool BauSystemB::downloadPending()
{
    for (uint8_t i = 0; i < _interfaceObjectCount; i++)
    {
        Property* prop = _interfaceObjects[i]->property(PID_LOAD_STATE_CONTROL);
        uint8_t state = LS_UNLOADED;
        if (prop != nullptr && prop->read(1, 1, &state) == 1 && state == LS_LOADING)
            return true;
    }
    return false;
}

void BauSystemB::loopSecurityModeSave()
{
    SecurityInterfaceObject* sio = static_cast<SecurityInterfaceObject*>(getInterfaceObject(OT_SECURITY, 0));
    const uint32_t now = millis();
    if (sio == nullptr || !sio->securityModeSaveDue(now))
        return;
    // a pending master reset writes the memory itself; a download in progress is stored by its own end
    if (_selfResetPending || downloadPending())
        return;
    sio->securityModeSaving(now);
    _memory.writeMemory();
}
#endif


Platform& BauSystemB::platform()
{
    return _platform;
}

ApplicationProgramObject& BauSystemB::parameters()
{
    return _appProgram;
}

DeviceObject& BauSystemB::deviceObject()
{
    return _deviceObj;
}

#ifdef KNX_ACCESS_POLICY
bool BauSystemB::securityModeEnabled()
{
    return false;
}

bool BauSystemB::accessPermitted(const AccessPolicy& policy, const SecurityControl& secCtrl, AccessType type, bool count)
{
    if (isPermitted(policy, securityModeEnabled(), secCtrl, type))
        return true;
    println("access denied by the access policy");
#ifdef USE_DATASECURE
    if (count)
        securityAccessFailure();
#else
    (void)count;
#endif
    return false;
}

bool BauSystemB::propertyAccessPermitted(InterfaceObject* obj, uint8_t propertyId, AccessType type, const SecurityControl& secCtrl, bool count)
{
    if (obj == nullptr || obj->property((PropertyID)propertyId) == nullptr)
        return true;
    return accessPermitted(obj->accessPolicy((PropertyID)propertyId), secCtrl, type, count);
}

bool BauSystemB::descriptionPermitted(InterfaceObject* obj, uint8_t propertyId, const SecurityControl& secCtrl)
{
    // read or write permission (AN193 2.2.4.4 p.7); one refusal counted, not one per access type
    if (propertyAccessPermitted(obj, propertyId, AccessType::Read, secCtrl, false) ||
        propertyAccessPermitted(obj, propertyId, AccessType::Write, secCtrl, false))
        return true;
#ifdef USE_DATASECURE
    securityAccessFailure();
#endif
    return false;
}

#ifdef USE_DATASECURE
void BauSystemB::securityAccessFailure()
{
}
#endif

bool BauSystemB::propertyAccessPermitted(ObjectType objectType, uint8_t objectInstance, uint8_t propertyId, AccessType type,
                                         const SecurityControl& secCtrl)
{
    return propertyAccessPermitted(getInterfaceObject(objectType, objectInstance), propertyId, type, secCtrl);
}

/**
 * @brief A_PropertyDescription_Read only with read or write permission (AN193 2.2.4.4 p.7); else the fields of 2.2.1 p.3
 *        are 0 and the index is the requested one (TSSJ 3.8.8.5 p.115), not the position of the property.
 */
static void descriptionAccess(bool permitted, uint8_t requestedIndex, uint8_t& index, bool& writeEnable, uint8_t& type,
                              uint16_t& numberOfElements, uint8_t& access)
{
    if (permitted)
        return;
    index = requestedIndex;
    writeEnable = false;
    type = 0;
    numberOfElements = 0;
    access = 0;
}
#endif

uint8_t BauSystemB::checkmasterResetValidity(EraseCode eraseCode, uint8_t channel)
{
    static constexpr uint8_t successCode = 0x00;
    static constexpr uint8_t invalidEraseCode = 0x02;      // unsupported erase code
    static constexpr uint8_t invalidChannelNumber = 0x03;  // 03_05_02 p.84

    // The erase code is validated FIRST: 03_05_02 Table 4 p.83 gives a reserved erase code the note
    // "Channel Number: not defined" and answers 02h, so the channel (03h) is only meaningful once the
    // code is known. The other order would answer 03h for a reserved code carrying a non-zero channel.
    switch (eraseCode)
    {
        // The standard erase codes are supported; the reset itself runs per object in doMasterReset().
        case EraseCode::ConfirmedRestart:
#if !defined(USE_DATASECURE) && !defined(KNX_IP_SECURE)
        // 06 Profiles 9.1.2.5.1 p.114: 03h ResetIA and 04h ResetAP are not allowed (X) with KNX Data or KNXnet/IP Security
        case EraseCode::ResetAP:
        case EraseCode::ResetIA:
#endif
        case EraseCode::ResetLinks:
        case EraseCode::ResetParam:
        case EraseCode::FactoryReset:
        case EraseCode::FactoryResetWithoutIA:
            break;
        default:
        {
            print("Unhandled erase code: ");
            println(eraseCode, HEX);
            return invalidEraseCode;
        }
    }

    // 03_05_02 p.84: 03h when a channel other than 00h is requested but the server has none. Every
    // masterReset() implementation here discards the channel, so this stack has no channels.
    if (channel != 0)
        return invalidChannelNumber;

    return successCode;
}

void BauSystemB::deviceDescriptorReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t descriptorType)
{
#ifdef KNX_ACCESS_POLICY
    // AN193 2.2.4.5 p.7-8: 3FF/0CC; without permission type 0 is answered FFFFh, any other type 3Fh without data
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Read))
    {
        uint8_t denied[2] = {0xFF, 0xFF};
        applicationLayer().deviceDescriptorReadResponse(AckRequested, priority, hopType, asap, secCtrl, descriptorType == 0 ? 0 : 0x3f, denied);
        return;
    }
#endif
    if (descriptorType != 0)
        descriptorType = 0x3f;
    
    uint8_t data[2];
    pushWord(_deviceObj.maskVersion(), data);
    applicationLayer().deviceDescriptorReadResponse(AckRequested, priority, hopType, asap, secCtrl, descriptorType, data);
}
#ifdef KNX_IS_ROUTER
void BauSystemB::memoryRouterWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                                             uint16_t memoryAddress, uint8_t *data)
{
#ifdef KNX_ACCESS_POLICY
    // memory areas 3FF/0CC (AN193 p.10-13): a refused write stores nothing, verify mode answers 0 octets
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Write))
    {
        LOG_REFUSED("MemoryWrite policy", memoryAddress, number, ReturnCodes::AccessDenied);
        if (_deviceObj.verifyMode())
            memoryRouterReadIndication(priority, hopType, asap, secCtrl, 0, memoryAddress, nullptr);
        return;
    }
#endif
    print("Writing memory at: ");
    print(memoryAddress, HEX);
    print(" length: ");
    print(number);
    print(" data: ");
    printHex("=>", data, number);
    const bool stored = _memory.toAbsoluteChecked(memoryAddress, number) != nullptr;
    if (!stored)
        LOG_REFUSED("MemoryWrite outside NVM", memoryAddress, number, ReturnCodes::AddressVoid);
    _memory.writeMemory(memoryAddress, number, data);
    if (_deviceObj.verifyMode())
    {
        print("Sending Read indication");
        memoryRouterReadIndication(priority, hopType, asap, secCtrl, stored ? number : 0, memoryAddress, stored ? data : nullptr);
    }
}

void BauSystemB::memoryRouterReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                                            uint16_t memoryAddress, uint8_t *data)
{
    applicationLayer().memoryRouterReadResponse(AckRequested, priority, hopType, asap, secCtrl, number, memoryAddress, data);
}

void BauSystemB::memoryRoutingTableReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint16_t memoryAddress, uint8_t *data)
{
    applicationLayer().memoryRoutingTableReadResponse(AckRequested, priority, hopType, asap, secCtrl, number, memoryAddress, data);
}
uint8_t* BauSystemB::routerMemoryData(const SecurityControl &secCtrl, uint8_t& number, uint16_t memoryAddress)
{
    uint8_t* p = nullptr;
#ifdef KNX_ACCESS_POLICY
    if (accessPermitted(Policy::Default, secCtrl, AccessType::Read))
#endif
    {
        _memory.flushBeforeRead();
        // number above Maximum APDU Length - 4, memory not readable: number 0, no data (03_03_07 3.6.2 p.134, 3.6.4 p.137)
        if (number <= secureFit(MAX_APDU_OCTET_COUNT - 4, secCtrl))
            p = _memory.toAbsoluteChecked(memoryAddress, number);
    }
    if (p == nullptr)
        number = 0;
    return p;
}

void BauSystemB::memoryRoutingTableReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint16_t memoryAddress)
{
    uint8_t* p = routerMemoryData(secCtrl, number, memoryAddress);
    memoryRoutingTableReadIndication(priority, hopType, asap, secCtrl, number, memoryAddress, p);
}

void BauSystemB::memoryRouterReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint16_t memoryAddress)
{
    uint8_t* p = routerMemoryData(secCtrl, number, memoryAddress);
    memoryRouterReadIndication(priority, hopType, asap, secCtrl, number, memoryAddress, p);
}

void BauSystemB::memoryRoutingTableWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint16_t memoryAddress, uint8_t *data)
{
#ifdef KNX_ACCESS_POLICY
    // memory areas 3FF/0CC (AN193 p.10-13): a refused write stores nothing, verify mode answers 0 octets
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Write))
    {
        if (_deviceObj.verifyMode())
            memoryRoutingTableReadIndication(priority, hopType, asap, secCtrl, 0, memoryAddress, nullptr);
        return;
    }
#endif
    print("Writing memory at: ");
    print(memoryAddress, HEX);
    print(" length: ");
    print(number);
    print(" data: ");
    printHex("=>", data, number);
    const bool stored = _memory.toAbsoluteChecked(memoryAddress, number) != nullptr;
    _memory.writeMemory(memoryAddress, number, data);
    // Verify mode answers with the stored data, as memoryWriteIndication() does.
    if (_deviceObj.verifyMode())
        memoryRoutingTableReadIndication(priority, hopType, asap, secCtrl, stored ? number : 0, memoryAddress, stored ? data : nullptr);
}
#endif

void BauSystemB::memoryWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
    uint16_t memoryAddress, uint8_t * data)
{
#ifdef KNX_ACCESS_POLICY
    // memory areas 3FF/0CC (AN193 p.10-13): a refused write stores nothing, verify mode answers 0 octets
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Write))
    {
        LOG_REFUSED("MemoryWrite policy", memoryAddress, number, ReturnCodes::AccessDenied);
        if (_deviceObj.verifyMode())
            memoryReadIndication(priority, hopType, asap, secCtrl, 0, memoryAddress, nullptr);
        return;
    }
#endif
    // Verify mode answers with the accepted data, not a read-back: on flash the block is still in the sector
    // buffer and the flash mapping holds the old content. writeMemory() drops a write outside the NVM: no data.
    const bool stored = _memory.toAbsoluteChecked(memoryAddress, number) != nullptr;
    if (!stored)
        LOG_REFUSED("MemoryWrite outside NVM", memoryAddress, number, ReturnCodes::AddressVoid);
    _memory.writeMemory(memoryAddress, number, data);
    if (_deviceObj.verifyMode())
        memoryReadIndication(priority, hopType, asap, secCtrl, stored ? number : 0, memoryAddress, stored ? data : nullptr);
}

void BauSystemB::memoryReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
    uint16_t memoryAddress, uint8_t * data)
{
    applicationLayer().memoryReadResponse(AckRequested, priority, hopType, asap, secCtrl, number, memoryAddress, data);
}

void BauSystemB::memoryReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
    uint16_t memoryAddress)
{
#ifdef KNX_ACCESS_POLICY
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Read))
    {
        applicationLayer().memoryReadResponse(AckRequested, priority, hopType, asap, secCtrl, 0, memoryAddress, nullptr);
        return;
    }
#endif
    _memory.flushBeforeRead();
    uint8_t* p = _memory.toAbsoluteChecked(memoryAddress, number);
    if (p == nullptr) number = 0; // OOB read guard: keep the response within NVM
    applicationLayer().memoryReadResponse(AckRequested, priority, hopType, asap, secCtrl, number, memoryAddress, p);
}

void BauSystemB::memoryExtWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint32_t memoryAddress, uint8_t * data)
{
#ifdef KNX_ACCESS_POLICY
    // E_ACCESS_DENIED (03_03_07 p.100)
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Write))
    {
        LOG_REFUSED("MemoryExtWrite policy", memoryAddress, number, ReturnCodes::AccessDenied);
        applicationLayer().memoryExtWriteResponse(AckRequested, priority, hopType, asap, secCtrl, ReturnCodes::AccessDenied, 0, memoryAddress, nullptr);
        return;
    }
#endif
    // Bound the range first; a rejected write is answered AddressVoid with zero elements.
    uint8_t* p = _memory.toAbsoluteChecked(memoryAddress, number);
    if (p == nullptr)
    {
#ifdef KNX_NVM_RECORDS_LOCKED
        if (_memory.holdsKeys(memoryAddress, number))
        {
            // E_ACCESS_DENIED: KNX Security (03_03_07 p.100)
            LOG_REFUSED("MemoryExtWrite key area", memoryAddress, number, ReturnCodes::AccessDenied);
            applicationLayer().memoryExtWriteResponse(AckRequested, priority, hopType, asap, secCtrl, ReturnCodes::AccessDenied, 0, memoryAddress, nullptr);
            return;
        }
#endif
        LOG_REFUSED("MemoryExtWrite outside NVM", memoryAddress, number, ReturnCodes::AddressVoid);
        applicationLayer().memoryExtWriteResponse(AckRequested, priority, hopType, asap, secCtrl, ReturnCodes::AddressVoid, 0, memoryAddress, nullptr);
        return;
    }

    _memory.writeMemory(memoryAddress, number, data);
    applicationLayer().memoryExtWriteResponse(AckRequested, priority, hopType, asap, secCtrl, ReturnCodes::Success, number, memoryAddress, p);
}

void BauSystemB::memoryExtReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint32_t memoryAddress)
{
#ifdef KNX_ACCESS_POLICY
    // E_ACCESS_DENIED without data (03_03_07 p.105)
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Read))
    {
        applicationLayer().memoryExtReadResponse(AckRequested, priority, hopType, asap, secCtrl, ReturnCodes::AccessDenied, 0, memoryAddress, nullptr);
        return;
    }
#endif
    // The response carries the data at APDU offset 5, so 5 + number has to fit MAX_APDU_OCTET_COUNT. The
    // builder clamps for memory safety, which answered a short read as Success; F4h says it does not fit.
    if (number > secureFit(MAX_APDU_OCTET_COUNT - 5, secCtrl))
    {
        applicationLayer().memoryExtReadResponse(AckRequested, priority, hopType, asap, secCtrl,
                                                 ReturnCodes::ExceedsMaxApduLength, 0, memoryAddress, nullptr);
        return;
    }

    _memory.flushBeforeRead();
    uint8_t* p = _memory.toAbsoluteChecked(memoryAddress, number);
    ReturnCodes code = (p != nullptr) ? ReturnCodes::Success : ReturnCodes::AddressVoid; // OOB read -> AddressVoid, no data
#ifdef KNX_NVM_RECORDS_LOCKED
    if (p == nullptr && _memory.holdsKeys(memoryAddress, number))
        code = ReturnCodes::AccessDenied; // E_ACCESS_DENIED without data (03_03_07 p.100; TSSJ 5.2.3 p.237)
#endif
    if (p == nullptr) number = 0;
    applicationLayer().memoryExtReadResponse(AckRequested, priority, hopType, asap, secCtrl, code, number, memoryAddress, p);
}

void BauSystemB::doMasterReset(EraseCode eraseCode, uint8_t channel)
{
    _deviceObj.masterReset(eraseCode, channel);
    _appProgram.masterReset(eraseCode, channel);
}

void BauSystemB::restartRequestIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, RestartType restartType, EraseCode eraseCode, uint8_t channel)
{
#ifdef KNX_ACCESS_POLICY
    // 03_04_01 Table 8 p.43. Refused: a master reset is answered 01h Access Denied, checked before the erase code
    // (03_05_02 p.88 (2)); a basic restart has no response and is ignored.
    if (!accessPermitted(restartPolicy(restartType, (uint8_t)eraseCode), secCtrl, AccessType::Write))
    {
        if (restartType == RestartType::MasterReset)
            applicationLayer().restartResponse(AckRequested, priority, hopType, secCtrl, 0x01, 0, asap);
        return;
    }
#endif
    if (restartType == RestartType::BasicRestart)
    {
        println("Basic restart requested");
#ifdef USE_DATASECURE
        beforeSecureRestart(_selfResetPending ? _selfResetErase : Void);
#endif
        if (_beforeRestart != 0)
            _beforeRestart();
        // A master reset still waiting for its response to leave was already confirmed with 00h: carry it out.
        if (_selfResetPending)
        {
            _selfResetPending = false;
            doMasterReset(_selfResetErase, _selfResetChannel);
        }
    }
    else if (restartType == RestartType::MasterReset)
    {
        uint8_t errorCode = checkmasterResetValidity(eraseCode, channel);
        // We send the restart response now before actually applying the reset values
        applicationLayer().restartResponse(AckRequested, priority, hopType, secCtrl, errorCode, (errorCode == 0) ? kRestartProcessTime : 0, asap);

        // 03_05_02 Table 4 p.83: for an unsupported erase code the server shall neither execute a Basic
        // Restart nor any Master Reset.
        if (errorCode != 0)
            return;

        // Resetting and restarting here dropped the response still queued for the medium. The reset runs from
        // nextRestartState() once the response had time to go out; until then the device state is unchanged,
        // so the response also leaves with the address it was requested on.
        _selfResetErase = eraseCode;
        _selfResetChannel = channel;
        _selfResetAt = millis();
        _selfResetPending = true;
        return;
    }
    else
    {
        // Cannot happen as restartType is just one bit
        println("Unhandled restart type.");
        _platform.fatalError();
    }

    // Flush the EEPROM before resetting
    writeMemoryAfterReset();
#ifdef KNX_TCP
    beforePlatformRestart();
#endif
    _platform.restart();
}

void BauSystemB::remoteResetIndication(uint8_t command)
{
    resetAndWrite(command);
#ifdef KNX_TCP
    beforePlatformRestart();
#endif
    _platform.restart();
}

void BauSystemB::resetAndWrite(uint8_t command)
{
#ifdef USE_DATASECURE
    beforeSecureRestart(command == 0x02 ? FactoryReset : Void);
#endif
    if (_beforeRestart != 0)
        _beforeRestart();
    // 02h: "reset to factory default settings and then restarted" (03_08_07 4.7 p.10)
    if (command == 0x02)
        doMasterReset(EraseCode::FactoryReset, 0);
    writeMemoryAfterReset(); // also a remote configuration whose save is still due (IpDataLinkLayer::remoteSave())
}

#ifdef USE_DATASECURE
void BauSystemB::writeMemoryAfterReset()
{
    _memory.writeMemory();
    afterSecureReset();
}
#endif

void BauSystemB::remoteConfigurationWritten()
{
    // at once; IpDataLinkLayer::remoteSave() limits it to one write per 5 s
    _memory.writeMemory();
}

void BauSystemB::authorizeIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint32_t key)
{
    applicationLayer().authorizeResponse(AckRequested, priority, hopType, asap, secCtrl, 0);
}

// No key table: every level is answered 00, nothing is stored (08_03_07 2.12.1-2.12.4 p.71-74, alternative for
// devices always at level 0). With Security Mode a refusal at service level is ignored (AN193 2.2.3; 03_04_01 p.38).
void BauSystemB::keyWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t level, uint32_t key)
{
#ifdef KNX_ACCESS_POLICY
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Write))
        return;
#endif
    applicationLayer().keyWriteResponse(AckRequested, priority, hopType, asap, secCtrl, 0);
}

// 03_03_07 3.5.6.5 p.125: manufacturer id (low octet of PID_MANUFACTURER_ID), then octets 2-3 of PID_PROG_VERSION.
void BauSystemB::userManufacturerInfoIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl)
{
#ifdef KNX_ACCESS_POLICY
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Read))
        return;
#endif
    uint8_t version[5] = {};
    _appProgram.property(PID_PROG_VERSION)->read(version); // 00 00 until a program is loaded
    version[1] = (uint8_t)_deviceObj.manufacturerId();
    applicationLayer().userManufacturerInfoReadResponse(AckRequested, priority, hopType, asap, secCtrl, version + 1);
}

void BauSystemB::userMemoryReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint32_t memoryAddress)
{
#ifdef KNX_ACCESS_POLICY
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Read))
    {
        applicationLayer().userMemoryReadResponse(AckRequested, priority, hopType, asap, secCtrl, 0, memoryAddress, nullptr);
        return;
    }
#endif
    _memory.flushBeforeRead();
    uint8_t* p = _memory.toAbsoluteChecked(memoryAddress, number);
    if (p == nullptr) number = 0; // OOB read guard: keep the response within NVM
    applicationLayer().userMemoryReadResponse(AckRequested, priority, hopType, asap, secCtrl, number, memoryAddress, p);
}

void BauSystemB::userMemoryWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number, uint32_t memoryAddress, uint8_t* data)
{
#ifdef KNX_ACCESS_POLICY
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Write))
    {
        if (_deviceObj.verifyMode())
            applicationLayer().userMemoryReadResponse(AckRequested, priority, hopType, asap, secCtrl, 0, memoryAddress, nullptr);
        return;
    }
#endif
    // Verify mode answers with the stored data, as memoryWriteIndication() does.
    const bool stored = _memory.toAbsoluteChecked(memoryAddress, number) != nullptr;
    _memory.writeMemory(memoryAddress, number, data);

    if (_deviceObj.verifyMode())
        applicationLayer().userMemoryReadResponse(AckRequested, priority, hopType, asap, secCtrl, stored ? number : 0, memoryAddress, stored ? data : nullptr);
}

void BauSystemB::propertyDescriptionReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t objectIndex,
    uint8_t propertyId, uint8_t propertyIndex)
{
    uint8_t pid = propertyId;
    bool writeEnable = false;
    uint8_t type = 0;
    uint16_t numberOfElements = 0;
    uint8_t access = 0;
    InterfaceObject* obj = getInterfaceObject(objectIndex);
#ifdef KNX_ACCESS_POLICY
    const uint8_t requestedIndex = propertyIndex;
#endif
    if (obj)
        obj->readPropertyDescription(pid, propertyIndex, writeEnable, type, numberOfElements, access);
#ifdef KNX_ACCESS_POLICY
    // checked on the PID resolved above, so a read by index is covered as well
    descriptionAccess(descriptionPermitted(obj, pid, secCtrl), requestedIndex, propertyIndex, writeEnable, type, numberOfElements, access);
#endif

    applicationLayer().propertyDescriptionReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectIndex, pid, propertyIndex,
        writeEnable, type, numberOfElements, access);
}

void BauSystemB::propertyExtDescriptionReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
    uint16_t objectType, uint16_t objectInstance, uint16_t propertyId, uint8_t descriptionType, uint16_t propertyIndex)
{
    // 03_03_07 3.4.3.2 p.59: another Property Description Type than zero is answered with type zero; a property that does not
    // exist, also an id or index beyond 8 bits, is answered with all description fields zero.
    descriptionType = 0;
    const bool beyond = propertyId > 0xFF || (propertyId == 0 && propertyIndex > 0xFF);
    uint8_t pid = propertyId;
    uint8_t pidx = propertyIndex;
    bool writeEnable = false;
    uint8_t type = 0;
    uint16_t numberOfElements = 0;
    uint8_t access = 0;
    InterfaceObject* obj = beyond ? nullptr : getInterfaceObject((ObjectType)objectType, objectInstance);
    if (obj)
        obj->readPropertyDescription(pid, pidx, writeEnable, type, numberOfElements, access);
#ifdef KNX_ACCESS_POLICY
    descriptionAccess(descriptionPermitted(obj, pid, secCtrl), (uint8_t)propertyIndex, pidx, writeEnable, type, numberOfElements, access);
#endif

    // Return the RESOLVED pid/index (readPropertyDescription resolves them in place, like the non-ext handler):
    // echoing the client's propertyId/propertyIndex made by-index reads report pid=0 -> ETS could not enumerate PIDs.
    applicationLayer().propertyExtDescriptionReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance,
        beyond ? propertyId : pid, beyond ? propertyIndex : pidx, descriptionType, writeEnable, type, numberOfElements, access);
}

void BauSystemB::propertyValueWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t objectIndex,
    uint8_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data, uint8_t length)
{
    bool written = false;
    InterfaceObject* obj = getInterfaceObject(objectIndex);
#ifdef KNX_ACCESS_POLICY
    // without write permission answered as any problem below: nr_of_elem 0 (03_04_01 6.2.2.1.4 EXAMPLE 7 p.38)
    if (!propertyAccessPermitted(obj, propertyId, AccessType::Write, secCtrl))
        obj = nullptr;
#endif
    if(obj)
    {
        // Memory-safety guard (see propertyValueExtWriteIndication): numberOfElements is attacker-controlled and
        // DataProperty::write() memcpy()s numberOfElements*ElementSize() from `data`; never read past the payload.
        Property* prop = obj->property((PropertyID)propertyId);
        // Enforce the write-enable flag reported in A_PropertyDescription_Response. Not inside
        // InterfaceObject::writeProperty: two BAUs initialise read-only PID_COMM_MODES_SUPPORTED through it.
        // 08_03_07 2.14.14 p.88-89: another length than writeLength() leaves the value unchanged and is answered
        // with nr_of_elem 0; PDT_CONTROL takes 10 octets, so LE_ADDITIONAL_LOAD_CONTROLS has its 8 octets.
        if (prop == nullptr || (prop->WriteEnable() && prop->writeLength(startIndex, numberOfElements) == length))
        {
            // `numberOfElements` is an in/out parameter: writeProperty() sets it to what the property
            // actually accepted (0 on refusal), so this reports a refusal the property itself made -- not
            // merely that the call was attempted.
            obj->writeProperty((PropertyID)propertyId, startIndex, data, numberOfElements);
            written = (numberOfElements != 0);
        }
    }
    // 03_03_07 3.4.4.2 p.66: on a problem, missing access rights included, nr_of_elem shall be zero with
    // no data. Answered directly: the read path answers index 0 with the element count, count 1.
    bool readBack = written;
#ifdef KNX_ACCESS_POLICY
    // a write-only property (008/008) is answered as a refused read back (AN193 2.2.2 NOTE 1 p.3); the permitted write is
    // no access failure (03_05_01 6.3.9.3.2 p.341, 6.3.10.5 p.344)
    readBack = written && propertyAccessPermitted(obj, propertyId, AccessType::Read, secCtrl, false);
#endif
    if (!readBack)
    {
        if (!written)
            LOG_REFUSED_PROP("PropertyWrite obj/pid", objectIndex, propertyId, startIndex, -1); // A_PropertyValue_Write has no return code
        applicationLayer().propertyValueReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectIndex, propertyId, 0,
                                                     startIndex, nullptr, 0);
        return;
    }
    propertyValueReadIndication(priority, hopType, asap, secCtrl, objectIndex, propertyId, numberOfElements, startIndex);
}

// The extended services address a property with 12 bits; every property here has an 8 bit id, so one beyond 8 bits is not present
// (03_03_07 3.4.5.1 p.68, 3.4.8.3 p.93). No object is handed out for it: the id never reaches PropertyID, whose values are 8 bits.
InterfaceObject* BauSystemB::extObject(ObjectType objectType, uint16_t objectInstance, uint16_t propertyId)
{
    return propertyId > 0xFF ? nullptr : getInterfaceObject(objectType, objectInstance);
}

void BauSystemB::propertyValueExtWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, ObjectType objectType, uint16_t objectInstance,
    uint16_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data, uint8_t length, bool confirmed)
{
    uint8_t returnCode = ReturnCodes::Success;

    InterfaceObject* obj = extObject(objectType, objectInstance, propertyId);
#ifdef KNX_ACCESS_POLICY
    if (!propertyAccessPermitted(obj, propertyId, AccessType::Write, secCtrl))
    {
        if (confirmed)
            applicationLayer().propertyValueExtWriteConResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId,
                                                                numberOfElements, startIndex, ReturnCodes::AccessDenied);
        LOG_REFUSED_PROP("PropertyExtWrite policy type/pid", objectType, propertyId, startIndex, ReturnCodes::AccessDenied);
        return;
    }
#endif
    if(obj)
    {
        // Memory-safety: numberOfElements is attacker-controlled; DataProperty::write() clamps it only against
        // _maxElements and then memcpy()s numberOfElements*ElementSize() from `data`, over-reading the
        // `length`-octet payload (and persisting the stolen bytes into the property). Reject a write that
        // claims more element data than the payload carries.
        Property* prop = obj->property((PropertyID)propertyId);
        // see propertyValueWriteIndication: the LE_ADDITIONAL_LOAD_CONTROLS callback reads 8 octets (PDT_CONTROL
        // ElementSize reports 1 and does not bound it) -> reject a short/corrupt load-control write.
        bool loadCtrlShort = (propertyId == PID_LOAD_STATE_CONTROL && length >= 1
                              && data[0] == LE_ADDITIONAL_LOAD_CONTROLS && length < 8);
        if (prop == nullptr)
            returnCode = ReturnCodes::AddressVoid; // property not present (03_03_07 3.4.5.2 p.71, 3.4.5.5 p.78)
        else if (loadCtrlShort || !propertyPayloadFits(prop, startIndex, numberOfElements, length))
            returnCode = ReturnCodes::DataOverflow;
        else if (prop != nullptr && !prop->WriteEnable())  // see propertyValueWriteIndication
            returnCode = ReturnCodes::AccessReadOnly;
        else
        {
            // writeProperty() reports what the property accepted in numberOfElements; without this the
            // response claimed Success for a write the property had refused (03_03_07 3.4.4.2 p.66).
            obj->writeProperty((PropertyID)propertyId, startIndex, data, numberOfElements);
            if (numberOfElements == 0)
                returnCode = ReturnCodes::GenericError;
        }
    }
    else
        returnCode = ReturnCodes::AddressVoid;

    if (returnCode != ReturnCodes::Success)
        LOG_REFUSED_PROP("PropertyExtWrite type/pid", objectType, propertyId, startIndex, returnCode);
    if (confirmed)
    {
        applicationLayer().propertyValueExtWriteConResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, numberOfElements, startIndex, returnCode);
    }
}

void BauSystemB::propertyValueReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t objectIndex,
    uint8_t propertyId, uint8_t numberOfElements, uint16_t startIndex)
{
    uint8_t size = 0;
    uint8_t elementCount = numberOfElements;
#ifdef LOG_KNX_PROP
    print("propertyValueReadIndication: ObjIdx ");
    print(objectIndex);
    print(" propId ");
    print(propertyId);
    print(" num ");
    print(numberOfElements);
    print(" start ");
    print(startIndex);
#endif

    InterfaceObject* obj = getInterfaceObject(objectIndex);
#ifdef KNX_ACCESS_POLICY
    // without read permission: nr_of_elem 0 and no data (03_04_01 6.2.2.1.4 EXAMPLE 7 p.38)
    if (!propertyAccessPermitted(obj, propertyId, AccessType::Read, secCtrl))
        obj = nullptr;
#endif
    if (obj)
    {
        uint8_t elementSize = obj->propertySize((PropertyID)propertyId);
        if (startIndex > 0)
        {
            // Clamp so elementSize*count fits the uint8 buffer: no truncation mismatch, no oversized stack VLA.
            uint16_t total = (uint16_t)elementSize * numberOfElements;
            if (total > secureFit(249, secCtrl))
            {
                // 03_03_07 3.4.4.1 p.63: if the data does not fit in a PDU, nr_of_elem shall be zero and the response
                // shall carry no data. The clamp still bounds the stack array below.
                elementCount = 0;
                total = 0;
            }
            size = (uint8_t)total;
        }
        else
            size = sizeof(uint16_t); // size of property array entry 0 which contains the current number of elements
    }
    else
        elementCount = 0;

    uint8_t data[size > 0 ? size : 1]; // a zero-length array is undefined
    if(obj)
        obj->readProperty((PropertyID)propertyId, startIndex, elementCount, data);

    if (elementCount == 0)
        size = 0;
    
    applicationLayer().propertyValueReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectIndex, propertyId, elementCount,
                                        startIndex, data, size);
    wipeOctets(data, sizeof(data)); // a key table read leaves no key on the stack
}

void BauSystemB::propertyValueExtReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, ObjectType objectType, uint16_t objectInstance,
    uint16_t propertyId, uint8_t numberOfElements, uint16_t startIndex)
{
    uint8_t size = 0;
    uint8_t elementCount = numberOfElements;
    InterfaceObject* obj = extObject(objectType, objectInstance, propertyId);
#ifdef KNX_ACCESS_POLICY
    // nr_of_elem 0 and the one octet error code E_ACCESS_DENIED (03_03_07 3.4.5.1 p.68)
    if (!propertyAccessPermitted(obj, propertyId, AccessType::Read, secCtrl))
    {
        uint8_t denied = ReturnCodes::AccessDenied;
        applicationLayer().propertyValueExtReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, 0,
                                                        startIndex, &denied, 1);
        return;
    }
#endif
    if (obj)
    {
        uint8_t elementSize = obj->propertySize((PropertyID)propertyId);
        if (startIndex > 0)
        {
            // 9 + data has to fit MAX_APDU_OCTET_COUNT: else nr_of_elem 0, start_index echoed and
            // E_LENGTH_EXCEEDS_MAX_APDU_LENGTH, no partial answer (03_03_07 3.4.5.1 p.68, 3.4.5.5 p.77)
            const uint16_t total = (uint16_t)elementSize * numberOfElements;
            if (total > secureFit(245, secCtrl))
            {
                uint8_t error = ReturnCodes::ExceedsMaxApduLength;
                applicationLayer().propertyValueExtReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, 0,
                                                                startIndex, &error, 1);
                return;
            }
            size = (uint8_t)total;
        }
        else
            size = sizeof(uint16_t); // size of propert array entry 0 which is the size
    }
    else
        elementCount = 0;

    uint8_t data[size > 0 ? size : 1]; // a zero-length array is undefined
    if(obj)
        obj->readProperty((PropertyID)propertyId, startIndex, elementCount, data);

    if (elementCount == 0)
    {
        // 03_03_07 3.4.5.1 p.68: nr_of_elem 0 and one error octet; E_ADDRESS_VOID: object or property not present, or the
        // index out of range (3.4.5.5 p.78)
        uint8_t error = ReturnCodes::AddressVoid;
        applicationLayer().propertyValueExtReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, 0,
                                                        startIndex, &error, 1);
        return;
    }

    applicationLayer().propertyValueExtReadResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, elementCount,
                                           startIndex, data, size);
    wipeOctets(data, sizeof(data)); // a key table read leaves no key on the stack
}

bool BauSystemB::functionPropertyLocal(bool isCommand, ObjectType objectType, uint8_t objectInstance, uint8_t propertyId,
                                       uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    InterfaceObject* obj = getInterfaceObject(objectType, objectInstance);

    if (obj == nullptr)
        return false;

    Property* prop = obj->property((PropertyID)propertyId);

    // property() returns nullptr for an unknown PID, and a non-function property has to be refused the
    // same way: 03_06_03 4.1.7.4.5 answers both without a return code.
    if (prop == nullptr || prop->Type() != PDT_FUNCTION)
        return false;

    if (isCommand)
        obj->command((PropertyID)propertyId, data, length, resultData, resultLength);
    else
        obj->state((PropertyID)propertyId, data, length, resultData, resultLength);

    return true;
}

void BauSystemB::functionPropertyCommandIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t objectIndex,
                                                   uint8_t propertyId, uint8_t* data, uint8_t length)
{
    uint8_t resultData[kFunctionPropertyResultBufferMaxSize] = {0};
    uint8_t resultLength = secureFit(kFunctionPropertyResultMax, secCtrl); // tell the callee what the response can carry

#ifdef KNX_ACCESS_POLICY
    // Data level (03_04_01 6.2.2.1.4 p.37): a function property under its own policy, the application callback under
    // 3FF/0CC (6.2.6.3.7 p.44). Return codes are function specific (03_03_07 3.4.7.3 p.88): E_ACCESS_DENIED, no data (PID 51/55/94: ServiceID).
    // An existing property that is no function keeps its answer without return code (p.88); a callback reached for it
    // is not checked. A request for no property and no callback stays silent.
    {
        InterfaceObject* target = getInterfaceObject(objectIndex);
        Property* targetProp = target != nullptr ? target->property((PropertyID)propertyId) : nullptr;
        const bool function = targetProp != nullptr && targetProp->Type() == PDT_FUNCTION;
        if ((function || (targetProp == nullptr && _functionProperty != 0)) &&
            !accessPermitted(function ? target->accessPolicy((PropertyID)propertyId) : Policy::Default, secCtrl, AccessType::Write))
        {
            const uint8_t n = refusedFunctionData(target, propertyId, data, length, resultData);
            applicationLayer().functionPropertyStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectIndex, propertyId, resultData, n);
            return;
        }
    }
#endif
    bool handled = false;
#ifdef USE_DATASECURE
    _functionPropertySecurity = &secCtrl; // the function property and the application callback read it
#endif

    InterfaceObject* obj = getInterfaceObject(objectIndex);
    if(obj)
    {
        Property* prop = obj->property((PropertyID)propertyId);
        if (prop != nullptr && prop->Type() == PDT_FUNCTION) // property() returns nullptr for an unknown PID -> null-deref
        {
            obj->command((PropertyID)propertyId, data, length, resultData, resultLength);
            handled = true;
        }
        else
        {
            if(_functionProperty != 0)
                if(_functionProperty(objectIndex, propertyId, length, data, resultData, resultLength))
                    handled = true;

            // 03_03_07 3.4.7.3 p.88: a property that exists but is not PDT_FUNCTION shall be answered with
            // a response carrying neither return code nor data. An unknown PID is not covered -> stay silent.
            if (!handled && prop != nullptr)
            {
                resultLength = 0;
                handled = true;
            }
        }
    } else {
        if(_functionProperty != 0)
            if(_functionProperty(objectIndex, propertyId, length, data, resultData, resultLength))
                handled = true;
    }
#ifdef USE_DATASECURE
    _functionPropertySecurity = nullptr;
#endif

    // The callee owns resultLength on the way back; bound it to what the response frame carries, so a callee that
    // reports more cannot build an oversized answer.
    if (resultLength > kFunctionPropertyResultMax)
        resultLength = kFunctionPropertyResultMax;

    //only return a value it was handled by a property or function
    if(handled)
        applicationLayer().functionPropertyStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectIndex, propertyId, resultData, resultLength);
}

void BauSystemB::functionPropertyStateIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t objectIndex,
                                                 uint8_t propertyId, uint8_t* data, uint8_t length)
{
    uint8_t resultData[kFunctionPropertyResultBufferMaxSize] = {0};
    uint8_t resultLength = secureFit(kFunctionPropertyResultMax, secCtrl); // tell the callee what the response can carry

#ifdef KNX_ACCESS_POLICY
    // Data level (03_04_01 6.2.2.1.4 p.37): a function property under its own policy, the application callback under
    // 3FF/0CC (6.2.6.3.7 p.44). Return codes are function specific (03_03_07 3.4.7.3 p.88): E_ACCESS_DENIED, no data (PID 51/55/94: ServiceID).
    // An existing property that is no function keeps its answer without return code (p.88); a callback reached for it
    // is not checked. A request for no property and no callback stays silent.
    {
        InterfaceObject* target = getInterfaceObject(objectIndex);
        Property* targetProp = target != nullptr ? target->property((PropertyID)propertyId) : nullptr;
        const bool function = targetProp != nullptr && targetProp->Type() == PDT_FUNCTION;
        if ((function || (targetProp == nullptr && _functionPropertyState != 0)) &&
            !accessPermitted(function ? target->accessPolicy((PropertyID)propertyId) : Policy::Default, secCtrl, AccessType::Read))
        {
            const uint8_t n = refusedFunctionData(target, propertyId, data, length, resultData);
            applicationLayer().functionPropertyStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectIndex, propertyId, resultData, n);
            return;
        }
    }
#endif
    // Was initialised to true, so the "only answer if handled" check below never suppressed anything and
    // a response was built with the untouched resultLength. The command twin above initialises it false.
    bool handled = false;
#ifdef USE_DATASECURE
    _functionPropertySecurity = &secCtrl; // the function property and the application callback read it
#endif

    InterfaceObject* obj = getInterfaceObject(objectIndex);
    if(obj)
    {
        Property* prop = obj->property((PropertyID)propertyId);
        if (prop != nullptr && prop->Type() == PDT_FUNCTION) // property() returns nullptr for an unknown PID -> null-deref
        {
            obj->state((PropertyID)propertyId, data, length, resultData, resultLength);
            handled = true;
        }
        else
        {
            if(_functionPropertyState != 0)
                if(_functionPropertyState(objectIndex, propertyId, length, data, resultData, resultLength))
                    handled = true;

            // 03_03_07 3.4.7.3 p.88: a property that exists but is not PDT_FUNCTION shall be answered with
            // a response carrying neither return code nor data. An unknown PID is not covered -> stay silent.
            if (!handled && prop != nullptr)
            {
                resultLength = 0;
                handled = true;
            }
        }
    } else {
        if(_functionPropertyState != 0)
            if(_functionPropertyState(objectIndex, propertyId, length, data, resultData, resultLength))
                handled = true;
    }
#ifdef USE_DATASECURE
    _functionPropertySecurity = nullptr;
#endif

    // The callee owns resultLength on the way back; bound it to what the response frame carries, so a callee that
    // reports more cannot build an oversized answer.
    if (resultLength > kFunctionPropertyResultMax)
        resultLength = kFunctionPropertyResultMax;

    //only return a value it was handled by a property or function
    if(handled)
        applicationLayer().functionPropertyStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectIndex, propertyId, resultData, resultLength);
}

void BauSystemB::functionPropertyExtCommandIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, ObjectType objectType, uint16_t objectInstance,
                                                      uint16_t propertyId, uint8_t* data, uint8_t length)
{
#ifdef KNX_GO_DIAGNOSTICS
    if (functionPropertyExtSelfFramed(true, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, data, length))
        return;
#endif
    if (length == 0) return; // the reserved input octet data[0] must be present; drop a truncated ext function-property command
#ifdef KNX_ACCESS_POLICY
    // E_ACCESS_DENIED without data (03_03_07 3.4.8.3 p.93), PID 51/55/94 with the ServiceID; an absent object or property keeps its error below
    InterfaceObject* const policyObj = extObject(objectType, objectInstance, propertyId);
    if (!propertyAccessPermitted(policyObj, propertyId, AccessType::Write, secCtrl))
    {
        uint8_t denied[2];
        const uint8_t n = refusedFunctionData(policyObj, propertyId, data, length, denied);
        applicationLayer().functionPropertyExtStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, denied, n);
        return;
    }
#endif
    uint8_t resultData[kFunctionPropertyResultBufferMaxSize] = {0};
    uint8_t resultLength = 1; // we always have to include the return code at least

    InterfaceObject* obj = extObject(objectType, objectInstance, propertyId);
    if(obj)
    {
        Property* prop = obj->property((PropertyID)propertyId);
        PropertyDataType propType = prop != nullptr ? prop->Type() : (PropertyDataType)0; // null (unknown PID) -> non-FUNCTION sentinel, never deref null

        if (prop == nullptr)
            resultData[0] = ReturnCodes::AddressVoid; // property not present (03_03_07 3.4.8.3 p.93-94)
        else if (propType == PDT_FUNCTION)
        {
            // The first byte is reserved and 0 for PDT_FUNCTION
            uint8_t reservedByte = data[0];
            if (reservedByte != 0x00)
            {
                // return code and the ServiceID of the request (03_08_09 Figure 28 p.43)
                resultData[0] = ReturnCodes::DataVoid;
                resultData[1] = length > 1 ? data[1] : 0x00;
                resultLength = 2;
            }
            else
            {
                resultLength = secureFit(kFunctionPropertyResultMaxExt, secCtrl); // tell the callee what the response can carry
                obj->command((PropertyID)propertyId, data, length, resultData, resultLength);
                // resultLength was modified by the callee
            }
        }
        else if (propType == PDT_CONTROL)
        {
            uint8_t count = 1;
            // guard: LE_ADDITIONAL_LOAD_CONTROLS reads 8 octets (see propertyValueWriteIndication); skip a short/corrupt one
            if (propertyId == PID_LOAD_STATE_CONTROL && length >= 1 && data[0] == LE_ADDITIONAL_LOAD_CONTROLS && length < 8)
                count = 0;
            else
                obj->writeProperty((PropertyID)propertyId, 1, data, count);
            if (count == 1)
            {
                // Read the current state (one byte only) for the response
                obj->readProperty((PropertyID)propertyId, 1, count, &resultData[1]);
                resultLength = count ? 2 : 1;
                resultData[0] = count ? ReturnCodes::Success : ReturnCodes::DataVoid;
            }
            else
            {
                resultData[0] = ReturnCodes::AddressVoid;
            }
        }
        else
        {
            resultData[0] = ReturnCodes::DataTypeConflict;
        }
    }
    else
    {
        resultData[0] = ReturnCodes::AddressVoid; // object not present (03_03_07 3.4.8.3 p.93-94)
    }

    // The callee owns resultLength on the way back; bound it to what the extended response frame carries.
    if (resultLength > kFunctionPropertyResultMaxExt)
        resultLength = kFunctionPropertyResultMaxExt;

    applicationLayer().functionPropertyExtStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, resultData, resultLength);
}

void BauSystemB::functionPropertyExtStateIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, ObjectType objectType, uint16_t objectInstance,
                                                    uint16_t propertyId, uint8_t* data, uint8_t length)
{
#ifdef KNX_GO_DIAGNOSTICS
    if (functionPropertyExtSelfFramed(false, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, data, length))
        return;
#endif
    if (length == 0) return; // the reserved input octet data[0] must be present; drop a truncated ext function-property state read
#ifdef KNX_ACCESS_POLICY
    // E_ACCESS_DENIED without data (03_03_07 3.4.8.3 p.93), PID 51/55/94 with the ServiceID; an absent object or property keeps its error below
    InterfaceObject* const policyObj = extObject(objectType, objectInstance, propertyId);
    if (!propertyAccessPermitted(policyObj, propertyId, AccessType::Read, secCtrl))
    {
        uint8_t denied[2];
        const uint8_t n = refusedFunctionData(policyObj, propertyId, data, length, denied);
        applicationLayer().functionPropertyExtStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, denied, n);
        return;
    }
#endif
    uint8_t resultData[kFunctionPropertyResultBufferMaxSize] = {0};
    // Like the ExtCommand twin: start at the return code alone. The error paths below set only
    // resultData[0] and never touch resultLength, and 03_03_07 3.4.8.3 p.93 says such a response carries
    // no data field -- announcing the full buffer here would put uninitialised stack on the bus.
    uint8_t resultLength = 1;

    InterfaceObject* obj = extObject(objectType, objectInstance, propertyId);
    if(obj)
    {
        Property* prop = obj->property((PropertyID)propertyId);
        PropertyDataType propType = prop != nullptr ? prop->Type() : (PropertyDataType)0; // null (unknown PID) -> non-FUNCTION sentinel, never deref null

        if (prop == nullptr)
            resultData[0] = ReturnCodes::AddressVoid; // property not present (03_03_07 3.4.8.3 p.93-94)
        else if (propType == PDT_FUNCTION)
        {
            // The first byte is reserved and 0 for PDT_FUNCTION
            uint8_t reservedByte = data[0];
            if (reservedByte != 0x00)
            {
                // return code and the ServiceID of the request (03_08_09 Figure 28 p.43)
                resultData[0] = ReturnCodes::DataVoid;
                resultData[1] = length > 1 ? data[1] : 0x00;
                resultLength = 2;
            }
            else
            {
                resultLength = secureFit(kFunctionPropertyResultMaxExt, secCtrl); // tell the callee what the response can carry
                obj->state((PropertyID)propertyId, data, length, resultData, resultLength);
                // resultLength was modified by the callee
            }
        }
        else if (propType == PDT_CONTROL)
        {
            uint8_t count = 1;
            // Read the current state (one byte only) for the response
            obj->readProperty((PropertyID)propertyId, 1, count, &resultData[1]);
            resultLength = count ? 2 : 1;
            resultData[0] = count ? ReturnCodes::Success : ReturnCodes::DataVoid;
        }
        else
        {
            resultData[0] = ReturnCodes::DataTypeConflict;
        }
    }
    else
    {
        resultData[0] = ReturnCodes::AddressVoid; // object not present (03_03_07 3.4.8.3 p.93-94)
    }

    // The callee owns resultLength on the way back; bound it to what the extended response frame carries.
    if (resultLength > kFunctionPropertyResultMaxExt)
        resultLength = kFunctionPropertyResultMaxExt;

    applicationLayer().functionPropertyExtStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId, resultData, resultLength);
}

#ifdef KNX_GO_DIAGNOSTICS
// 03_05_01 4.4.1.3 p.89 and 4.8.1.1.7 p.128-131: PID_OPERATION_MODE and PID_GO_DIAGNOSTICS answer a reserved octet
// other than 00h and an empty request with their own return codes, so such a request reaches them unchecked.
bool BauSystemB::functionPropertyExtSelfFramed(bool isCommand, Priority priority, HopCountType hopType, uint16_t asap,
                                               const SecurityControl& secCtrl, ObjectType objectType, uint16_t objectInstance,
                                               uint16_t propertyId, uint8_t* data, uint8_t length)
{
    InterfaceObject* obj = extObject(objectType, objectInstance, propertyId);
    Property* prop = obj != nullptr ? obj->property((PropertyID)propertyId) : nullptr;
    if (prop == nullptr || !prop->framesOwnResult())
        return false;
#ifdef KNX_ACCESS_POLICY
    // E_ACCESS_DENIED without data (03_03_07 3.4.8.3 p.93), checked before the property sees the request, as in the other Ext paths
    if (!propertyAccessPermitted(obj, propertyId, isCommand ? AccessType::Write : AccessType::Read, secCtrl))
    {
        uint8_t denied = ReturnCodes::AccessDenied;
        applicationLayer().functionPropertyExtStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance,
                                                            propertyId, &denied, 1);
        return true;
    }
#endif

    uint8_t resultData[kFunctionPropertyResultBufferMaxSize] = {0};
    uint8_t resultLength = secureFit(kFunctionPropertyResultMaxExt, secCtrl);
#ifdef USE_DATASECURE
    _functionPropertySecurity = &secCtrl;
#endif
    if (isCommand)
        prop->command(data, length, resultData, resultLength);
    else
        prop->state(data, length, resultData, resultLength);
#ifdef USE_DATASECURE
    _functionPropertySecurity = nullptr;
#endif
    if (resultLength > kFunctionPropertyResultMaxExt)
        resultLength = kFunctionPropertyResultMaxExt;

    applicationLayer().functionPropertyExtStateResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance,
                                                        propertyId, resultData, resultLength);
    return true;
}
#endif

void BauSystemB::individualAddressReadIndication(HopCountType hopType, const SecurityControl &secCtrl)
{
    if (_deviceObj.progMode())
        applicationLayer().individualAddressReadResponse(AckRequested, hopType, secCtrl);
}

void BauSystemB::individualAddressWriteIndication(HopCountType hopType, const SecurityControl &secCtrl, uint16_t newaddress)
{
#ifdef KNX_ACCESS_POLICY
    // 3FF/00C at service level (AN193 2.2.3 p.3): refused is ignored, no negative confirmation (03_04_01 p.38)
    if (!accessPermitted(Policy::ToolOnSec, secCtrl, AccessType::Write))
        return;
#endif
    if (_deviceObj.progMode())
        _deviceObj.individualAddress(newaddress);
}

void BauSystemB::individualAddressSerialNumberWriteIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint16_t newIndividualAddress,
                                                          uint8_t* knxSerialNumber)
{
#ifdef KNX_ACCESS_POLICY
    // 3FF/00C at service level (AN193 2.2.3 p.5): refused is ignored
    if (!accessPermitted(Policy::ToolOnSec, secCtrl, AccessType::Write))
        return;
#endif
    // If the received serial number matches our serial number
    // then store the received new individual address in the device object
    if (!memcmp(knxSerialNumber, _deviceObj.propertyData(PID_SERIAL_NUMBER), 6))
        _deviceObj.individualAddress(newIndividualAddress);
}

void BauSystemB::individualAddressSerialNumberReadIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint8_t* knxSerialNumber)
{
    // If the received serial number matches our serial number
    // then send a response with the serial number. The domain address is set to 0 for closed media.
    // An open medium BAU has to override this method and provide a proper domain address.
    if (!memcmp(knxSerialNumber, _deviceObj.propertyData(PID_SERIAL_NUMBER), 6))
    {
        uint8_t emptyDomainAddress[2] = {0x00};
        applicationLayer().IndividualAddressSerialNumberReadResponse(priority, hopType, secCtrl, emptyDomainAddress, knxSerialNumber);
    }
}

void BauSystemB::addSaveRestore(SaveRestore* obj)
{
    _memory.addSaveRestore(obj);
}

#ifdef OPENKNX_FTC_CLIENT
// OPENKNX_FTC_CLIENT: client role for KnxFileTransfer (ObjectIndex 159) -- lets one device drive another's
// file transfer PA -> PA. The transfer state machine lives in the application, not here.
void BauSystemB::functionPropertyStateResponseIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                                         uint8_t objectIndex, uint8_t propertyId, uint8_t* data, uint8_t length)
{
    if (_ftcResponseCb != nullptr)
        _ftcResponseCb(asap, objectIndex, propertyId, data, length);
}

bool BauSystemB::ftcSendCommand(uint16_t asap, const SecurityControl secCtrl, uint8_t objectIndex, uint8_t propertyId, uint8_t* data, uint8_t length)
{
    // Stack-overflow guard: functionPropertyCommandRequest() memcpy's `length` (caller-controlled) bytes to
    // offset 13 of the CemiFrame stack buffer (0xFF + APDU_LPDU_DIFF = 264) -> payload fits 264-13 = 251 (exact
    // fill). 251 is the true max: octetCount = length+3 -> 254 (the last valid value; 255=0xFF is the reserved
    // escape and valid() drops it), and 3+251=254 does not wrap uint8. Needs NPDU::length() as uint16 (octetCount
    // 254 -> 256). Bound hard at 251.
    if (length > 251)
    {
        print("ftcSendCommand: length ");
        print(length);
        println(" > 251 -- rejected (would overflow the CemiFrame buffer)");
        return false;
    }

    // Connectionless by design (like the reference client) -- an isConnected() gate would reject every
    // frame. LowPriority, not System: a bulk upload runs ~34 min; System would win every arbitration and
    // starve time-critical group traffic. The server echoes the priority, so answers stay Low too.
    applicationLayer().functionPropertyCommandRequest(AckRequested, LowPriority, NetworkLayerParameter, asap, secCtrl,
                                                      objectIndex, propertyId, data, length);
    return true;
}

bool BauSystemB::ftcSendDeviceDescriptorRead(uint16_t asap, const SecurityControl secCtrl)
{
    // Scan probe: connectionless type-0 (mask version) read, LowPriority. AckDontCare, not AckRequested:
    // a scan hits many ABSENT addresses; AckRequested would retransmit each 3x -> a congestion storm that
    // drowns the real answers. Absent -> silence, present -> the DeviceDescriptor_Response is the proof.
    applicationLayer().deviceDescriptorReadRequest(AckDontCare, LowPriority, NetworkLayerParameter, asap, secCtrl, 0);
    return true;
}

void BauSystemB::deviceDescriptorReadAppLayerConfirm(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                                     uint8_t descriptortype, uint8_t* deviceDescriptor)
{
    // Park only -- the scan state machine in the client owns the follow-up.
    if (_ftcDdCb != nullptr)
        _ftcDdCb(asap, descriptortype, deviceDescriptor);
}

bool BauSystemB::ftcSendPropertyValueRead(uint16_t asap, const SecurityControl secCtrl, uint8_t objectIndex, uint8_t propertyId,
                                          uint8_t count, uint16_t startIndex)
{
    // AckRequested here (unlike the scan): one known-present target, so retry a lost read. LowPriority.
    applicationLayer().propertyValueReadRequest(AckRequested, LowPriority, NetworkLayerParameter, asap, secCtrl,
                                                objectIndex, propertyId, count, startIndex);
    return true;
}

void BauSystemB::propertyValueReadAppLayerConfirm(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                                  uint8_t objectIndex, uint8_t propertyId, uint8_t numberOfElements, uint16_t startIndex,
                                                  uint8_t* data, uint8_t length)
{
    // Park only -- the device-info state machine reads it back in loop().
    if (_ftcPropCb != nullptr)
        _ftcPropCb(asap, objectIndex, propertyId, data, length);
}

bool BauSystemB::ftcSendPropertyValueWrite(uint16_t asap, const SecurityControl secCtrl, uint8_t objectIndex, uint8_t propertyId,
                                           uint8_t count, uint16_t startIndex, uint8_t* data, uint8_t length)
{
    // Derived from propertyDataSend: it builds frame(5 + length) and its last payload byte lands on
    // buffer[14 + length], with buffer ending at 263. Callers pass a literal today and ignore the result.
    if (length > 249)
    {
        print("ftcSendPropertyValueWrite: length ");
        print(length);
        println(" > 249 -- rejected (would overflow the CemiFrame buffer)");
        return false;
    }

    // Fire-and-forget (`ftc <pa> led`): the target echoes a PropertyValue_Response onto _ftcPropCb; ignored.
    applicationLayer().propertyValueWriteRequest(AckRequested, LowPriority, NetworkLayerParameter, asap, secCtrl,
                                                 objectIndex, propertyId, count, startIndex, data, length);
    return true;
}

bool BauSystemB::ftcSendMemoryRead(uint16_t asap, const SecurityControl secCtrl, uint8_t number, uint16_t memoryAddress)
{
    // GA/assoc table walk: same connectionless, AckRequested, LowPriority path as ftcSendPropertyValueRead.
    applicationLayer().memoryReadRequest(AckRequested, LowPriority, NetworkLayerParameter, asap, secCtrl, number, memoryAddress);
    return true;
}

void BauSystemB::memoryReadAppLayerConfirm(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                           uint8_t number, uint16_t memoryAddress, uint8_t* data)
{
    // Park only -- the group-comm state machine reads it back in loop().
    if (_ftcMemCb != nullptr)
        _ftcMemCb(asap, memoryAddress, data, number);
}

bool BauSystemB::ftcSendAdcRead(uint16_t asap, const SecurityControl secCtrl, uint8_t channelNr, uint8_t readCount)
{
    // A_ADC_Read is connection-oriented only (03_03_07 Table 1 p.9): sent only over an open T_Connect to asap.
    if (!applicationLayer().isConnectedTo(asap))
        return false;
    applicationLayer().adcReadRequest(AckRequested, LowPriority, NetworkLayerParameter, asap, secCtrl, channelNr, readCount);
    return true;
}

void BauSystemB::adcReadAppLayerConfirm(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                        uint8_t channelNr, uint8_t readCount, int16_t value)
{
    // Park only -- the device-info state machine reads it back in loop() (bus-voltage read).
    if (_ftcAdcCb != nullptr)
        _ftcAdcCb(asap, channelNr, readCount, value);
}

// --- CO scan shims (thin, because _connectedTsap is private to ApplicationLayer). Inherited by Bau091A. ---
bool BauSystemB::ftcScanConnect(uint16_t pa)
{
    // Self-guard: never step on an existing connection (an ETS session or a pending restart).
    if (applicationLayer().isConnected())
        return false;
    applicationLayer().connectRequest(pa, SystemPriority);
    return true;
}

bool BauSystemB::ftcScanConnected()
{
    return applicationLayer().isConnected();
}

bool BauSystemB::ftcScanConnectedTo(uint16_t pa)
{
    return applicationLayer().isConnectedTo(pa);
}

void BauSystemB::ftcScanReadDescriptor(const SecurityControl& sec)
{
    applicationLayer().ftcDeviceDescriptorReadConnected(sec);
}

void BauSystemB::ftcScanDisconnect()
{
    // Not gated on isConnected(): a T_Connect still waiting for its con (CONNECTING) is closed here as well (E26).
    applicationLayer().disconnectRequest(SystemPriority);
}
#endif

bool BauSystemB::restartRequest(uint16_t asap, const SecurityControl secCtrl)
{
    if (applicationLayer().isConnected())
        return false;
    _restartState = Connecting; // order important, has to be set BEFORE connectRequest
    _restartSecurity = secCtrl;
    applicationLayer().connectRequest(asap, SystemPriority);
    if (_restartState == Idle)
        return false; // refused at once: E25 while another T_Connect waits, or a synchronous negative con (E20)
    applicationLayer().deviceDescriptorReadRequest(AckRequested, SystemPriority, NetworkLayerParameter, asap, secCtrl, 0);
    return true;
}

// The transport connection closed (T_Disconnect.ind of A5/A6, or .con of A14/A15, 03_03_04): a pending restartRequest() stops.
void BauSystemB::connectionClosed(uint16_t tsap)
{
    _restartState = Idle;
    _deviceObj.verifyMode(false); // 03_05_01 4.2.14.7.3 p.36: disabled when the connection closes
}

void BauSystemB::connectConfirm(uint16_t tsap)
{
    if (_restartState == Connecting)
    {
        /* restart connection is confirmed, go to the next state */
        _restartState = Connected;
        _restartDelay = millis();
    }
    else
    {
        _restartState = Idle;
    }
}

// Time the M_Reset.ind and its DEVICE_CONFIGURATION_ACK get before the connection they use is closed.
static constexpr uint32_t kSoftRestartDelayMs = 200;

void BauSystemB::cemiServerReset()
{
    if (_softRestartPending)
        return; // 03_05_02 3.7.1.1.2: a burst of resets must not postpone the restart
    _softRestartAt = millis();
    _softRestartPending = true;
}

void BauSystemB::softRestart()
{
    _deviceObj.progMode(false); // 03_05_02 3.7.1.1.1: programming mode off
    _deviceObj.safeState(false); // and safe state off
}

void BauSystemB::deferNetworkParameterResponse(bool system, Priority priority, HopCountType hopType, const SecurityControl& secCtrl,
                                               uint16_t objectType, uint16_t propertyId, const uint8_t* testInfo, uint16_t testInfoLength,
                                               uint32_t maxWaitMs)
{
    // The response leaves in the mode of the request (03_02_06 4.3.5.3.1), so each mode has its own slot.
    const uint8_t slot = !system ? 0 : answerAsIpSbc() ? 2 : 1;
    NetworkParameterResponse& r = _npResponse[slot];
    // A repeat in the same service and mode is answered by the pending broadcast; test_info over 16 octets is not answered (the procedures use 1 or 2).
    if ((_npPending & (1u << slot)) || testInfoLength > sizeof(r.testInfo))
        return;
    // Spread by the serial number (as 03_05_02 2.14.1.2 EXAMPLE 1) and the arrival time.
    const uint8_t* sn = _deviceObj.propertyData(PID_SERIAL_NUMBER);
    uint32_t seed = millis();
    for (uint8_t i = 0; i < 6; i++)
        seed = (seed << 5) ^ (seed >> 27) ^ sn[i];
    const uint32_t hash = seed * 2654435761u; // Knuth multiplicative hash
    r.dueAt = millis() + (uint32_t)(((uint64_t)hash * (maxWaitMs + 1)) >> 32);
    r.priority = priority;
    r.hopType = hopType;
    r.secCtrl = secCtrl;
    r.objectType = objectType;
    r.propertyId = propertyId;
    memcpy(r.testInfo, testInfo, testInfoLength);
    r.testInfoLength = (uint8_t)testInfoLength;
    _npPending |= (uint8_t)(1u << slot);
}

void BauSystemB::sendDueNetworkParameterResponses()
{
    const uint32_t now = millis();
    for (uint8_t slot = 0; slot < 3; slot++)
    {
        NetworkParameterResponse& r = _npResponse[slot];
        if (!(_npPending & (1u << slot)) || (int32_t)(now - r.dueAt) < 0)
            continue;
        _npPending &= (uint8_t)~(1u << slot);
        if (!_deviceObj.progMode())
            continue; // both procedures answer only in programming mode; it ended during the wait
        const uint8_t* sn = _deviceObj.propertyData(PID_SERIAL_NUMBER);
        answerAsIpSbc(slot == 2);
        if (slot != 0)
            applicationLayer().systemNetworkParameterReadResponse(r.priority, r.hopType, r.secCtrl, r.objectType, r.propertyId,
                                                                  r.testInfo, r.testInfoLength, (uint8_t*)sn, 6);
        else
            applicationLayer().networkParameterReadResponse(r.priority, r.hopType, r.secCtrl, r.objectType, (uint8_t)r.propertyId,
                                                            r.testInfo, r.testInfoLength, sn, 6);
        answerAsIpSbc(false);
    }
}

void BauSystemB::nextRestartState()
{
    if (_softRestartPending && millis() - _softRestartAt >= kSoftRestartDelayMs)
    {
        _softRestartPending = false;
        softRestart();
    }

    if (_selfResetPending && millis() - _selfResetAt >= kSelfResetDelayMs)
    {
        _selfResetPending = false;
        // as for a basic restart: the application saves before the restart, while its parameters are still loaded
#ifdef USE_DATASECURE
        beforeSecureRestart(_selfResetErase);
#endif
        if (_beforeRestart != 0)
            _beforeRestart();
        doMasterReset(_selfResetErase, _selfResetChannel);
        writeMemoryAfterReset();
#ifdef KNX_TCP
        beforePlatformRestart();
#endif
        _platform.restart();
        return;
    }

    switch (_restartState)
    {
        case Idle:
            /* inactive state, do nothing */
            break;
        case Connecting:
            /* wait for connection, we do nothing here */
            break;
        case Connected:
            /* connection confirmed, we send restartRequest, but we wait a moment (sending ACK etc)... */
            if (millis() - _restartDelay > 30)
            {
                applicationLayer().restartRequest(AckRequested, SystemPriority, NetworkLayerParameter, _restartSecurity);
                _restartState = Restarted;
                _restartDelay = millis();
            }
            break;
        case Restarted:
            /* restart is finished, we send a disconnect */
            if (millis() - _restartDelay > 30)
            {
                applicationLayer().disconnectRequest(SystemPriority);
                _restartState = Idle;
            }
        default:
            break;
    }
}

#ifdef KNX_NETPARAM_P2P_NEGATIVE
void BauSystemB::networkParameterReadIndividualIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                                          uint16_t objectType, uint8_t propertyId)
{
    // 03_03_07 3.2.6 Table 2 p.26: no network parameter is read point to point, so each request gets the negative response:
    // a known object_type with PID FFh, an unknown one FFFFh/FFh
    (void)hopType;
    (void)propertyId;
    const bool known = getInterfaceObject((ObjectType)objectType, 1) != nullptr;
    applicationLayer().networkParameterReadIndividualResponse(priority, asap, secCtrl, known ? objectType : 0xFFFF, 0xFF);
}
#endif

void BauSystemB::systemNetworkParameterReadIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint16_t objectType,
                                                      uint16_t propertyId, uint8_t* testInfo, uint16_t testInfoLength)
{
    uint8_t operand;

    popByte(operand, testInfo + 1); // First byte (+ 0) contains only 4 reserved bits (0)

    // See KNX spec. 3.5.2 p.33 (Management Procedures: Procedures with A_SystemNetworkParameter_Read)
    switch((NmReadSerialNumberType)operand)
    {
        case NM_Read_SerialNumber_By_ProgrammingMode: // NM_Read_SerialNumber_By_ProgrammingMode
            // Only send a reply if programming mode is on
            if (_deviceObj.progMode() && (objectType == OT_DEVICE) && (propertyId == PID_SERIAL_NUMBER))
            {
                // testResult is the KNX serial number, after a random wait of 0 s to 1 s (03_05_02 2.20.1.4 p.39)
                deferNetworkParameterResponse(true, priority, hopType, secCtrl, objectType, propertyId, testInfo, testInfoLength, 1000);
            }
        break;

        case NM_Read_SerialNumber_By_ExFactoryState: // NM_Read_SerialNumber_By_ExFactoryState
        break;

        case NM_Read_SerialNumber_By_PowerReset: // NM_Read_SerialNumber_By_PowerReset
        break;

        case NM_Read_SerialNumber_By_ManufacturerSpecific: // Manufacturer specific use of A_SystemNetworkParameter_Read
        break;
    }
}

void BauSystemB::systemNetworkParameterReadLocalConfirm(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint16_t objectType,
                                                         uint16_t propertyId, uint8_t* testInfo, uint16_t testInfoLength, bool status)
{
}

void BauSystemB::propertyValueRead(ObjectType objectType, uint8_t objectInstance, uint8_t propertyId,
                                   uint8_t &numberOfElements, uint16_t startIndex,
                                   uint8_t **data, uint32_t &length)
{
    uint32_t size = 0;
    uint8_t elementCount = numberOfElements;

    InterfaceObject* obj = getInterfaceObject(objectType, objectInstance);

    if (obj)
    {
        uint8_t elementSize = obj->propertySize((PropertyID)propertyId);
        if (startIndex > 0)
            size = elementSize * numberOfElements;
        else
            size = sizeof(uint16_t); // size of property array entry 0 which contains the current number of elements
        *data = new uint8_t [size];
        obj->readProperty((PropertyID)propertyId, startIndex, elementCount, *data);
    }
    else
    {
        elementCount = 0;
        *data = nullptr;
    }

    numberOfElements = elementCount;
    length = size;
}

void BauSystemB::propertyValueWrite(ObjectType objectType, uint8_t objectInstance, uint8_t propertyId,
                                    uint8_t &numberOfElements, uint16_t startIndex,
                                    uint8_t* data, uint32_t length)
{
    InterfaceObject* obj =  getInterfaceObject(objectType, objectInstance);
    if(obj)
    {
        // Memory-safety (same class as propertyValue(Ext)WriteIndication, but this is the cEMI-server feeder):
        // the length is passed but DataProperty::write() clamps count only against _maxElements and then
        // memcpy()s numberOfElements*ElementSize() from `data`. Reject a write claiming more element data than
        // the `length`-octet payload carries -> no over-read past the cEMI request buffer, no info-leak persisted.
        Property* prop = obj->property((PropertyID)propertyId);
        // see propertyValueWriteIndication: bound the LE_ADDITIONAL_LOAD_CONTROLS 8-octet read against the payload
        bool loadCtrlShort = (propertyId == PID_LOAD_STATE_CONTROL && length >= 1
                              && data[0] == LE_ADDITIONAL_LOAD_CONTROLS && length < 8);
        // The write-enable flag is deliberately not enforced here: this is the stack's own setter, and
        // OFM-Network writes the read-only PID_CURRENT_IP_ASSIGNMENT_METHOD through it. Both remote paths
        // check the flag at their own layer, where the origin is known. The length bound stays -- that is
        // memory-safety and applies to every caller.
        if (loadCtrlShort || (prop != nullptr && !propertyPayloadFits(prop, startIndex, numberOfElements, length)))
            numberOfElements = 0;
        else
            obj->writeProperty((PropertyID)propertyId, startIndex, data, numberOfElements);
    }
    else
        numberOfElements = 0;
}

Property* BauSystemB::property(ObjectType objectType, uint8_t objectInstance, uint8_t propertyId)
{
    InterfaceObject* obj = getInterfaceObject(objectType, objectInstance);
    return obj ? obj->property((PropertyID)propertyId) : nullptr;
}

Memory& BauSystemB::memory()
{
    return _memory;
}

void BauSystemB::versionCheckCallback(VersionCheckCallback func)
{
    _memory.versionCheckCallback(func);
}

VersionCheckCallback BauSystemB::versionCheckCallback()
{
    return _memory.versionCheckCallback();
}

void BauSystemB::beforeRestartCallback(BeforeRestartCallback func)
{
    _beforeRestart = func;
}

BeforeRestartCallback BauSystemB::beforeRestartCallback()
{
    return _beforeRestart;
}

void BauSystemB::functionPropertyCallback(FunctionPropertyCallback func)
{
    _functionProperty = func;
}

FunctionPropertyCallback BauSystemB::functionPropertyCallback()
{
    return _functionProperty;
}
void BauSystemB::functionPropertyStateCallback(FunctionPropertyCallback func)
{
    _functionPropertyState = func;
}

FunctionPropertyCallback BauSystemB::functionPropertyStateCallback()
{
    return _functionPropertyState;
}

void BauSystemB::interfaceObjects(InterfaceObject* const* objects, uint8_t count)
{
    Property* ioList = _deviceObj.property(PID_IO_LIST);
    _interfaceObjectCount = 0;
    for (uint8_t i = 0; i < count && i < KNX_MAX_INTERFACE_OBJECTS; ++i)
    {
        uint16_t type = 0;
        objects[i]->property(PID_OBJECT_TYPE)->read(type);
        ioList->write(i + 1, type);
        _interfaceObjects[i] = objects[i];
        _interfaceObjectCount = i + 1;
    }
}

InterfaceObject* BauSystemB::getInterfaceObject(uint8_t idx)
{
    return idx < _interfaceObjectCount ? _interfaceObjects[idx] : nullptr;
}

