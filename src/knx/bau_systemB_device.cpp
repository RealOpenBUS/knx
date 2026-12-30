/**
 * @copyright   Copyright (c) 2018-2025, nanosonde, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "bau_systemB_device.h"
#include "bits.h"
#include <string.h>
#include <stdio.h>

#ifdef KNX_GO_DIAGNOSTICS
// Application callbacks are held while the application has no access (Diagnostic Mode).
static inline bool applicationTold() { return !GroupObject::applicationLocked(); }
#else
static inline bool applicationTold() { return true; }
#endif

BauSystemBDevice::BauSystemBDevice(Platform& platform) :
    BauSystemB(platform),
    _addrTable(_memory),
    _assocTable(_memory), _groupObjTable(_memory), _appProgram2(_memory, OT_INTERFACE_PROG),
#ifdef USE_DATASECURE
    _appLayer(_deviceObj, _secIfObj, *this),
    _secIfObj(_memory),
#else
    _appLayer(*this),
#endif
    _transLayer(_appLayer), _netLayer(_deviceObj, _transLayer)
{
    _appLayer.transportLayer(_transLayer);
    _appLayer.associationTableObject(_assocTable);
#ifdef USE_DATASECURE
    _appLayer.groupAddressTable(_addrTable);
#endif
    _transLayer.networkLayer(_netLayer);
    _transLayer.groupAddressTable(_addrTable);

    // This BAU holds group communication when stopped, so it may accept the Restart/Stop events.
    _appProgram.runControlWritable(true);
    // 03_05_01 4.21.2.6 p.290: Application Program 2 can be started and stopped for diagnostic purposes.
    _appProgram2.runControlWritable(true);

#ifdef KNX_GO_DIAGNOSTICS
    _groupObjTable.goDiagnostics(this);
    _transLayer.goDiagnostics(*this);
#endif

    _memory.addSaveRestore(&_deviceObj);
    _memory.addSaveRestore(&_groupObjTable); // changed order for better memory management
    _memory.addSaveRestore(&_addrTable);
    _memory.addSaveRestore(&_assocTable);
    // Last table: its state survives a restart (03_05_01 Table 94). Older images have no record for it.
    _memory.addSaveRestore(&_appProgram2, false);
#ifdef USE_DATASECURE
    _memory.addSaveRestore(&_secIfObj);
#endif
}

ApplicationLayer& BauSystemBDevice::applicationLayer()
{
    return _appLayer;
}

GroupObjectTableObject& BauSystemBDevice::groupObjectTable()
{
    return _groupObjTable;
}

void BauSystemBDevice::loop()
{
    _transLayer.loop();
#ifdef KNX_GO_DIAGNOSTICS
    _appProgram.updateOperationMode();
    if (_heldNext != 0)
        callbackHeldUpdate();
#endif
    // No L_Data.con can come any more: what still waits belongs to cons lost below the application layer.
    if (_appLayer.savedAsapPending() && !_netLayer.getInterface().dataLinkLayer().confirmPending())
        _appLayer.resyncSavedAsap();
    sendNextGroupTelegram();
    nextRestartState();
    loopNetworkParameterResponse();
#ifdef USE_DATASECURE
    _appLayer.loop();
    loopSecurityModeSave();
#endif
    _memory.loop();
}

void BauSystemBDevice::sendNextGroupTelegram()
{
    if(!configured())
        return;

    // Run state Terminated holds group communication only; management keeps its own paths (4.24 p.299).
    if (_appProgram.applicationStopped())
        return;
    
    static uint16_t startIdx = 1;

    GroupObjectTableObject& table = _groupObjTable;
    uint16_t objCount = table.entryCount();

    for (uint16_t asap = startIdx; asap <= objCount; asap++)
    {
        GroupObject& go = table.get(asap);

        ComFlag flag = go.commFlag();
        if (flag != ReadRequest && flag != WriteRequest)
            continue;

        if (flag == WriteRequest && applicationTold())
        {
#ifdef KNX_GO_DIAGNOSTICS
            go._commFlagEx.held = false; // the callback hands over the current value
#endif
#ifdef SMALL_GROUPOBJECT
            GroupObject::processClassCallback(go);
#else
            GroupObjectUpdatedHandler handler = go.callback();
            if (handler)
                handler(go);
#endif
        }
        // T=0: neither A_GroupValue_Write nor _Read is generated (03_05_01 4.18.3.1.2.1 p.264; 08_03_07 1.4.1.1 p.15)
        if (!go.communicationEnable() || !go.transmitEnable())
        {
            stackFlag(go, Ok);
            continue;
        }
        // no group address linked (no TSAP, or a TSAP without one): nothing can go out, so the request fails at once
        // (03_05_01 Table 33 p.128, EXAMPLE 19 p.137)
        if (_appLayer.groupTsap(asap) < 0)
        {
            stackFlag(go, Error);
            continue;
        }

        SecurityControl goSecurity;
        goSecurity.toolAccess = false; // Secured group communication never uses the toolkey. ETS knows all keys, also the group keys.

#ifdef USE_DATASECURE
        // Get security flags from Security Interface Object for this group object
        goSecurity.dataSecurity = _secIfObj.getGroupObjectSecurity(asap);
        // C only (10b) is never sent: confirmed negatively (03_03_07 5.2.1.4 Example 3 p.154)
        if (_secIfObj.groupObjectSecurityFlags(asap) == 0x02)
        {
            stackFlag(go, Error);
            startIdx = asap + 1;
            return;
        }
        (void)_appLayer.takeGroupSendFailure();
#else
        goSecurity.dataSecurity = DataSecurity::None;
#endif

#ifdef KNX_GO_DIAGNOSTICS
        _ownTransmission = asap;
#endif
        _sendAsap = asap;
        _sendResult = Transmitting;
        stackFlag(go, Transmitting); // before the call: a request the application makes within it replaces this
        if (flag == WriteRequest)
        {
            uint8_t* data = go.valueRef();
            _appLayer.groupValueWriteRequest(AckRequested, asap, go.priority(), NetworkLayerParameter, goSecurity, data,
                go.sizeInTelegram());
        }
        else if (flag == ReadRequest)
        {
            _appLayer.groupValueReadRequest(AckRequested, asap, go.priority(), NetworkLayerParameter, goSecurity);
        }
        _sendAsap = 0;
#ifdef KNX_GO_DIAGNOSTICS
        _ownTransmission = 0;
#endif

#ifdef USE_DATASECURE
        // the S-AL did not send it and confirmed negatively within the request, while the flag still asked for it
        if (_appLayer.takeGroupSendFailure())
        {
            stackFlag(go, Error);
            startIdx = asap + 1;
            return;
        }
#endif
        // A negative con within the request ends it at once (03_03_07 3.1.3 p.17); a request the application made
        // within the call (callback of the loopback or of an answer) stays and goes out next.
        const ComFlag now = go.commFlag();
        if (now != WriteRequest && now != ReadRequest)
            stackFlag(go, _sendResult);

        startIdx = asap + 1;
        return;
    }

    startIdx = 1;
}

void BauSystemBDevice::updateGroupObject(GroupObject & go, uint8_t * data, uint8_t length)
{
#ifdef KNX_GO_DIAGNOSTICS
    // The GO's own transmission coming back (its write, or its own answer to its read): no update, the request stays as it
    // was (03_05_01 p.262: update means from the bus; NOTE 37 p.134: the indication is for each other GO).
    if (go.asap() == _ownTransmission)
    {
        const bool update = go._commFlagEx.update;
        const bool dataRequest = go._commFlagEx.dataRequest;
        const bool held = go._commFlagEx.held;
        updateGroupObjectValue(go, data, length);
        go._commFlagEx.update = update;
        go._commFlagEx.dataRequest = dataRequest;
        if (!applicationTold())
            go._commFlagEx.held = held; // its own transmission is not held for the application
        return;
    }
    updateGroupObjectValue(go, data, length);
}

void BauSystemBDevice::updateGroupObjectValue(GroupObject& go, uint8_t* data, uint8_t length)
{
#endif
    uint8_t* goData = go.valueRef();
    if (length != go.valueSize())
    {
        stackFlag(go, Error);
        return;
    }

    memcpy(goData, data, length);

    if (go.commFlag() != WriteRequest)
    {
        stackFlag(go, Updated);
        if (applicationTold())
        {
#ifdef KNX_GO_DIAGNOSTICS
            go._commFlagEx.held = false; // the callback hands over the current value
#endif
#ifdef SMALL_GROUPOBJECT
            GroupObject::processClassCallback(go);
#else
            GroupObjectUpdatedHandler handler = go.callback();
            if (handler)
                handler(go);
#endif
        }
#ifdef KNX_GO_DIAGNOSTICS
        else
        {
            // Diagnostic Mode: the callback follows once the mode has ended (callbackHeldUpdate).
            go._commFlagEx.held = true;
            _heldNext = 1;
        }
#endif
    }
    else
    {
        stackFlag(go, Updated);
    }
}

bool BauSystemBDevice::configured()
{
    // _configured is set to true initially, if the device was configured with ETS it will be set to true after restart
    
    if (!_configured)
        return false;
    
    _configured = _groupObjTable.loadState() == LS_LOADED
        && _addrTable.loadState() == LS_LOADED
        && _assocTable.loadState() == LS_LOADED
        && _appProgram.loadState() == LS_LOADED
        // Loaded without an allocation holds no addresses, links, group objects or parameters (TSSG 2.4.3 p.18); the
        // application takes its group objects by number, so a table without any leaves the device unconfigured
        && _addrTable.hasTable() && _assocTable.hasTable() && _groupObjTable.entryCount() != 0 && _appProgram.hasTable();

#ifdef USE_DATASECURE
    _configured &= _secIfObj.loadState() == LS_LOADED;
#endif

    return _configured;
}

#ifdef USE_DATASECURE
bool BauSystemBDevice::securityModeEnabled()
{
    return _secIfObj.isSecurityModeEnabled();
}
#endif

void BauSystemBDevice::doMasterReset(EraseCode eraseCode, uint8_t channel)
{
    BauSystemB::doMasterReset(eraseCode, channel);

    _addrTable.masterReset(eraseCode, channel);
    _assocTable.masterReset(eraseCode, channel);
    _groupObjTable.masterReset(eraseCode, channel);
    _appProgram2.masterReset(eraseCode, channel);
#ifdef USE_DATASECURE
    _secIfObj.masterReset(eraseCode, channel);
#endif
}

void BauSystemBDevice::groupValueWriteLocalConfirm(AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint8_t * data, uint8_t dataLength, bool status)
{
    groupLocalConfirm(asap, status);
}

void BauSystemBDevice::groupValueReadLocalConfirm(AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl, bool status)
{
    groupLocalConfirm(asap, status);
}

void BauSystemBDevice::groupLocalConfirm(uint16_t asap, bool status)
{
    // get() is unbounded (_groupObjects[asap-1]); a confirmation in flight across an unload/reload would
    // otherwise write past the newly allocated array.
    if (asap == 0 || asap > _groupObjTable.entryCount()) return;

    const ComFlag result = status ? Ok : Error;
    if (asap == _sendAsap)
    {
        _sendResult = result; // within sendNextGroupTelegram()'s request: it sets the flag after the call
        return;
    }
    GroupObject& go = _groupObjTable.get(asap);
    if (go.commFlag() == WriteRequest || go.commFlag() == ReadRequest)
        return; // a newer request is pending: its own confirmation reports the result
    stackFlag(go, result);
}

void BauSystemBDevice::groupValueReadIndication(uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl)
{
    if (_appProgram.applicationStopped()) return;

    if (asap == 0 || asap > _groupObjTable.entryCount()) return;

#ifdef USE_DATASECURE
    // Below the bounds check: only an object of the table is checked; flags 10b (C only) take nothing (08_TSSJ 3.2.19 p.48-49)
    if (!_secIfObj.groupObjectAccess(asap, secCtrl.dataSecurity))
    {
        println("GroupValueRead: access denied due to wrong security flags");
        _appLayer.accessFailure();
        return;
    }
#endif
    GroupObject& go = _groupObjTable.get(asap);

    if (!go.communicationEnable() || !go.readEnable())
        return;
    
    uint8_t* data = go.valueRef();
#ifdef KNX_GO_DIAGNOSTICS
    // Its own answer comes back to it within the call (see updateGroupObject); restored for a read of its own in progress.
    const uint16_t outer = _ownTransmission;
    _ownTransmission = asap;
#endif
#ifdef USE_DATASECURE
    // the answer reaches the own objects on its address within the call (ApplicationLayer::groupValueSend)
    const bool logging = _appLayer.holdIndication();
#endif
    _appLayer.groupValueReadResponse(AckRequested, asap, priority, hopType, secCtrl, data, go.sizeInTelegram());
#ifdef USE_DATASECURE
    _appLayer.resumeIndication(logging);
#endif
#ifdef KNX_GO_DIAGNOSTICS
    _ownTransmission = outer;
#endif
}

void BauSystemBDevice::groupValueReadAppLayerConfirm(uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint8_t* data,
    uint8_t dataLength)
{
    // A received response reaches the application handler just as a write does, so it is held too.
    if (_appProgram.applicationStopped()) return;

    if (asap == 0 || asap > _groupObjTable.entryCount()) return;

#ifdef USE_DATASECURE
    // A received A_GroupValue_Response updates the object exactly as a write does, so it has to meet the
    // same requirement. Only the read and the write path checked it, so an UNSECURED response was taken
    // into an object configured for secured group communication - the one shape of this service that
    // carries a value into the device without being a write.
    if (!_secIfObj.groupObjectAccess(asap, secCtrl.dataSecurity))
    {
        println("GroupValueResponse: access denied due to wrong security flags");
        _appLayer.accessFailure();
        return;
    }
#endif

    GroupObject& go = _groupObjTable.get(asap);

    if (!go.communicationEnable() || !go.responseUpdateEnable())
        return;

    updateGroupObject(go, data, dataLength);
}

void BauSystemBDevice::groupValueWriteIndication(uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint8_t * data, uint8_t dataLength)
{
    if (_appProgram.applicationStopped()) return;

    if (asap == 0 || asap > _groupObjTable.entryCount()) return;

#ifdef USE_DATASECURE
    // Below the bounds check: only an object of the table is checked; flags 10b (C only) take nothing (08_TSSJ 3.2.19 p.48-49)
    if (!_secIfObj.groupObjectAccess(asap, secCtrl.dataSecurity))
    {
        println("GroupValueWrite: access denied due to wrong security flags");
        _appLayer.accessFailure();
        return;
    }
#endif
    GroupObject& go = _groupObjTable.get(asap);

    if (!go.communicationEnable() || !go.writeEnable())
        return;
    // its own write coming back within sendNextGroupTelegram()'s write call: no update, no callback, whatever the
    // application requested meanwhile stays (03_05_01 NOTE 37 p.134); a read call loops back no write
    if (asap == _sendAsap)
        return;

    updateGroupObject(go, data, dataLength);
}

// Basic Restart (03_05_02 3.7.1.1.1): an open KNX Transport Layer connection is closed with a T_Disconnect.
void BauSystemBDevice::softRestart()
{
    BauSystemB::softRestart();
    if (_transLayer.hasOpenConnection())
        _transLayer.disconnectRequest(_transLayer.connectionPeer(), SystemPriority);
}

#ifdef KNX_GO_DIAGNOSTICS
// PID_GO_DIAGNOSTICS, 03_05_01 4.8.1 p.124-144. Return codes 4.8.1.1.6/4.8.1.1.7 p.126-131: E_ERROR FFh alone, every
// other code with the ServiceID of the request. Checked in this order: reserved octet, ServiceID, length of the fixed
// field, flags and group address (01h, 03h), Operation Mode, GO number, config flags, security of the request, value size.
static void goResult(uint8_t* resultData, uint8_t& resultLength, uint8_t returnCode, uint8_t serviceId)
{
    resultData[0] = returnCode;
    resultData[1] = serviceId;
    resultLength = 2;
}

static void goError(uint8_t* resultData, uint8_t& resultLength)
{
    resultData[0] = 0xFF; // E_ERROR
    resultLength = 1;
}

// Octets of the value of go in commands and responses; below one octet right aligned in one (4.8.1.1.3 p.125).
static uint8_t goValueOctets(GroupObject& go)
{
    const size_t size = go.sizeInTelegram();
    return size == 0 ? 1 : (uint8_t)size;
}

#ifdef USE_DATASECURE
// 4.8.1 p.124 and 6.3.15.1 p.348: never less secured than the group services; the check stands in for Roles (p.124), so a
// refusal is an access failure, Error Type 04h (03_05_01 6.3.9.3.2 p.341).
bool BauSystemBDevice::goSecurityRefused(uint8_t flags)
{
    const DataSecurity request = _functionPropertySecurity != nullptr ? _functionPropertySecurity->dataSecurity : DataSecurity::None;
    const DataSecurity needed = (flags & 0x02) ? DataSecurity::AuthConf : (flags & 0x01) ? DataSecurity::Auth : DataSecurity::None;
    // C only (10b) is never accessible (03_03_07 5.2.1.4 Example 3 p.154)
    if (flags != 0x02 && request >= needed)
        return false;
    securityAccessFailure();
    return true;
}
#endif

// E_GD_GO_STATUS_VALUE 21h (Figure 24 p.127): ServiceID, GO number, GO status, value.
void BauSystemBDevice::goStatusValue(uint8_t serviceId, uint16_t asap, uint8_t* resultData, uint8_t& resultLength)
{
    GroupObject& go = _groupObjTable.get(asap);
    const uint8_t n = goValueOctets(go);
    if (5u + n > resultLength)
        return goError(resultData, resultLength);
    resultData[0] = 0x21;
    resultData[1] = serviceId;
    resultData[2] = (uint8_t)(asap >> 8);
    resultData[3] = (uint8_t)asap;
    resultData[4] = go.diagnosticStatus();
    memcpy(&resultData[5], go.valueRef(), n);
    resultLength = 5 + n;
}

// 01h Send A_GroupValue_Write (4.8.1.3.3 p.133-136) and 03h Send A_GroupValue_Read (4.8.1.3.5 p.138-140).
void BauSystemBDevice::goSendOnAddress(uint8_t serviceId, uint8_t* info, uint8_t infoLength, uint8_t* resultData, uint8_t& resultLength)
{
    const uint8_t flags = info[0];
    // Bit 7 selector (01h only), reserved bits 0, conf only together with auth (Table 37 p.136, Table 39 p.140).
    const uint8_t reserved = serviceId == 0x01 ? 0x7C : 0xFC;
    if ((flags & reserved) != 0 || (flags & 0x03) == 0x02)
        return goResult(resultData, resultLength, 0xF8, serviceId); // E_DATA_VOID

    const uint16_t tsap = _addrTable.getTsap((uint16_t)(info[1] << 8 | info[2]));
    if (tsap == 0)
        return goResult(resultData, resultLength, 0xF8, serviceId); // unknown group address

    SecurityControl security;
    security.toolAccess = false;
    security.dataSecurity = DataSecurity::None;
    if (flags & 0x01)
    {
#ifdef USE_DATASECURE
        if (_secIfObj.groupKey(tsap) == nullptr)
            return goResult(resultData, resultLength, 0xF8, serviceId); // no group key for the address
        security.dataSecurity = (flags & 0x02) ? DataSecurity::AuthConf : DataSecurity::Auth;
#else
        return goResult(resultData, resultLength, 0xF8, serviceId); // no group key without Data Secure
#endif
    }

    // Run state Terminated: group communication is held, as in sendNextGroupTelegram and the indications.
    if (_appProgram.applicationStopped())
        return goError(resultData, resultLength);

    uint8_t* value = nullptr;
    uint8_t n = 0;
    if (serviceId == 0x01)
    {
        value = info + 3;
        n = infoLength - 3;
        // Selector 0 and one octet below 64: in the six bits behind the APCI (p.135).
        if ((flags & 0x80) == 0 && n == 1 && value[0] < 64)
            n = 0;
    }
#ifdef USE_DATASECURE
    const bool logging = _appLayer.holdIndication(); // the frame reaches the own objects on tsap within the call
    (void)_appLayer.takeGroupSendFailure();
#endif
    _appLayer.groupValueTsapRequest(tsap, LowPriority, security, value, n, false);
#ifdef USE_DATASECURE
    // Not secured (no stored SeqNr, 03_03_07 5.2.1.4 p.154): an error of this command (p.135), no own indication either.
    const bool failed = _appLayer.takeGroupSendFailure();
    if (!failed)
#endif
        _appLayer.groupValueTsapRequest(tsap, LowPriority, security, value, n, true);
#ifdef USE_DATASECURE
    _appLayer.resumeIndication(logging);
    if (failed)
        return goError(resultData, resultLength);
#endif

    // The return code does not depend on the transmission (p.135, p.139).
    goResult(resultData, resultLength, 0x00, serviceId);
}

void BauSystemBDevice::goDiagnosticsCommand(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    if (length < 2 || data[0] != 0x00)
        return goError(resultData, resultLength);

    const uint8_t serviceId = data[1];
    uint8_t* info = data + 2;
    const uint8_t infoLength = length - 2;
    // Table 35 p.131; for an unknown command nothing behind the ServiceID is looked at (p.130).
    if (serviceId > 0x04)
        return goResult(resultData, resultLength, 0xF2, serviceId);

    switch (serviceId)
    {
        case 0x00: // GO number, value: a missing value is a size mismatch (Table 36 p.133)
            if (infoLength < 2)
                return goError(resultData, resultLength);
            break;
        case 0x01: // flags, address, data: without data E_DATA_VOID (Table 37 p.136)
            if (infoLength < 2)
                return goError(resultData, resultLength);
            if (infoLength < 4)
                return goResult(resultData, resultLength, 0xF8, serviceId);
            return goSendOnAddress(serviceId, info, infoLength, resultData, resultLength);
        case 0x03: // flags, address
            if (infoLength != 3)
                return goError(resultData, resultLength);
            return goSendOnAddress(serviceId, info, infoLength, resultData, resultLength);
        default: // 02h GO number, 04h sender IA
            if (infoLength != 2)
                return goError(resultData, resultLength);
            break;
    }

    const uint16_t word = (uint16_t)(info[0] << 8 | info[1]);
    if (serviceId == 0x04)
    {
        // Diagnostic Mode only (Table 34 p.131); E_SUCCESS and E_COMMAND_IMPOSSIBLE with the ServiceID (p.141).
        if (!_appProgram.diagnosticMode())
            return goResult(resultData, resultLength, 0xF3, serviceId);
        _appProgram.limitGroupSenders(word);
        return goResult(resultData, resultLength, 0x00, serviceId);
    }

    if (word == 0 || word > _groupObjTable.entryCount())
        return goResult(resultData, resultLength, 0xA1, serviceId); // E_GD_GO_VOID

    // Run state Terminated: group communication is held, as in sendNextGroupTelegram and the indications.
    if (_appProgram.applicationStopped())
        return goError(resultData, resultLength);

    GroupObject& go = _groupObjTable.get(word);
    if (serviceId == 0x00)
    {
        // 4.8.1.3.2 p.132: an accepted A_GroupValue_Write for this GO, subject to its config flags; not to Permissions and
        // Roles, but never weaker than the group services (4.8.1 p.124).
        bool allowed = go.communicationEnable() && go.writeEnable();
#ifdef USE_DATASECURE
        if (allowed && goSecurityRefused(_secIfObj.groupObjectSecurityFlags(word)))
            allowed = false;
#endif
        if (!allowed)
            return goResult(resultData, resultLength, 0xA2, serviceId); // E_GD_CONFIG_FLAGS

        const uint8_t n = goValueOctets(go);
        if (infoLength - 2 != n)
            return goResult(resultData, resultLength, 0xA3, serviceId); // E_GD_GO_SIZE_MISMATCH

        if (5u + n > resultLength)
            return goError(resultData, resultLength); // the 21h response would not fit: change nothing
        uint8_t* value = info + 2;
        // Value field types 0-6 are 1 to 7 bits; the unused upper bits are ignored (4.8.1.1.3 p.125).
        const uint8_t code = (uint8_t)(_groupObjTable.descriptor(word) & 0xFF);
        if (code < 7)
            value[0] &= (uint8_t)((1u << (code + 1)) - 1);
        updateGroupObject(go, value, n);
        return goStatusValue(serviceId, word, resultData, resultLength);
    }

    // 02h (4.8.1.3.4 p.136): the normal transmission, subject to the C and T flags and the GO Security flags.
    if (!go.communicationEnable() || !go.transmitEnable())
        return goResult(resultData, resultLength, 0xA2, serviceId);
#ifdef USE_DATASECURE
    if (goSecurityRefused(_secIfObj.groupObjectSecurityFlags(word)))
        return goResult(resultData, resultLength, 0xA2, serviceId); // the 21h response carries the value
#endif
    // Without a linked address the transmission fails at once (p.137 EXAMPLE 19); a TSAP without a group address is none.
    stackFlag(go, _appLayer.groupTsap(word) < 0 ? Error : WriteRequest);
    goStatusValue(serviceId, word, resultData, resultLength);
}

void BauSystemBDevice::goDiagnosticsState(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    if (length < 2 || data[0] != 0x00)
        return goError(resultData, resultLength);

    const uint8_t serviceId = data[1];
    // Table 41 p.141.
    if (serviceId > 0x01)
        return goResult(resultData, resultLength, 0xF2, serviceId);
    if (length != 4)
        return goError(resultData, resultLength);

    const uint16_t asap = (uint16_t)(data[2] << 8 | data[3]);
    if (asap == 0 || asap > _groupObjTable.entryCount())
        return goResult(resultData, resultLength, 0xA1, serviceId);

    // R01h Get local GO value (4.8.1.4.3 p.143): no flag changes, no config check.
    if (serviceId == 0x01)
    {
#ifdef USE_DATASECURE
        // Conflict: p.143 exempts R01h from the GO Security flags, p.124 and 6.3.15.1 p.348 do not; E_ERROR, Table 43 has no other code
        if (goSecurityRefused(_secIfObj.groupObjectSecurityFlags(asap)))
            return goError(resultData, resultLength);
#endif
        return goStatusValue(serviceId, asap, resultData, resultLength);
    }

    // R00h Get GO Config (Figure 22-23 p.126): high octet of the descriptor in bits 0-7, auth bit 8, conf bit 9, linked
    // bit 10, value field type, DPT 00000000h = unknown.
    if (resultLength < 11)
        return goError(resultData, resultLength);
    const uint16_t descriptor = _groupObjTable.descriptor(asap);
    uint16_t config = descriptor >> 8;
#ifdef USE_DATASECURE
    config |= (uint16_t)_secIfObj.groupObjectSecurityFlags(asap) << 8; // A in bit 8, C in bit 9 as PID 61 holds them
#endif
    // linked: at least one association of the GO has a group address (p.127)
    uint16_t idx = 0;
    for (int32_t tsap; (tsap = _assocTable.nextTsap(asap, idx)) >= 0;)
        if (_addrTable.getGroupAddress((uint16_t)tsap) != 0)
        {
            config |= 0x0400;
            break;
        }
    resultData[0] = 0x20;
    resultData[1] = serviceId;
    resultData[2] = (uint8_t)(asap >> 8);
    resultData[3] = (uint8_t)asap;
    resultData[4] = (uint8_t)(config >> 8);
    resultData[5] = (uint8_t)config;
    resultData[6] = (uint8_t)descriptor;
    memset(&resultData[7], 0, 4);
    resultLength = 11;
}

bool BauSystemBDevice::groupSenderAllowed(uint16_t source)
{
    return _appProgram.groupSenderAllowed(source);
}

// GOs looked at per loop pass for an update held in Diagnostic Mode.
static constexpr uint8_t kHeldScan = 32;

// As sendNextGroupTelegram: no callback while unconfigured or in run state Terminated.
void BauSystemBDevice::callbackHeldUpdate()
{
    if (!applicationTold() || !configured() || _appProgram.applicationStopped())
        return;

    const uint16_t count = _groupObjTable.entryCount();
    for (uint8_t scanned = 0; scanned < kHeldScan; scanned++)
    {
        if (_heldNext == 0 || _heldNext > count)
        {
            _heldNext = 0; // every GO looked at; a new hold starts over at GO 1
            return;
        }
        GroupObject& go = _groupObjTable.get(_heldNext);
        if (go._commFlagEx.held && go.commFlag() == WriteRequest)
            return; // sendNextGroupTelegram calls back unless locked again; looked at again next pass
        _heldNext++; // past GO 65535 it wraps to 0: done
        if (!go._commFlagEx.held)
            continue;
        go._commFlagEx.held = false;
#ifdef SMALL_GROUPOBJECT
        GroupObject::processClassCallback(go);
#else
        GroupObjectUpdatedHandler handler = go.callback();
        if (handler)
            handler(go);
#endif
        return;
    }
}
#endif
