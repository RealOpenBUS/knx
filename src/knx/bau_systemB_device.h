/**
 * @copyright   Copyright (c) 2018-2022, nanosonde, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"
#include "bau_systemB.h"
#include "device_object.h"
#include "address_table_object.h"
#include "association_table_object.h"
#include "group_object_table_object.h"
#include "security_interface_object.h"
#include "application_program_object.h"
#include "application_layer.h"
#include "secure_application_layer.h"
#include "transport_layer.h"
#include "network_layer_device.h"
#include "data_link_layer.h"
#include "platform.h"
#include "memory.h"

class BauSystemBDevice : public BauSystemB
#ifdef KNX_GO_DIAGNOSTICS
    , public GoDiagnostics
#endif
{
  public:
    BauSystemBDevice(Platform& platform);
    void loop() override;
    bool configured() override;
    GroupObjectTableObject& groupObjectTable();
#ifdef USE_DATASECURE
    /** @brief Storage of the Data Secure counters (03_03_07 5.3.1 p.156); without it no secure frame is sent or taken. */
    void dataSecureCounterStorage(const SecureCounterStorage* storage) { _secIfObj.counterStorage(storage); }
    /** @brief A Tool Key is programmed: the FDSK is no longer in effect (03_05_01 6.1.4 p.324). Same test as toolKey(). */
    bool toolKeyProgrammed() { return _secIfObj.propertyData(PID_TOOL_KEY) != nullptr; }
#endif
#ifdef KNX_GO_DIAGNOSTICS
    void goDiagnosticsCommand(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override;
    void goDiagnosticsState(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) override;
    bool groupSenderAllowed(uint16_t source) override;
#endif

  protected:
    void softRestart() override;
    ApplicationLayer& applicationLayer() override;
#ifdef USE_DATASECURE
    void beforeSecureRestart(EraseCode eraseCode) override { _secIfObj.beforeRestart(eraseCode); }
    void afterSecureReset() override { _secIfObj.afterMasterReset(); }
#endif

    void groupValueWriteLocalConfirm(AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl,
                                     uint8_t* data, uint8_t dataLength, bool status) override;
    void groupValueReadLocalConfirm(AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl, bool status) override;
    void groupValueReadIndication(uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl) override;
    void groupValueReadAppLayerConfirm(uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl,
                                       uint8_t* data, uint8_t dataLength) override;
    void groupValueWriteIndication(uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl,
                                   uint8_t* data, uint8_t dataLength) override;

    void sendNextGroupTelegram();
    void updateGroupObject(GroupObject& go, uint8_t* data, uint8_t length);
#ifdef KNX_GO_DIAGNOSTICS
    void updateGroupObjectValue(GroupObject& go, uint8_t* data, uint8_t length);
    /** @brief After Diagnostic Mode (no application access, 03_05_01 4.4.1.1 2.a p.86): the held callback of the next GO, one per call. */
    void callbackHeldUpdate();
    uint16_t _ownTransmission = 0; // ASAP whose request goes out right now, its own indication comes back within the call
    uint16_t _heldNext = 0;        // next ASAP to look at for an update held in Diagnostic Mode; 0: nothing held
#endif
    /** @brief L_Data.con of a group request: within sendNextGroupTelegram()'s own request into _sendResult, else onto the GO. */
    void groupLocalConfirm(uint16_t asap, bool status);
    uint16_t _sendAsap = 0;             // ASAP sendNextGroupTelegram() is passing down, 0 outside the call
    ComFlag _sendResult = Transmitting; // its L_Data.con within the call; read only after it

    void doMasterReset(EraseCode eraseCode, uint8_t channel) override;
#ifdef USE_DATASECURE
    bool securityModeEnabled() override;
    void securityAccessFailure() override { _appLayer.accessFailure(); }
#endif

    AddressTableObject _addrTable;
    AssociationTableObject _assocTable;
    GroupObjectTableObject _groupObjTable;
    ApplicationProgramObject _appProgram2; // Application Program 2 (object type 4), index 5 in every device BAU
#ifdef USE_DATASECURE
    SecureApplicationLayer _appLayer;
    SecurityInterfaceObject _secIfObj;
#else
    ApplicationLayer _appLayer;
#endif
    TransportLayer _transLayer;
    NetworkLayerDevice _netLayer;

    bool _configured = true;

  private:
    /** @brief The stack's own flag change; Diagnostic Mode locks out only the application (03_05_01 4.4.1.1 2.a p.86). */
    static void stackFlag(GroupObject& go, ComFlag value)
    {
#ifdef KNX_GO_DIAGNOSTICS
        go.stackCommFlag(value);
#else
        go.commFlag(value);
#endif
    }
#ifdef KNX_GO_DIAGNOSTICS
    void goStatusValue(uint8_t serviceId, uint16_t asap, uint8_t* resultData, uint8_t& resultLength);
    void goSendOnAddress(uint8_t serviceId, uint8_t* info, uint8_t infoLength, uint8_t* resultData, uint8_t& resultLength);
#ifdef USE_DATASECURE
    /** @brief The PID 66 request is less secured than flags (A bit 0, C bit 1) ask, or flags is C only; counted as an access failure. */
    bool goSecurityRefused(uint8_t flags);
#endif
#endif
};
