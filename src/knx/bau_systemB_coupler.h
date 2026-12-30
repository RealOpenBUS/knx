/**
 * @copyright   Copyright (c) 2018-2022, nanosonde, Thomas Kunze, croghostrider
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"
#include "bau_systemB.h"
#include "device_object.h"
#include "security_interface_object.h"
#include "application_program_object.h"
#include "router_object.h"
#include "application_layer.h"
#include "secure_application_layer.h"
#include "transport_layer.h"
#include "network_layer_coupler.h"
#include "data_link_layer.h"
#include "platform.h"
#include "memory.h"

class BauSystemBCoupler : public BauSystemB
{
  public:
    BauSystemBCoupler(Platform& platform);
    void loop() override;
    bool configured() override;

    /** @brief Manual operation of the coupler (filter table and locks bypassed for a limited time). */
    CouplerHandMode& handMode() { return _netLayer.handMode(); }
#ifdef USE_DATASECURE
    /** @brief Storage of the Data Secure counters (03_03_07 5.3.1 p.156); without it no secure frame is sent or taken. */
    void dataSecureCounterStorage(const SecureCounterStorage* storage) { _secIfObj.counterStorage(storage); }
    /** @brief A Tool Key is programmed: the FDSK is no longer in effect (03_05_01 6.1.4 p.324). Same test as toolKey(). */
    bool toolKeyProgrammed() { return _secIfObj.propertyData(PID_TOOL_KEY) != nullptr; }
#endif

  protected:
    void softRestart() override;
    ApplicationLayer& applicationLayer() override;
    bool answerAsIpSbc() const override { return _netLayer.answerAsIpSbc(); }
    void answerAsIpSbc(bool on) override { _netLayer.answerAsIpSbc(on); }

    void doMasterReset(EraseCode eraseCode, uint8_t channel) override;
#ifdef USE_DATASECURE
    bool securityModeEnabled() override;
    void securityAccessFailure() override { _appLayer.accessFailure(); }
    void beforeSecureRestart(EraseCode eraseCode) override { _secIfObj.beforeRestart(eraseCode); }
    void afterSecureReset() override { _secIfObj.afterMasterReset(); }
#endif

    Platform& _platform;

#ifdef USE_DATASECURE
    SecureApplicationLayer _appLayer;
    SecurityInterfaceObject _secIfObj;
#else
    ApplicationLayer _appLayer;
#endif
    TransportLayer _transLayer;
    NetworkLayerCoupler _netLayer;
    bool _configured = true;
};
