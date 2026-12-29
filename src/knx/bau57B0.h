#pragma once

#include "config.h"
#if MASK_VERSION == 0x57B0

#include "bau_systemB_device.h"
#include "ip_parameter_object.h"
#include "ip_data_link_layer.h"
#include "cemi_server_object.h"
#ifdef KNX_MEDIUM_RUNTIME
#include "knx_medium.h"
#include "tpuart_data_link_layer.h"
#endif

class Bau57B0 : public BauSystemBDevice, public DataLinkLayerCallbacks
#ifdef KNX_MEDIUM_RUNTIME
    , public ITpUartCallBacks
#endif
{
  public:
    Bau57B0(Platform& platform);
    void loop() override;
    bool networkChanged(bool afterOutage) override;
    bool enabled() override;
    void enabled(bool value) override;
    
    IpDataLinkLayer* getDataLinkLayer();
#ifdef KNX_MEDIUM_RUNTIME
    /** @brief Selects the data link layer and the mask version (07B0 on TP, else 57B0); call once, before enabled(true). */
    void selectMedium(KnxMedium medium);
    /** @brief The TP-UART data link layer, nullptr unless TP is selected. */
    TpUartDataLinkLayer* getTpDataLinkLayer();
#endif
  protected:
    using BauSystemB::getInterfaceObject; // keeps the index lookup of the base visible next to the override
    InterfaceObject* getInterfaceObject(ObjectType objectType, uint16_t objectInstance);

    void doMasterReset(EraseCode eraseCode, uint8_t channel) override;
  private:
    IpParameterObject _ipParameters;
    IpDataLinkLayer _dlLayer;
#ifdef KNX_MEDIUM_RUNTIME
    TPAckType isAckRequired(uint16_t address, bool isGrpAddr) override;
    TpUartDataLinkLayer _tpLayer;
#endif
#ifdef USE_CEMI_SERVER
    CemiServer _cemiServer;
    CemiServerObject _cemiServerObject;
#endif
};
#endif
