#pragma once

#include "config.h"
#if MASK_VERSION == 0x091A

#include "bau_systemB_coupler.h"
#include "router_object.h"
#include "ip_parameter_object.h"
#include "knx_ip_counters.h"
#include "ip_data_link_layer.h"
#include "tpuart_data_link_layer.h"
#include "cemi_server_object.h"
#include "ip_tunnel_server.h"
#ifdef KNX_LTE_ROUTING
#include "lte_routing_table_object.h"
#endif

class Bau091A : public BauSystemBCoupler, public ITpUartCallBacks, public DataLinkLayerCallbacks
{
  public:
    void domainAddressSerialNumberWriteIpIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, const uint8_t* ipDoA,
                                                    const uint8_t* knxSerialNumber) override;
    void softRestart() override;
#ifdef KNX_TCP
    void beforePlatformRestart() override;
#endif
    void networkParameterReadIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint16_t objectType,
                                        uint8_t propertyId, const uint8_t* testInfo, uint16_t testInfoLength) override;
    Bau091A(Platform& platform);
    void loop() override;
    bool networkChanged(bool afterOutage) override;
    bool enabled() override;
    void enabled(bool value) override;
    bool configured() override;

    /** @brief KNXnet/IP telegram counters (03_08_03) for diagnostics and the OAM console. */
    KnxIpCounters& getCounters() { return _counters; }

    /** @brief Router object, for reading the filter table in diagnostics. */
    RouterObject& getRouterObject() { return _routerObj; }

#ifdef OPENKNX_ROUTE_TRACE
    /** @brief Routing decisions of the coupler network layer. */
    RouteTrace& getRouteTrace() { return _netLayer.routeTrace(); }
    /** @brief Routing loop detection of the coupler network layer. */
    RouteLoopGuard& getRouteLoopGuard() { return _netLayer.routeLoopGuard(); }
#endif

    /** @brief Extra routing rules: ETS rules from PID_CUSTOM_ROUTE_RULES and the temporary ones. Main loop only. */
    RouteRules& getRouteRules() { return _routeRules; }

    IpDataLinkLayer* getPrimaryDataLinkLayer();
    TpUartDataLinkLayer* getSecondaryDataLinkLayer();

#ifdef KNX_TUNNELING
    IpTunnelServer& getIpTunnelServer() { return _ipTunnelServer; }
#endif
#ifdef OPENKNX_FTC_CLIENT
    // FTC fast-transfer flow control: read the TP transmit FIFO depth off the secondary (TP) link.
    uint16_t ftcTxQueueSize() override;
#endif
#ifdef KNX_IP_SECURE_ROUTING
    /** @brief Storage of mc_timer (03_08_09 2.2.4.2 p.36), kept by the application; set before secureRouting(). The unit
     *         starts only once the storage reports ready (nothing stored then reads as a first start). */
    void secureCounterStorage(const SecureCounterStorage* storage) { _dlLayerPrimary.secureRouting().counterStorage(storage); }
    /**
     * @brief PID 91, PID 95, PID 96 and the routing family of PID 94 (03_08_09 2.3.1 p.37-45) for the routing endpoint;
     *        powerUp at start-up (first TIMER_NOTIFY at a random time, 2.2.2.3.2.8 p.21), false after a change.
     * @return false: the family is secured but the unit is not running (no mc_timer storage, or it is not ready yet: the
     *         unit then starts by itself once it is and the IP endpoint is up); no ROUTING_INDICATION leaves or is taken over IP until then.
     */
    bool secureRouting(const uint8_t backboneKey[16], uint16_t latencyTolerance, uint8_t syncLatencyFraction, bool secured, bool powerUp);
#endif
  protected:
    using BauSystemB::getInterfaceObject; // keeps the index lookup of the base visible next to the override
    InterfaceObject* getInterfaceObject(ObjectType objectType, uint16_t objectInstance);

    // For TP1 only
    TPAckType isAckRequired(uint16_t address, bool isGrpAddr) override;
    bool refuseTunnelFrameToIp(CemiFrame& frame) override;

    void doMasterReset(EraseCode eraseCode, uint8_t channel) override;
  private:
    /** @brief Track the KNX-fault bit of PID_KNXNETIP_DEVICE_STATE and emit M_PropInfo.ind on a change. */
    void updateDeviceState();
    /** @brief SNA read, server side (03_05_03 2.4.3); false if the request is no SNA read. */
    bool snaReadIndication(const SecurityControl& secCtrl, uint16_t objectType, uint8_t propertyId, const uint8_t* testInfo,
                           uint16_t testInfoLength);
    /** @brief SNA update on power-up and on IA change, SNA heartbeat (03_05_03 2.4.4-2.4.6); main loop. */
    void loopSna();
    /** @brief NM_NetworkParameter_Write_R of the own SNA on the secondary side, broadcast, hop count 0 (03_05_03 2.4.4 p.25). */
    void sendSnaUpdate();
    /** @brief One A_NetworkParameter_Write broadcast on one side only; hop count 0 or that of the Network Layer. */
    void networkParameterWriteOn(uint8_t side, bool hopCountZero, uint16_t objectType, uint8_t propertyId, uint8_t value);

    uint16_t _snaIa = 0;              // IA the SNA functions last saw
    bool _snaStarted = false;         // first loop pass done
    bool _snaPowerUpPending = false;  // SNA update on power-up waits for the TP bus
    uint32_t _snaHeartbeatDue = 0;    // millis() of the next SNA heartbeat

    KnxIpCounters _counters; // declared first: _ipParameters takes its address
    RouterObject _routerObj;
#ifdef KNX_ROUTER_OBJECT_SECONDARY
    RouterObjectSecondary _routerObjSecondary; // instance 2: secondary side (TP); not registered for NVM
#endif
    IpParameterObject _ipParameters;
    RouteRules _routeRules;
#ifdef KNX_LTE_ROUTING
    LteRoutingTableObject _lteObj; // object type 7, 03_05_01 4.6; mandatory for 091Ah (06 Profiles A.3.1 p.151)
#endif
    IpDataLinkLayer _dlLayerPrimary;
    TpUartDataLinkLayer _dlLayerSecondary;
#ifdef USE_CEMI_SERVER
    CemiServer _cemiServer;
    CemiServerObject _cemiServerObject;
#endif
#ifdef KNX_TUNNELING
    IpTunnelServer _ipTunnelServer;
#endif
};
#endif
