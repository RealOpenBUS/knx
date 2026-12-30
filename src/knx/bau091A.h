/**
 * @copyright   Copyright (c) 2019-2025, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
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
#ifdef KNX_SEGMENT_COUPLER
#include "segment_coupler.h"
#endif
#ifdef KNX_SECURITY_PROXY
#include "extended_routing.h"
#include "security_proxy.h"
#endif

#if defined(KNX_SEGMENT_COUPLER) && !defined(KNX_ROUTER_OBJECT_SECONDARY)
#error "KNX_SEGMENT_COUPLER needs KNX_ROUTER_OBJECT_SECONDARY: PID 5, 68 and 69 live in the second Router Object (AN195 2.4.2.1.2)"
#endif

class Bau091A : public BauSystemBCoupler, public ITpUartCallBacks, public DataLinkLayerCallbacks
{
  public:
    void domainAddressSerialNumberWriteIpIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, const uint8_t* ipDoA,
                                                    const uint8_t* knxSerialNumber) override;
#if defined(USE_DATASECURE) && defined(KNX_IP_SECURE_ROUTING)
    void domainAddressSerialNumberWriteIpSecureIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl,
                                                          const uint8_t* ipSecureDoA, const uint8_t* knxSerialNumber) override;
#endif
    void softRestart() override;
#ifdef KNX_TCP
    void beforePlatformRestart() override;
#endif
    void networkParameterReadIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint16_t objectType,
                                        uint8_t propertyId, const uint8_t* testInfo, uint16_t testInfoLength) override;
    using BauSystemB::memoryRoutingTableReadIndication;
    void memoryRoutingTableReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                                          uint16_t memoryAddress) override;
    void memoryRoutingTableWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                                           uint16_t memoryAddress, uint8_t* data) override;
    void routerStatusReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl) override;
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
    /** @brief KNXnet/IP Parameter Object, for the key and counter store of the application. */
    IpParameterObject& getIpParameters() { return _ipParameters; }

#ifdef OPENKNX_ROUTE_TRACE
    /** @brief Routing decisions of the coupler network layer. */
    RouteTrace& getRouteTrace() { return _netLayer.routeTrace(); }
    /** @brief Routing loop detection of the coupler network layer. */
    RouteLoopGuard& getRouteLoopGuard() { return _netLayer.routeLoopGuard(); }
#endif

#ifdef KNX_SEGMENT_COUPLER
    /** @brief Segment Coupler state and counters, for diagnostics. */
    const SegmentCoupler& getSegmentCoupler() const { return _segmentCoupler; }
#endif
#ifdef KNX_SECURITY_PROXY
    /** @brief Security Proxy state and counters, for diagnostics; no key leaves through it. */
    const SecurityProxy& getSecurityProxy() const { return _securityProxy; }
    /** @brief PID 80 and 82 of both sides, for diagnostics. */
    const ExtendedRouting& getExtendedRouting() const { return _extendedRouting; }
#ifdef KNX_LTE_ROUTING
    /** @brief PID 53 state, for diagnostics; no key leaves through it. */
    const ProxyZoneKeyTable& getProxyZoneKeys() const { return _zoneKeys; }
#endif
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
     * @details The BAU calls it itself in its first loop pass and on every change of these properties; a direct call holds
     *          until the next one. backboneKey nullptr: no key, a secured family then sends and takes nothing.
     * @return false: the family is secured but the unit is not running (no key, no mc_timer storage, or it is not ready yet:
     *         the unit then starts by itself once it is and the IP endpoint is up); no ROUTING_INDICATION leaves or is taken over IP until then.
     */
    bool secureRouting(const uint8_t backboneKey[16], uint16_t latencyTolerance, uint8_t syncLatencyFraction, bool secured, bool powerUp);
#endif
  protected:
    using BauSystemB::getInterfaceObject; // keeps the index lookup of the base visible next to the override
    InterfaceObject* getInterfaceObject(ObjectType objectType, uint16_t objectInstance);

    // For TP1 only
#ifdef KNX_LTE_ROUTING
    TPAckType isAckRequired(uint16_t address, bool isGrpAddr, uint8_t eff) override;
#else
    TPAckType isAckRequired(uint16_t address, bool isGrpAddr) override;
#endif
    bool refuseTunnelFrameToIp(CemiFrame& frame) override;

    void doMasterReset(EraseCode eraseCode, uint8_t channel) override;
#ifdef KNX_SEGMENT_COUPLER
    void propertyValueExtWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, ObjectType objectType,
                                         uint16_t objectInstance, uint16_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data,
                                         uint8_t length, bool confirmed) override;
#endif
  private:
#ifdef KNX_SEGMENT_COUPLER
    /** @brief NM_Coupler_Scan_Directed / _LocalSubnetwork (AN195 2.5.1.3, 03_05_02 2.23.5); false if not one. */
    bool couplerScanIndication(Priority priority, const SecurityControl& secCtrl, uint16_t objectType, uint8_t propertyId, const uint8_t* testInfo,
                               uint16_t testInfoLength);
    void sendDueCouplerScans();
    static bool segmentCommunicationImpossible(void* ctx, uint8_t side);

    /** @brief One pending NM_Coupler_Scan_Directed response per side of reception. */
    struct CouplerScanResponse
    {
        bool pending = false;
        uint32_t dueAt = 0;
        uint8_t testInfo[3] = {};
        SecurityControl secCtrl;
        Priority priority = SystemPriority; // of the request, the response takes it
    };
    CouplerScanResponse _couplerScan[2];
#endif
    /** @brief Track the KNX-fault bit of PID_KNXNETIP_DEVICE_STATE and emit M_PropInfo.ind on a change. */
    void updateDeviceState();
    /** @brief SNA read, server side (03_05_03 2.4.3); false if the request is no SNA read. */
    bool snaReadIndication(Priority priority, const SecurityControl& secCtrl, uint16_t objectType, uint8_t propertyId, const uint8_t* testInfo,
                           uint16_t testInfoLength);
    /** @brief SNA update on power-up and on IA change, SNA heartbeat (03_05_03 2.4.4-2.4.6); main loop. */
    void loopSna();
    /** @brief NM_NetworkParameter_Write_R of the own SNA on the secondary side, broadcast, hop count 0 (03_05_03 2.4.4 p.25). */
    void sendSnaUpdate();
    /** @brief One A_NetworkParameter_Write broadcast on one side only; hop count 0 or that of the Network Layer. */
    void networkParameterWriteOn(uint8_t side, bool hopCountZero, uint16_t objectType, uint8_t propertyId, uint8_t value);

    /** @brief PID 66 and the routing endpoint to the multicast address of a domain address write (its first 4 octets). */
    void routingMulticastAddress(const uint8_t* ipDoA);
#ifdef KNX_IP_SECURE_ROUTING
    /** @brief Routing family (05h) security version written as a PID 94 WriteServiceID 00h does it (03_08_09 2.3.1.5.4.1 p.40). */
    void routingSecurityVersion(uint8_t version);
    /** @brief PID 91, 94 (routing family), 95 and 96 to secureRouting(). */
    void applySecureRouting(bool powerUp);
    /** @brief First pass: the configuration of the start; then PID 91 while a secured family waits for it. */
    void loopSecureRouting();
    static void secureChanged(void* context, PropertyID id, uint8_t index);
    IpParameterObject::SecureChange _secureChangeNext = nullptr; // registered before, called after this one
    void* _secureChangeNextCtx = nullptr;
    bool _srtStartDue = true; // first loop pass: PID 94-96 restored, PID 91 loaded by the application
    bool _srtKeyWait = false; // routing secured without a written or loaded PID 91; loadKey() reports no change
#endif

    uint16_t _snaIa = 0;              // IA the SNA functions last saw
    bool _snaStarted = false;         // first loop pass done
    bool _snaPowerUpPending = false;  // SNA update on power-up waits for the TP bus
    uint32_t _snaHeartbeatDue = 0;    // millis() of the next SNA heartbeat

    KnxIpCounters _counters; // declared first: _ipParameters takes its address
    RouterObject _routerObj;
#ifdef KNX_ROUTER_OBJECT_SECONDARY
    RouterObjectSecondary _routerObjSecondary; // instance 2: secondary side (TP); not registered for NVM
#endif
#ifdef KNX_SEGMENT_COUPLER
    SegmentCoupler _segmentCoupler;
#endif
#ifdef KNX_SECURITY_PROXY
    ExtendedRouting _extendedRouting; // PID 80, 82, 83, 84 of both Router Objects (AN192 2.7.2 p.52)
    SecurityProxy _securityProxy;     // PID 81 of the primary Router Object and the group translation (AN192 2.2.2.3 p.12)
#endif
    IpParameterObject _ipParameters;
    RouteRules _routeRules;
#ifdef KNX_LTE_ROUTING
    LteRoutingTableObject _lteObj; // object type 7, 03_05_01 4.6; mandatory for 091Ah (06 Profiles A.3.1 p.151)
#ifdef KNX_SECURITY_PROXY
    ProxyZoneKeyTable _zoneKeys; // PID 53 of the LTE Address Routing Table Object (AN192 2.3.2.2 p.47)
#endif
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
