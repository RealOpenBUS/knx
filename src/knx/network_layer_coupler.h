/**
 * @copyright   Copyright (c) 2018-2024, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include <stdint.h>
#include "knx_types.h"
#include "npdu.h"
#include "transport_layer.h"
#include "network_layer_entity.h"
#include "network_layer.h"
#include "knx_ip_counters.h"
#include "route_trace.h" // RouteReason always; RouteTrace only with OPENKNX_ROUTE_TRACE
#include "route_rules.h" // defines nothing unless KNX_IS_ROUTER is set
#include "coupler_hand_mode.h"
#include "route_guard.h" // defines nothing unless OPENKNX_ROUTE_TRACE is set

class DeviceObject;
class RouterObject;
#ifdef KNX_SEGMENT_COUPLER
class SegmentCoupler;
#endif
#ifdef KNX_SECURITY_PROXY
class ExtendedRouting;
class SecurityProxy;
#endif
class ApplicationProgramObject;
#ifdef KNX_LTE_ROUTING
class LteRoutingTableObject;
#endif

class NetworkLayerCoupler : public NetworkLayer
{
    friend class NetworkLayerEntity;

  public:
    NetworkLayerCoupler(DeviceObject& deviceObj, TransportLayer& layer);

    NetworkLayerEntity& getPrimaryInterface();
    NetworkLayerEntity& getSecondaryInterface();

    bool isRoutedIndividualAddress(uint16_t individualAddress, uint8_t srcIfIndex);

    bool isRoutedGroupAddress(uint16_t groupAddress, uint8_t sourceInterfaceIndex);

    void rtObjPrimary(RouterObject& rtObjPrimary); // Coupler model 2.0
    void rtObjSecondary(RouterObject& rtObjSecondary); // Coupler model 2.0
    void rtObj(RouterObject& rtObj); // Coupler model 1.x

    // from transport layer
    void dataIndividualRequest(AckType ack, uint16_t destination, HopCountType hopType, Priority priority, TPDU& tpdu) override;
    void dataGroupRequest(AckType ack, uint16_t destination, HopCountType hopType, Priority priority, TPDU& tpdu) override;
    void dataBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, TPDU& tpdu) override;
    void dataSystemBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, TPDU& tpdu) override;

    /** @brief The run state machine that may halt coupling; null leaves the coupler always routing. */
    void applicationProgramObject(ApplicationProgramObject& obj) { _appProgram = &obj; }
#ifdef KNX_LTE_ROUTING
    /** @brief Decides LTE-HEE frames (03_03_03 2.4.2.4.5.3 p.19); without it none is routed. */
    void lteObj(LteRoutingTableObject& obj) { _lteObj = &obj; }
#endif

    /** @brief Whether a local system broadcast response leaves as an IP system broadcast (03_02_06 4.3.5.3.1). */
    bool answerAsIpSbc() const { return _answerAsIpSbc; }
    void answerAsIpSbc(bool on) { _answerAsIpSbc = on; }

#ifdef KNX_IS_ROUTER
    /** @brief Interface of the broadcast passed up last: 0 primary, 1 secondary (the side a request came from). */
    uint8_t broadcastInterface() const { return _broadcastIfIdx; }
    /**
     * @brief The next broadcasts the local stack sends go out on this interface only, with hop count 0 if hopCountZero;
     *        kBothInterfaces restores both sides and the hop count of the request.
     */
    void broadcastOnlyOn(uint8_t ifIdx, bool hopCountZero = false)
    {
        _broadcastOnlyIf = ifIdx;
        _broadcastHopZero = hopCountZero;
    }
    static constexpr uint8_t kBothInterfaces = 0xFF;
#endif

#ifdef KNX_SEGMENT_COUPLER
    /** @brief Resources of a Segment Coupler; with a device address != 0 the coupler routes as one (AN195 2.3.3.1). */
    void segmentCoupler(SegmentCoupler& sc)
    {
        _segment = &sc;
        evaluateCouplerType();
    }
#endif
#ifdef KNX_SECURITY_PROXY
    /**
     * @brief Extended routing of the Security Proxy (AN192 2.2.2); null routes without it.
     * @details Asked once per frame in sendMsgHopCount(), after the normal routing conditions and the hop count, for
     *          individual frames and (system) broadcasts; group and LTE frames are not passed to it.
     */
    void extendedRouting(ExtendedRouting* er) { _extRouting = er; }
    /**
     * @brief Security Proxy for group frames (AN192 2.2.2.3 p.12); null routes them unchanged.
     * @details Asked in sendMsgHopCount() after the extended routing, for group frames to a group address other than 0000h.
     */
    void securityProxy(SecurityProxy* sp) { _secProxy = sp; }
#endif

    /** @brief Routing-decision counters (ours, not spec); null on builds that do not keep them. */
    void setCounters(KnxIpCounters* counters) { _counters = counters; }

    /** @brief Manual operation; its pass flags are read where the filter table and the locks decide. */
    CouplerHandMode& handMode() { return _hand; }
#ifdef OPENKNX_ROUTE_TRACE
    /** @brief The routing decisions of this coupler. Lives here because this is where they are made. */
    RouteTrace& routeTrace() { return _trace; }
    /** @brief Routing loop detection of this coupler. */
    RouteLoopGuard& routeLoopGuard() { return _loopGuard; }
#endif
#ifdef KNX_IS_ROUTER
    /** @brief Extra rules checked before the filter table; null leaves the decision to the filter table. */
    void routeRules(RouteRules* rules) { _rules = rules; }
#endif

  private:
    /** @brief Whether Stop holds the coupling, i.e. a frame carried from one interface to the other.
     *  @details Local delivery, own frames and the tunnelling path are never held, so the coupler stays
     *           reachable and is not silent on the sub line. */
    bool routingHalted() const;

    ApplicationProgramObject* _appProgram = nullptr;
    KnxIpCounters* _counters = nullptr;
    CouplerHandMode _hand;
#ifdef KNX_LTE_ROUTING
    LteRoutingTableObject* _lteObj = nullptr;
#endif
#ifdef OPENKNX_ROUTE_TRACE
    RouteTrace _trace;
    RouteLoopGuard _loopGuard;
#endif
#ifdef KNX_IS_ROUTER
    RouteRules* _rules = nullptr;
#endif

    enum CouplerType
    {
        // First, so that zeroed storage also reads as "no coupler address" rather than LineCoupler.
        // Nothing persists or transmits these values; they live inside this class only.
        UnknownCoupler,
        LineCoupler,
        BackboneCoupler,
        TP1Bridge,
        TP1Repeater
#ifdef KNX_SEGMENT_COUPLER
        , SegmentCouplerType
#endif
    };

    static constexpr uint8_t kPrimaryIfIndex = 0;
    static constexpr uint8_t kSecondaryIfIndex = 1;
    static constexpr uint8_t kLocalIfIndex = 99;

    // from entities
    void dataIndication(AckType ack, AddressType addType, uint16_t destination, FrameFormat format, NPDU& npdu,
                        Priority priority, uint16_t source, uint8_t srcIfIdx) override;
    void dataConfirm(AckType ack, AddressType addrType, uint16_t destination, FrameFormat format, Priority priority,
                     uint16_t source, NPDU& npdu, bool status, uint8_t srcIfIdx) override;
    void broadcastIndication(AckType ack, FrameFormat format, NPDU& npdu,
                             Priority priority, uint16_t source, uint8_t srcIfIdx) override;
    void broadcastConfirm(AckType ack, FrameFormat format, Priority priority, uint16_t source, NPDU& npdu, bool status, uint8_t srcIfIdx) override;
    void systemBroadcastIndication(AckType ack, FrameFormat format, NPDU& npdu,
                                   Priority priority, uint16_t source, uint8_t srcIfIdx) override;
    void systemBroadcastConfirm(AckType ack, FrameFormat format, Priority priority, uint16_t source, NPDU& npdu, bool status, uint8_t srcIfIdx) override;

    void routeDataIndividual(AckType ack, uint16_t destination, NPDU& npdu, Priority priority, uint16_t source, uint8_t srcIfIndex);
    /** @param why reason recorded for a frame this routes; group frames to a group address replace it with their own. */
#ifdef KNX_LTE_ROUTING
    /** @param lteDecided the LTE Address Routing Table already decided, the filter table is not consulted (2.4.2.4.5.3 p.19) */
    void sendMsgHopCount(AckType ack, AddressType addrType, uint16_t destination, NPDU& npdu, Priority priority,
                      SystemBroadcast broadcastType, uint8_t sourceInterfaceIndex, uint16_t source, RouteReason why, bool lteDecided = false);
#else
    void sendMsgHopCount(AckType ack, AddressType addrType, uint16_t destination, NPDU& npdu, Priority priority,
                      SystemBroadcast broadcastType, uint8_t sourceInterfaceIndex, uint16_t source, RouteReason why);
#endif
    /** @brief Routing condition of a group address under lcgrpconfig of the arrival side; why names the branch taken. */
    bool groupRouted(uint16_t groupAddress, uint8_t lcgrpconfig, RouteReason& why);
#ifdef OPENKNX_ROUTE_TRACE
    /** @brief Whether the sender's address belongs to the other side of the coupler; diagnosis only. */
    bool senderOnOtherSide(uint16_t source, uint8_t srcIfIndex);
    void traceDecision(RouteTrace::Decision dec, RouteReason why, uint8_t srcIfIndex, bool group, uint8_t hop,
                       uint16_t source, uint16_t destination, uint8_t rule = 0);
#endif

    /** @brief Records the interface a partner's frame to this device arrived on (03_03_03 2.4.2.4.1 b). */
    void noteArrival(uint16_t source, uint8_t srcIfIndex);
    /** @brief Interface the partner's last frame to this device arrived on, kLocalIfIndex if not held. */
    uint8_t arrivalInterface(uint16_t partner) const;

    void evaluateCouplerType();
    bool isGroupAddressInFilterTable(uint16_t groupAddress);
#ifdef KNX_TUNNELING
    bool isTunnelAddress(uint16_t destination);
#endif

    // Support a maximum of two physical interfaces for couplers
    NetworkLayerEntity _netLayerEntities[2];

    RouterObject* _rtObjPrimary {nullptr};
    RouterObject* _rtObjSecondary {nullptr};
    bool _answerAsIpSbc = false; // a local response produced while handling an IP system broadcast goes back as one
#ifdef KNX_SEGMENT_COUPLER
    SegmentCoupler* _segment = nullptr;
#endif
#ifdef KNX_SECURITY_PROXY
    ExtendedRouting* _extRouting = nullptr;
    SecurityProxy* _secProxy = nullptr;
#endif
#ifdef KNX_IS_ROUTER
    uint8_t _broadcastIfIdx = kPrimaryIfIndex;
    uint8_t _broadcastOnlyIf = kBothInterfaces;
    bool _broadcastHopZero = false;
#endif

    // Read on the acknowledge path from the first frame on, so it must not start out indeterminate.
    // The mask defaults (15.15.0 on 091A/2920, device_object.h) do carry a device part of 0 and take a
    // coupler branch, so this initialiser is the guard for the addresses that do not.
    CouplerType _couplerType = UnknownCoupler;
    uint16_t _currentAddress = 0;

    static_assert(KNX_COUPLER_ARRIVAL_SLOTS >= 1 && KNX_COUPLER_ARRIVAL_SLOTS <= 255, "KNX_COUPLER_ARRIVAL_SLOTS out of range");
    // (IA << 8) | (interface + 1), 0 = free; FIFO replacement, a known partner is refreshed in place. Loop context only.
    uint32_t _arrivals[KNX_COUPLER_ARRIVAL_SLOTS] = {};
    uint8_t _arrivalNext = 0;
};
