/**
 * @copyright   Copyright (c) 2018-2025, nanosonde, Ing-Dom and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "network_layer_coupler.h"
#include "application_program_object.h"
#include "data_link_layer.h"
#include "device_object.h"
#include "router_object.h"
#include "tpdu.h"
#include "cemi_frame.h"
#include "bits.h"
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

NetworkLayerCoupler::NetworkLayerCoupler(DeviceObject &deviceObj,
                                         TransportLayer& layer) :
    NetworkLayer(deviceObj, layer),
    _netLayerEntities { {*this, kPrimaryIfIndex}, {*this, kSecondaryIfIndex} }
{
    evaluateCouplerType(); // records _currentAddress itself
}

NetworkLayerEntity& NetworkLayerCoupler::getPrimaryInterface()
{
    return _netLayerEntities[0];
}

NetworkLayerEntity& NetworkLayerCoupler::getSecondaryInterface()
{
    return _netLayerEntities[1];
}

bool NetworkLayerCoupler::routingHalted() const
{
    return _appProgram != nullptr && _appProgram->applicationStopped();
}

void NetworkLayerCoupler::rtObj(RouterObject& rtObj)
{
    _rtObjPrimary = &rtObj;
    _rtObjSecondary = nullptr;
}

void NetworkLayerCoupler::rtObjPrimary(RouterObject& rtObjPrimary)
{
    _rtObjPrimary = &rtObjPrimary;
}

void NetworkLayerCoupler::rtObjSecondary(RouterObject& rtObjSecondary)
{
    _rtObjSecondary = &rtObjSecondary;
}

void NetworkLayerCoupler::evaluateCouplerType()
{
    // Read once: this runs in the TP receive context (UART IRQ on RP2040, driver task on ESP32) while
    // the main loop may write the address, so three separate reads could disagree with each other.
    const uint16_t address = _deviceObj.individualAddress();

    // Recorded before the type is derived, on purpose: if the address changes in between, the stored one
    // is the older of the two and the next guard check evaluates again instead of latching a wrong role.
    // The callers only re-evaluate when the address differs from this, and without recording it here the
    // comparison stayed true after the first change and re-evaluated on every received frame.
    _currentAddress = address;

    // Check coupler mode
    if ((address & 0x00FF) == 0x00)
    {
        // Device is a router
        // Check if line coupler or backbone coupler
        if ((address & 0x0F00) == 0x0)
        {
            // Device is a backbone coupler -> individual address: x.0.0
            _couplerType = BackboneCoupler;
        }
        else
        {
            // Device is a line coupler -> individual address: x.y.0
            _couplerType = LineCoupler;
        }
    }
    else
    {
        // Not a coupler address: the device part is non-zero. Nothing of anyone else's is routed or
        // acknowledged; frames this device originates still go out, see routeDataIndividual(). Leaving the
        // member alone kept the previous type across a move to a device address.
#ifdef KNX_SEGMENT_COUPLER
        // AN195 2.3.3.1 p.9: Device Address != 0 -> by PID_COUPLER_TYPE; 091Ah has no TP1 Bridge or Repeater (NOTE 9 p.24),
        // so every value routes as Segment Coupler ("default" of the pseudo code). One write: the TP receive side reads it.
        _couplerType = (_segment != nullptr) ? SegmentCouplerType : UnknownCoupler;
#else
        _couplerType = UnknownCoupler;
#endif

        // Device is not a router, check if TP1 bridge or TP1 repeater
/*
      if (PID_L2_COUPLER_TYPE.BIT0 == 0)
      {
        //then Device is TP1 Bridge
        couplerType = TP1Bridge;
      }
      else
      {
          // Device is TP1 Repeater
          couplerType = TP1Repeater;
      }
*/
    }
}

bool NetworkLayerCoupler::isGroupAddressInFilterTable(uint16_t groupAddress)
{
    if (_rtObjSecondary == nullptr)
        return (_rtObjPrimary!= nullptr) ? _rtObjPrimary->isGroupAddressInFilterTable(groupAddress) : false;
    else
    {
        return _rtObjSecondary->isGroupAddressInFilterTable(groupAddress);
    }
}

bool NetworkLayerCoupler::isRoutedGroupAddress(uint16_t groupAddress, uint8_t sourceInterfaceIndex)
{
    // Manual operation passes every group address in both directions; the TP acknowledge follows (Bau091A::isAckRequired).
    if (_hand.passGroup())
        return true;

    uint8_t lcgrpconfig = LCGRPCONFIG::GROUP_6FFFROUTE | LCGRPCONFIG::GROUP_7000UNLOCK | LCGRPCONFIG::GROUP_REPEAT; // default value from spec. in case prop is not availible.
    Property* prop_lcgrpconfig;

    if(sourceInterfaceIndex == kPrimaryIfIndex) // direction Prim -> Sec ( e.g. IP -> TP)
        prop_lcgrpconfig = _rtObjPrimary->property(PID_MAIN_LCGRPCONFIG);
    else // direction Sec -> Prim ( e.g. TP -> IP)
        prop_lcgrpconfig = _rtObjPrimary->property(PID_SUB_LCGRPCONFIG);
    if(prop_lcgrpconfig)
        prop_lcgrpconfig->read(lcgrpconfig);

    RouteReason why;
    return groupRouted(groupAddress, lcgrpconfig, why);
}

bool NetworkLayerCoupler::groupRouted(uint16_t groupAddress, uint8_t lcgrpconfig, RouteReason& why)
{
    // 03_05_01 4.5.6 p.93-94: bits 0-1 main groups 0-13, bits 2-3 main groups 14-31; 1 route all, 2 lock, 3 by the
    // filter table. 0 is routed like 1, as the former switch did in its default branch.
    const uint8_t mode = (groupAddress < 0x7000) ? (lcgrpconfig & LCGRPCONFIG::GROUP_6FFF)
                                                 : (uint8_t)((lcgrpconfig & LCGRPCONFIG::GROUP_7000) >> 2);
    if (mode == LCGRPCONFIG::GROUP_6FFFLOCK) // bits 2-3 shifted down read the same as bits 0-1
    {
        why = RouteReason::GroupLocked;
        return false;
    }
    if (mode == LCGRPCONFIG::GROUP_6FFFROUTE)
    {
        why = RouteReason::FilterTable;
        return isGroupAddressInFilterTable(groupAddress);
    }
    why = RouteReason::GroupUnlocked;
    return true;
}

bool NetworkLayerCoupler::isRoutedIndividualAddress(uint16_t individualAddress, uint8_t srcIfIndex)
{
    // TODO: improve: we have to be notified about anything that might affect routing decision
    // Ugly: we could ALWAYS evaluate coupler type for every received frame
    if (_currentAddress != _deviceObj.individualAddress())
    {
        evaluateCouplerType();
    }

    // See KNX spec.: Network Layer (03/03/03) and AN161 (Coupler model 2.0)
    /*
        * C  hop count value contained in the N-protocol header
        * D  low order octet of the Destination Address, i.e. Device Address part
        * G  Group Address
        * SD low nibble of high order octet plus low order octet, i.e. Line Address + Device Address
        * Z  high nibble of high order octet of the Destination Address, i.e. Area Address
        * ZS high order octet of the Destination Address, i.e. hierarchy information part: Area Address + Line Address
    */
    uint16_t ownSNA = _deviceObj.individualAddress() & 0xFF00; // Own subnetwork address (area + line)
    uint16_t ownAA = _deviceObj.individualAddress() & 0xF000;  // Own area address
    uint16_t ZS = individualAddress & 0xFF00;                        // destination subnetwork address (area + line)
    uint16_t Z = individualAddress & 0xF000;                         // destination area address


    if (_couplerType == LineCoupler)
    {
        // Main line to sub line routing
        if (srcIfIndex == kPrimaryIfIndex)
        {
            if (ZS != ownSNA)
            {
                // IGNORE_TOTALLY
                return false;
            }
            return true;
        }
        else if (srcIfIndex == kSecondaryIfIndex) // Sub line to main line routing
        {
            if (ZS != ownSNA)
            {
                // ROUTE_XXX
                return true;
            }
            else
            {
                return false;
            }
        }
        else
        {
            //not from primiary not from sec if, should not happen
            return false;
        }
    }
    else if (_couplerType == BackboneCoupler)
    {
        // Backbone line to main line routing
        if (srcIfIndex == kPrimaryIfIndex)
        {
            if (Z != ownAA)
            {
                return false;
            }

            return true;
        }
        else  if (srcIfIndex == kSecondaryIfIndex)         // Main line to backbone line routing
        {
            if (Z != ownAA)
            {
                return true;
            }
            else
            {
                return false;
            }
        }
        else
        {
            //not from primiary not from sec if, should not happen
            return false;
        }
    }
#ifdef KNX_SEGMENT_COUPLER
    else if (_couplerType == SegmentCouplerType)
    {
        if (srcIfIndex != kPrimaryIfIndex && srcIfIndex != kSecondaryIfIndex)
            return false;
        return _segment->routesIndividual(individualAddress, _deviceObj.individualAddress(), srcIfIndex == kPrimaryIfIndex);
    }
#endif
    else
    {
        // No coupler type: the device address carries a device part, so this is not a coupler (yet).
        // Routing nothing is the safe verdict - Bau091A::isAckRequired reads it, and a wrong "routed"
        // here puts an L2 acknowledge on TP for a device that never received the telegram.
        return false;
    }
}

#ifdef KNX_SECURITY_PROXY
/** @brief True for an S-A PDU with SCF.SBC set (03_03_07 Table 7 p.153); the SCF octet is not encrypted. */
static bool isSecureSbcFlag(APDU& apdu)
{
    return apdu.length() >= 2 && apdu.type() == SecureService && (apdu.data()[1] & 0x08) != 0;
}
#endif

#ifdef KNX_LTE_ROUTING
void NetworkLayerCoupler::sendMsgHopCount(AckType ack, AddressType addrType, uint16_t destination, NPDU& npduIn, Priority priority,
                                          SystemBroadcast broadcastType, uint8_t sourceInterfaceIndex, uint16_t source, RouteReason why,
                                          bool lteDecided)
#else
void NetworkLayerCoupler::sendMsgHopCount(AckType ack, AddressType addrType, uint16_t destination, NPDU& npduIn, Priority priority,
                                          SystemBroadcast broadcastType, uint8_t sourceInterfaceIndex, uint16_t source, RouteReason why)
#endif
{
    // Route from a copy. The caller's frame belongs to the receive path and can still be used after this
    // returns: dataRequestFromTunnel() hands the same object to the local stack and then to the line, so
    // decrementing the hop count and setting the repeat flag for the OTHER medium here changed what the
    // incoming side transmitted. The copy lives until the send below has serialized it, which every
    // medium does before returning. Same idiom as dataBroadcastRequest() further down.
    CemiFrame outFrame(npduIn.frame());
    NPDU& npdu = outFrame.npdu();

    uint8_t interfaceIndex = (sourceInterfaceIndex == kSecondaryIfIndex) ? kPrimaryIfIndex : kSecondaryIfIndex;
#ifdef KNX_SEGMENT_COUPLER
    // decided by PID_DA_FILTER_TABLE or the temporary IA: a device of the own subnetwork (AN195 2.3.3.2.2.2/3 p.12-13); counted when routed
    const bool segmentTable = why == RouteReason::IndividualTopology && _couplerType == SegmentCouplerType &&
                              ((destination ^ _deviceObj.individualAddress()) & 0xFF00) == 0;
#endif
#ifdef OPENKNX_ROUTE_TRACE
    // Read before the decrement below, otherwise a forwarded telegram would be recorded one hop short
    // and a loop would not line up as 6,5,4...0 in the list.
    const uint8_t hopIn = npdu.hopCount();
    const bool traceGroup = (addrType == AddressType::GroupAddress);

    // Before any routing decision: a blocked sender is dropped, a copy of a group telegram routed shortly before
    // is recognised by its lower hop count.
    static_assert(APDU_TPDU_DIFF == 0, "the TPDU starts one octet before APDU::data()");
    RouteLoopGuard::Seen loopSeen;
    if (_loopGuard.arrival(loopSeen, traceGroup, source, destination, npduIn.frame().apdu().data() - 1,
                           (uint16_t)(npduIn.octetCount() + 1), hopIn))
    {
        if (_counters != nullptr)
        {
            if (interfaceIndex == kPrimaryIfIndex)
                _counters->incrementFilteredToIp();
            else
                _counters->incrementFilteredToKnx();
        }
        traceDecision(RouteTrace::FILTERED, RouteReason::Loop, sourceInterfaceIndex, traceGroup, hopIn, source, destination);
        return;
    }
#endif

    uint8_t lcconfig = LCCONFIG::PHYS_FRAME_ROUT | LCCONFIG::PHYS_REPEAT | LCCONFIG::BROADCAST_REPEAT | LCCONFIG::GROUP_IACK_ROUT | LCCONFIG::PHYS_IACK_NORMAL; // default value from spec. in case prop is not availible.
    uint8_t lcgrpconfig = LCGRPCONFIG::GROUP_6FFFROUTE | LCGRPCONFIG::GROUP_7000UNLOCK | LCGRPCONFIG::GROUP_REPEAT; // default value from spec. in case prop is not availible.
    Property* prop_lcgrpconfig;
    Property* prop_lcconfig;

    if(sourceInterfaceIndex == kPrimaryIfIndex) // direction Prim -> Sec ( e.g. IP -> TP)
    {
        prop_lcgrpconfig = _rtObjPrimary->property(PID_MAIN_LCGRPCONFIG);
        prop_lcconfig = _rtObjPrimary->property(PID_MAIN_LCCONFIG);
    }
    else // direction Sec -> Prim ( e.g. TP -> IP)
    {
        prop_lcgrpconfig = _rtObjPrimary->property(PID_SUB_LCGRPCONFIG);
        prop_lcconfig = _rtObjPrimary->property(PID_SUB_LCCONFIG);
    }
    if(prop_lcgrpconfig)
        prop_lcgrpconfig->read(lcgrpconfig);

    if(prop_lcconfig)
        prop_lcconfig->read(lcconfig);
    
    // Manual operation passes its frame class past the extra rules, the group locks and the filter table. An individual
    // frame was passed by routeDataIndividual() already; an LTE frame keeps the decision of the LTE table.
#ifdef KNX_LTE_ROUTING
    const bool handPass = (addrType == AddressType::GroupAddress && destination != 0) ? (!lteDecided && _hand.passGroup())
                                                                                      : (addrType == AddressType::IndividualAddress && why == RouteReason::Hand);
#else
    const bool handPass = (addrType == AddressType::GroupAddress && destination != 0) ? _hand.passGroup()
                                                                                      : (addrType == AddressType::IndividualAddress && why == RouteReason::Hand);
#endif
    if (handPass)
        why = RouteReason::Hand;

    // Extra rules before the filter table, first match decides: a deny ends here, an allow skips the filter table only.
    bool ruleAllows = false;
#ifdef OPENKNX_ROUTE_TRACE
    uint8_t traceRule = 0;
#endif
#ifdef KNX_IS_ROUTER
#ifdef KNX_LTE_ROUTING
    // an LTE-HEE frame is decided by the LTE Address Routing Table alone; its zone address is no group address of a rule
    if (!handPass && !lteDecided && _rules != nullptr && _rules->active())
#else
    if (!handPass && _rules != nullptr && _rules->active())
#endif
    {
        uint16_t ruleId = 0;
        const RouteRules::Verdict verdict = _rules->check(interfaceIndex == kPrimaryIfIndex, addrType == AddressType::GroupAddress,
                                                          source, destination, npdu, ruleId);
        if (verdict == RouteRules::Deny)
        {
            if (_counters != nullptr)
            {
                if (interfaceIndex == kPrimaryIfIndex)
                    _counters->incrementFilteredToIp();
                else
                    _counters->incrementFilteredToKnx();
            }
#ifdef OPENKNX_ROUTE_TRACE
            traceDecision(RouteTrace::FILTERED, RouteReason::Rule, sourceInterfaceIndex, traceGroup, hopIn, source, destination,
                          (uint8_t)ruleId);
#endif
            return;
        }
        if (verdict == RouteRules::Allow)
        {
            ruleAllows = true;
            why = RouteReason::Rule;
#ifdef OPENKNX_ROUTE_TRACE
            traceRule = (uint8_t)ruleId;
#endif
        }
    }
#endif

#ifdef KNX_LTE_ROUTING
    if(addrType == AddressType::GroupAddress && destination != 0 && !lteDecided && !ruleAllows && !handPass)
#else
    if(addrType == AddressType::GroupAddress && destination != 0 && !ruleAllows && !handPass) // destination == 0 means broadcast and must not be filtered with the GroupAddresses
#endif
    {
        // Decided on the lcgrpconfig read above, so the reason belongs to the same read as the verdict.
        if(!groupRouted(destination, lcgrpconfig, why))
        {
            if (_counters != nullptr)
            {
                // interfaceIndex is the side it would have gone to -- dropped by design, not lost.
                if (interfaceIndex == kPrimaryIfIndex)
                    _counters->incrementFilteredToIp();
                else
                    _counters->incrementFilteredToKnx();
            }
#ifdef OPENKNX_ROUTE_TRACE
            if (why == RouteReason::FilterTable)
            {
                // The lookup answers false for a table that is not Loaded too; told apart here, on the drop path only.
                RouterObject* ft = (_rtObjSecondary != nullptr) ? _rtObjSecondary : _rtObjPrimary;
                if (ft != nullptr && ft->loadState() != LS_LOADED)
                    why = RouteReason::FilterTableUnloaded;
            }
            traceDecision(RouteTrace::FILTERED, why, sourceInterfaceIndex, traceGroup, hopIn, source, destination);
#endif
            return; // drop;
        }
    }


    // Track whether the RF override applied: the else has to hang off the inner if, or a secondary to
    // primary frame is forwarded with its hop count untouched whenever the override does not apply.
    bool hopCountFromRouterObject = false;
    if ((_rtObjPrimary != nullptr) && (_rtObjSecondary != nullptr) && (sourceInterfaceIndex == kSecondaryIfIndex))
    {
        DptMedium mediumType = getSecondaryInterface().mediumType();
        if (mediumType == DptMedium::KNX_RF) // Probably also KNX_PL110, but this is not specified, PL110 is also an open medium
        {
            uint16_t hopCount = 0;
            if (_rtObjPrimary->property(PID_HOP_COUNT)->read(hopCount) == 1)
            {
                npdu.hopCount(hopCount);
                hopCountFromRouterObject = true;
            }
        }
    }

    if (!hopCountFromRouterObject) // Normal hopCount between main and sub line and vice versa
    {
        if (npdu.hopCount() == 0)
        {
            // IGNORE_ACKED -- the telegram has used up its couplers. Nothing counted this before, so a
            // loop or a too-deep topology was invisible.
            if (_counters != nullptr)
            {
                if (interfaceIndex == kPrimaryIfIndex)
                    _counters->incrementHopCountToIp();
                else
                    _counters->incrementHopCountToKnx();
            }
#ifdef OPENKNX_ROUTE_TRACE
            traceDecision(RouteTrace::HOPCOUNT, RouteReason::HopCount, sourceInterfaceIndex, traceGroup, 0, source, destination);
#endif
            return;
        }
        // ROUTE_DECREMENTED for hop count 1..7 (post-AN189: a hop-count-7 telegram no longer bypasses the filter table)
        npdu.hopCount(npdu.hopCount() - 1);
    }

#ifdef KNX_SECURITY_PROXY
    // Extended routing of the Security Proxy (AN192 2.2.2) on top of the normal routing conditions; manual operation and
    // route rules do not pass it (2.2.2.3 p.11). Group frames are not its matter, an LTE frame neither.
#ifdef KNX_LTE_ROUTING
    const bool proxyFrame = !(addrType == AddressType::GroupAddress && (destination != 0 || lteDecided));
#else
    const bool proxyFrame = !(addrType == AddressType::GroupAddress && destination != 0);
#endif
    if (_extRouting != nullptr && proxyFrame)
    {
        // The class comes from the frame (AN192 2.2.2.6 p.19), not from PID 120: the APCI mark of broadcastIndication(), or SCF.SBC
        // of an S-A PDU, which is plaintext and tells the coupler the mode (03_03_07 NOTE 21 p.152, Table 7 p.153).
        ExtendedRouting::FrameClass cls = ExtendedRouting::FrameClass::Ptp;
        if (addrType == AddressType::GroupAddress)
            cls = (npduIn.frame().systemBroadcast() == SysBroadcast || isSecureSbcFlag(npduIn.frame().apdu())) ? ExtendedRouting::FrameClass::Sbc
                                                                                                             : ExtendedRouting::FrameClass::Bc;
        const ExtendedRouting::Side to = interfaceIndex == kPrimaryIfIndex ? ExtendedRouting::Side::Primary : ExtendedRouting::Side::Secondary;
        if (!_extRouting->routes(to, cls, source, destination))
        {
            if (_counters != nullptr)
            {
                if (interfaceIndex == kPrimaryIfIndex)
                    _counters->incrementFilteredToIp();
                else
                    _counters->incrementFilteredToKnx();
            }
#ifdef OPENKNX_ROUTE_TRACE
            traceDecision(RouteTrace::FILTERED, RouteReason::Proxy, sourceInterfaceIndex, traceGroup, hopIn, source, destination);
#endif
            return;
        }
    }
    // Security Proxy (AN192 2.2.2.3 p.12, 2.2.2.4 p.14): a routed group frame goes on unchanged, translated or not at all
    bool proxied = false;
    if (_secProxy != nullptr && !proxyFrame)
    {
#ifdef KNX_LTE_ROUTING
        const bool lte = lteDecided;
#else
        const bool lte = false;
#endif
        const SecurityProxy::Verdict verdict = _secProxy->group(sourceInterfaceIndex == kPrimaryIfIndex, npdu, source, destination, lte);
        if (verdict == SecurityProxy::Verdict::Block)
        {
            if (_counters != nullptr)
            {
                if (interfaceIndex == kPrimaryIfIndex)
                    _counters->incrementFilteredToIp();
                else
                    _counters->incrementFilteredToKnx();
            }
#ifdef OPENKNX_ROUTE_TRACE
            traceDecision(RouteTrace::FILTERED, RouteReason::Proxy, sourceInterfaceIndex, traceGroup, hopIn, source, destination);
#endif
            return;
        }
        proxied = verdict == SecurityProxy::Verdict::Translated;
    }
#endif

    // Use other interface
#ifdef KNX_LOG_COUPLER
    if (sourceInterfaceIndex == 0)
        print("Routing from P->S: ");
    else
        print("Routing from S->P: ");
    print(source, HEX); print(" -> "); print(destination, HEX);
    print(" - ");
    npdu.frame().apdu().printPDU();
#endif

    //evaluiate PHYS_REPEAT, BROADCAST_REPEAT and GROUP_REPEAT
    bool doNotRepeat = false;
    // A broadcast arrives as GroupAddress with destination 0, so this multicast clause has to exclude it:
    // 03_05_01 4.5.5 p.93 assigns broadcast to BROADCAST_REPEAT, 4.5.6 p.94 multicast to GROUP_REPEAT.
#ifdef KNX_LTE_ROUTING
    // an LTE-HEE frame is a multicast for any zone address, 0000h included
    if((addrType == AddressType::GroupAddress && (destination != 0 || lteDecided) && !(lcgrpconfig & LCGRPCONFIG::GROUP_REPEAT)) ||
       (addrType == AddressType::IndividualAddress && !(lcconfig & LCCONFIG::PHYS_REPEAT)) ||
       (addrType == AddressType::GroupAddress && destination == 0 && !lteDecided && !(lcconfig & LCCONFIG::BROADCAST_REPEAT)))
#else
    if((addrType == AddressType::GroupAddress && destination != 0 && !(lcgrpconfig & LCGRPCONFIG::GROUP_REPEAT)) ||
       (addrType == AddressType::IndividualAddress && !(lcconfig & LCCONFIG::PHYS_REPEAT)) ||
       (addrType == AddressType::GroupAddress && destination == 0 && !(lcconfig & LCCONFIG::BROADCAST_REPEAT)))
#endif
        doNotRepeat = true;
    
    if (_counters != nullptr)
    {
        if (interfaceIndex == kPrimaryIfIndex)
            _counters->incrementRoutedToIp();
        else
            _counters->incrementRoutedToKnx();
    }
#ifdef KNX_SEGMENT_COUPLER
    if (segmentTable)
        _segment->countRouted(interfaceIndex == kPrimaryIfIndex);
#endif

#ifdef KNX_IS_ROUTER
    // dataConfirm() takes a con of the device IA as one of the transport layer; this frame is another sender's (a tunnel client)
    const bool foreign = source == _deviceObj.individualAddress();
    if (foreign)
        _netLayerEntities[interfaceIndex].dataLinkLayer().foreignSend(true);
#endif
#ifdef OPENKNX_ROUTE_TRACE
    _loopGuard.routed(loopSeen, source, destination, npdu.hopCount());
    // Recorded after the send: a frame the other side refused (full queue, no memory, not ready) shows as such.
#ifdef KNX_SECURITY_PROXY
    // a translated frame leaves from the proxy's buffer, which is overwritten after the send
    const bool sent = _netLayerEntities[interfaceIndex].sendDataRequest(proxied ? _secProxy->frame() : npdu, ack, destination,
                                                                        proxied ? _secProxy->source() : source, priority, addrType, broadcastType, doNotRepeat);
    if (proxied)
        _secProxy->sent();
#else
    const bool sent = _netLayerEntities[interfaceIndex].sendDataRequest(npdu, ack, destination, source, priority, addrType, broadcastType, doNotRepeat);
#endif
    traceDecision(sent ? RouteTrace::ROUTED : RouteTrace::NOT_SENT, sent ? why : RouteReason::NotSent, sourceInterfaceIndex,
                  traceGroup, hopIn, source, destination, sent ? traceRule : (uint8_t)0);
#else
    (void)why;
#ifdef KNX_SECURITY_PROXY
    _netLayerEntities[interfaceIndex].sendDataRequest(proxied ? _secProxy->frame() : npdu, ack, destination, proxied ? _secProxy->source() : source,
                                                      priority, addrType, broadcastType, doNotRepeat);
    if (proxied)
        _secProxy->sent();
#else
    _netLayerEntities[interfaceIndex].sendDataRequest(npdu, ack, destination, source, priority, addrType, broadcastType, doNotRepeat);
#endif
#endif
#ifdef KNX_IS_ROUTER
    if (foreign)
        _netLayerEntities[interfaceIndex].dataLinkLayer().foreignSend(false);
#endif
}

#ifdef OPENKNX_ROUTE_TRACE
bool NetworkLayerCoupler::senderOnOtherSide(uint16_t source, uint8_t srcIfIndex)
{
    const uint16_t own = _deviceObj.individualAddress();
    // No coupler address, so no sides; the unprogrammed router's "line" 15.15 is no part of the installation.
    if ((own & 0x00FF) != 0 || own == KNX_UNCONFIGURED_ADDRESS)
        return false;
    // Same scope as routeDataIndividual(): x.0.0 holds its area below, x.y.0 its line.
    const uint16_t mask = ((own & 0x0F00) == 0x0) ? 0xF000 : 0xFF00;
    const bool below = (source & mask) == (own & mask);
    if (srcIfIndex == kPrimaryIfIndex)
        return below;
#ifdef KNX_TUNNELING
    // A tunnel client's frames enter on the secondary side with its tunnel IA, whatever line ETS gave it.
    if (!below && isTunnelAddress(source))
        return false;
#endif
    return !below;
}

void NetworkLayerCoupler::traceDecision(RouteTrace::Decision dec, RouteReason why, uint8_t srcIfIndex, bool group, uint8_t hop,
                                        uint16_t source, uint16_t destination, uint8_t rule)
{
    _trace.record(dec, why, srcIfIndex == kSecondaryIfIndex, group, hop, source, destination, senderOnOtherSide(source, srcIfIndex), rule);
}
#endif

// TODO: for later: improve by putting routing algorithms in its own class/functions and only instantiate required algorithm (line vs. coupler)
// TODO: we could also do the sanity checks here, i.e. check if sourceAddress is really coming in from correct srcIfIdx, etc. (see PID_COUPL_SERV_CONTROL: EN_SNA_INCONSISTENCY_CHECK)
void NetworkLayerCoupler::routeDataIndividual(AckType ack, uint16_t destination, NPDU& npdu, Priority priority, uint16_t source, uint8_t srcIfIndex)
{
    //print("NetworkLayerCoupler::routeDataIndividual dest 0x");
    //print(destination, HEX);
    //print(" own addr 0x");
    //println(_deviceObj.individualAddress(), HEX);

    // Read once: on ESP32 the receive side is a task, not an interrupt, so the address can change while
    // this runs and separate reads could disagree with each other.
    const uint16_t ownAddress = _deviceObj.individualAddress();

    // Same guard as in isRoutedIndividualAddress(): the interface decision below reads _couplerType, and
    // a frame addressed to the device itself returns just after this point, so this path can be reached
    // without that one ever having refreshed the type - an address written over IP would otherwise be
    // acted on with the previous role.
    if (_currentAddress != ownAddress)
        evaluateCouplerType();

    if(destination == ownAddress)
    {
        // FORWARD_LOCALLY
        //println("NetworkLayerCoupler::routeDataIndividual locally");
        if (srcIfIndex != kLocalIfIndex)
            noteArrival(source, srcIfIndex);
        HopCountType hopType = KNX_ANSWER_HOPTYPE(npdu);
        _transportLayer.dataIndividualIndication(destination, hopType, priority, source, npdu.tpdu());
        return;
    }

    // Local to main or sub line
    if (srcIfIndex == kLocalIfIndex)
    {
        // Which interface carries a frame THIS device originated. Unlike isRoutedIndividualAddress(), which
        // decides whether to carry someone else's frame, this must name an interface in every role -
        // dropping it left the device acknowledging on layer 2 and then answering nothing.
        // The mask is derived from the address as DataLinkLayer::isRoutedPA() does it, so the two
        // address-derived topology rules cannot contradict each other: x.0.0 area mask, x.y.0 subnet mask.
        // A Segment Coupler takes PID_DA_FILTER_TABLE while it counts, as isRoutedPA() does.
        const uint16_t ownMask = ((ownAddress & 0x0F00) == 0x0) ? 0xF000 : 0xFF00;
        const uint16_t netaddr = ownAddress & ownMask;
        const uint16_t Z = destination & ownMask;

        // if destination is not within our scope then send via primary interface, else via secondary interface
        uint8_t destIfidx = (Z != netaddr) ? kPrimaryIfIndex : kSecondaryIfIndex;
#ifdef KNX_SEGMENT_COUPLER
        // AN195 Figure 2 p.16: the side of a device address is in PID_DA_FILTER_TABLE, as routed P->S (2.3.3.2.2.2 p.12)
        if (_couplerType == SegmentCouplerType && _segment->tableLoaded())
            destIfidx = _segment->routesIndividual(destination, ownAddress, true) ? kSecondaryIfIndex : kPrimaryIfIndex;
#endif

        // 03_03_03 2.4.2.4.1 b: a partner is answered on the interface its request arrived on, whatever its address.
        const uint8_t arrivalIfidx = arrivalInterface(destination);
        if (arrivalIfidx != kLocalIfIndex)
            destIfidx = arrivalIfidx;

#ifndef KNX_ROUTING_BC_DC
#ifdef KNX_TUNNELING
        if(destIfidx == kPrimaryIfIndex)
            if(isTunnelAddress(destination))
                destIfidx = kSecondaryIfIndex;
#endif
        //print("NetworkLayerCoupler::routeDataIndividual local to s or p: ");
        //println(destIfidx);
        _netLayerEntities[destIfidx].sendDataRequest(npdu, ack, destination, source, priority, AddressType::IndividualAddress, Broadcast);
#else
        _netLayerEntities[kPrimaryIfIndex].sendDataRequest(npdu, ack, destination, source, priority, AddressType::IndividualAddress, Broadcast);
        _netLayerEntities[kSecondaryIfIndex].sendDataRequest(npdu, ack, destination, source, priority, AddressType::IndividualAddress, Broadcast, (destIfidx == kPrimaryIfIndex)); // no-repeat request towards TP when the "real" destination is primary; fillTelegramTP sends r = 1 regardless
#endif
        return;
    }

    // Past this point the frame is someone else's; ours and our own returned above.
    if (routingHalted())
    {
#ifdef OPENKNX_ROUTE_TRACE
        traceDecision(RouteTrace::HALTED, RouteReason::Halted, srcIfIndex, false, npdu.hopCount(), source, destination);
#endif
        return;
    }

    // Manual operation: routed as with PHYS_FRAME_UNLOCK; the TP acknowledge keeps the topology rule.
    if (_hand.passIndividual())
    {
        sendMsgHopCount(ack, AddressType::IndividualAddress, destination, npdu, priority, Broadcast, srcIfIndex, source,
                        RouteReason::Hand);
        return;
    }

    uint8_t lcconfig = LCCONFIG::PHYS_FRAME_ROUT | LCCONFIG::PHYS_REPEAT | LCCONFIG::BROADCAST_REPEAT | LCCONFIG::GROUP_IACK_ROUT | LCCONFIG::PHYS_IACK_NORMAL; // default value from spec. in case prop is not availible.
    Property* prop_lcconfig;
    if(srcIfIndex == kPrimaryIfIndex) // direction Prim -> Sec ( e.g. IP -> TP)
        prop_lcconfig = _rtObjPrimary->property(PID_MAIN_LCCONFIG);
    else // direction Sec -> Prim ( e.g. TP -> IP)
        prop_lcconfig = _rtObjPrimary->property(PID_SUB_LCCONFIG);
    if(prop_lcconfig)
        prop_lcconfig->read(lcconfig);

    if((lcconfig & LCCONFIG::PHYS_FRAME) == LCCONFIG::PHYS_FRAME_LOCK)
    {
        // IGNORE_ACKED, not IGNORE_TOTALLY: the frame is not routed, but the Data Link Layer still
        // acknowledges it. 03_03_03 2.4.2.4.5.1 p.15 -- "This Layer-2 behaviour shall be independent of the
        // Routing conclusion" -- and 03_02_02 2.4.2 p.38 case 1.2 makes the coupler "addressed" for an
        // individual address topologically on the other side. The way to make a block visible to the sender
        // is PHYS_IACK = NACK, which bau091A::isAckRequired() implements.
        //println("NetworkLayerCoupler::routeDataIndividual locked");
        // Counted like the IGNORE_TOTALLY verdict below: a frame the configuration blocks is a filtered
        // frame, and leaving it out made a locked line look like a quiet one in the statistics.
        if (_counters != nullptr)
        {
            if (srcIfIndex == kSecondaryIfIndex)
                _counters->incrementFilteredToIp();
            else
                _counters->incrementFilteredToKnx();
        }
#ifdef OPENKNX_ROUTE_TRACE
        traceDecision(RouteTrace::PHYS_LOCKED, RouteReason::IndividualConfig, srcIfIndex, false, npdu.hopCount(), source, destination);
#endif
        return;
    }
    else if((lcconfig & LCCONFIG::PHYS_FRAME) == LCCONFIG::PHYS_FRAME_UNLOCK)
    {
        // ROUTE_XXX
        //println("NetworkLayerCoupler::routeDataIndividual unlocked");
        sendMsgHopCount(ack, AddressType::IndividualAddress, destination, npdu, priority, Broadcast, srcIfIndex, source,
                        RouteReason::IndividualConfig);
        return;
    }
    else // LCCONFIG::PHYS_FRAME_ROUTE or 0
    {
        if(isRoutedIndividualAddress(destination, srcIfIndex))
        {
            //println("NetworkLayerCoupler::routeDataIndividual routed");
            sendMsgHopCount(ack, AddressType::IndividualAddress, destination, npdu, priority, Broadcast, srcIfIndex, source,
                            RouteReason::IndividualTopology); // ROUTE_XXX
        }
        else
        {
            //println("NetworkLayerCoupler::routeDataIndividual not routed");
            // IGNORE_TOTALLY -- counted here, where the verdict turns into a drop; isRoutedIndividualAddress()
            // is a pure predicate and counting inside it would count the same frame twice.
            if (_counters != nullptr)
            {
                if (srcIfIndex == kSecondaryIfIndex)
                    _counters->incrementFilteredToIp();
                else
                    _counters->incrementFilteredToKnx();
            }
#ifdef OPENKNX_ROUTE_TRACE
            // isRoutedIndividualAddress() refreshed _couplerType just before: without a coupler address nothing is compared.
            traceDecision(RouteTrace::PHYS_NOT_ROUTED,
                          _couplerType == UnknownCoupler ? RouteReason::NoCouplerAddress : RouteReason::IndividualTopology,
                          srcIfIndex, false, npdu.hopCount(), source, destination);
#endif
        }
    }
}

void NetworkLayerCoupler::dataIndication(AckType ack, AddressType addrType, uint16_t destination, FrameFormat format, NPDU& npdu, Priority priority, uint16_t source, uint8_t srcIfIdx)
{
    // routing for individual addresses
    if (addrType == IndividualAddress)
    {
        //printHex("NetworkLayerCoupler::dataIndication to IA ", (uint8_t*)&destination, 2);
        //npdu.frame().valid();
        routeDataIndividual(ack, destination, npdu, priority, source, srcIfIdx);
        return;
    }
    //printHex("NetworkLayerCoupler::dataIndication to GA ", (uint8_t*)&destination, 2);
    // routing for group addresses
    // TODO: check new AN189
    // "AN189 only makes that group messages with hop count 7 cannot bypass the Filter Table unfiltered,
    // what made the Security Proxy(AN192) useless; now, hc 7 Telegrams are filtered as any other and the value is decremented.

    // ROUTE_XXX
    if (routingHalted())
    {
#ifdef OPENKNX_ROUTE_TRACE
        traceDecision(RouteTrace::HALTED, RouteReason::Halted, srcIfIdx, true, npdu.hopCount(), source, destination);
#endif
        return;
    }

#ifdef KNX_LTE_ROUTING
    // 03_03_03 2.4.2.4.5.3 p.19: an LTE-HEE frame is routed like a group address, with the routing condition and the
    // load state of the LTE Address Routing Table in place of the filter table's. The data link layer passes no other EFF.
    const uint8_t eff = npdu.frame().extendedFrameFormat();
    if (eff != 0)
    {
        if (_lteObj == nullptr || !_lteObj->isRouted(eff, destination, srcIfIdx == kPrimaryIfIndex))
        {
            if (_counters != nullptr)
            {
                if (srcIfIdx == kSecondaryIfIndex)
                    _counters->incrementFilteredToIp();
                else
                    _counters->incrementFilteredToKnx();
            }
#ifdef OPENKNX_ROUTE_TRACE
            traceDecision(RouteTrace::FILTERED, RouteReason::Lte, srcIfIdx, true, npdu.hopCount(), source, destination);
#endif
            return;
        }
        sendMsgHopCount(ack, addrType, destination, npdu, priority, Broadcast, srcIfIdx, source, RouteReason::Lte, true);
        return;
    }
#endif

    sendMsgHopCount(ack, addrType, destination, npdu, priority, Broadcast, srcIfIdx, source, RouteReason::None); // the group verdict sets the reason
    return;
}

void NetworkLayerCoupler::dataConfirm(AckType ack, AddressType addrType, uint16_t destination, FrameFormat format, Priority priority, uint16_t source, NPDU& npdu, bool status, uint8_t srcIfIdx)
{
    //println("NetworkLayerCoupler::dataConfirm");
    HopCountType hopType = KNX_ANSWER_HOPTYPE(npdu);

    // Check if received frame is an echo from our sent frame, we are a normal device in this case
    if (source == _deviceObj.individualAddress())
    {
        if (addrType == IndividualAddress)
        {
            _transportLayer.dataIndividualConfirm(ack, destination, hopType, priority, npdu.tpdu(), status);
            return;
        }
        // else: we do not have any local group communication, so do not handle this
    }

    // Do not process the frame any further if it was a routed frame sent from network layer
}

// System broadcasts routed between TP and IP as 0533h (08_TSSK 2.4.3-2.4.8, 2.4.20-2.4.22).
static bool isSnpSerialNumber(APDU& apdu, ApduType type)
{
    // object_type 0, PID 11, operand 01h (03_03_07 3.3.8 Figure 33); length first: type() reads 2 octets.
    if (apdu.length() < 6 || apdu.type() != type)
        return false;
    const uint8_t* d = apdu.data();
    return d[1] == 0 && d[2] == 0 && ((((uint16_t)d[3] << 8) | d[4]) >> 4) == 11 && d[5] == 0x01;
}

static bool isSecureSystemBroadcast(APDU& apdu, uint8_t service)
{
    // S-A PDU with SCF.T = 1 and SCF.SBC = 1 (secure_application_layer.cpp: T bit 7, SBC bit 3, service bits 0-2)
    if (apdu.length() < 2 || apdu.type() != SecureService)
        return false;
    const uint8_t scf = apdu.data()[1];
    return (scf & 0x80) && (scf & 0x08) && (scf & 0x07) == service;
}

static bool isSbcEligibleToIp(APDU& apdu)
{
    return isSnpSerialNumber(apdu, SystemNetworkParameterRead)
        || (apdu.length() == 11 && apdu.type() == DomainAddressSerialNumberWrite) // 4 octet domain address
        || isSecureSystemBroadcast(apdu, 0x00)   // S-A_Data
        || isSecureSystemBroadcast(apdu, 0x02);  // S-A_Sync_Request
}

static bool isSbcEligibleToTp(APDU& apdu)
{
    return isSnpSerialNumber(apdu, SystemNetworkParameterResponse)
        || isSecureSystemBroadcast(apdu, 0x03);  // S-A_Sync_Response
}

void NetworkLayerCoupler::broadcastIndication(AckType ack, FrameFormat format, NPDU& npdu, Priority priority, uint16_t source, uint8_t srcIfIdx)
{
    // Send it to our local stack first
    {
        HopCountType hopType = KNX_ANSWER_HOPTYPE(npdu);
        DptMedium mediumType = _netLayerEntities[srcIfIdx].mediumType();
#ifdef KNX_IS_ROUTER
        _broadcastIfIdx = srcIfIdx;
#endif

        // for closed media like TP1 and IP
        if ( ((mediumType == DptMedium::KNX_TP1) || (mediumType == DptMedium::KNX_IP)) &&
              isApciSystemBroadcast(npdu.tpdu().apdu()))
        {
            npdu.frame().systemBroadcast(SysBroadcast);
            _transportLayer.dataSystemBroadcastIndication(hopType, priority, source, npdu.tpdu());
            // No return: 03_03_03 2.4.2.4.5.7.2 requires FORWARD_LOCALLY *and* ROUTE_DECREMENTED for a
            // system broadcast between closed media. Returning here delivered it to our own management
            // and never routed it onward, so an answer a device gives on the sub line -- a system network
            // parameter response to ETS -- never reached the other side. A device may return at this
            // point because it has nothing to route; a coupler may not.
        }
        else
        {
            _transportLayer.dataBroadcastIndication(hopType, priority, source, npdu.tpdu());
        }
    }

    uint8_t lcconfig = LCCONFIG::PHYS_FRAME_ROUT | LCCONFIG::PHYS_REPEAT | LCCONFIG::BROADCAST_REPEAT | LCCONFIG::GROUP_IACK_ROUT | LCCONFIG::PHYS_IACK_NORMAL; // default value from spec. in case prop is not availible.
    Property* prop_lcconfig;
    if(srcIfIdx == kPrimaryIfIndex) // direction Prim -> Sec ( e.g. IP -> TP)
        prop_lcconfig = _rtObjPrimary->property(PID_MAIN_LCCONFIG);
    else // direction Sec -> Prim ( e.g. TP -> IP)
        prop_lcconfig = _rtObjPrimary->property(PID_SUB_LCCONFIG);
    if(prop_lcconfig)
        prop_lcconfig->read(lcconfig);

    // Route to other interface
    const bool halted = routingHalted();
    if(!(lcconfig & LCCONFIG::BROADCAST_LOCK) && !halted)
    {
        // 03_02_06 4.1.3 with 08_TSSK 80103/80104: towards IP a system broadcast leaves as
        // ROUTING_SYSTEM_BROADCAST while the IP System Broadcast Routing Mode is enabled, and as an
        // ordinary routing indication while it is off -- which is the delivery state and the behaviour
        // this router had before. Towards TP1 nothing changes: a closed medium carries it as a plain
        // broadcast either way (fillTelegramTP forces the flag on the wire).
        SystemBroadcast broadcastType = Broadcast;
        const uint8_t dstIfIdx = (srcIfIdx == kSecondaryIfIndex) ? kPrimaryIfIndex : kSecondaryIfIndex;

        if (_netLayerEntities[dstIfIdx].mediumType() == DptMedium::KNX_IP
            && isSbcEligibleToIp(npdu.tpdu().apdu())
            && _rtObjPrimary != nullptr
            && _rtObjPrimary->isIpSbcRoutingEnabled())
            broadcastType = SysBroadcast; // anything else, and everything while the mode is off, leaves as a broadcast

        sendMsgHopCount(ack, GroupAddress, 0, npdu, priority, broadcastType, srcIfIdx, source, RouteReason::Broadcast);
    }
#ifdef OPENKNX_ROUTE_TRACE
    else
        traceDecision(halted ? RouteTrace::HALTED : RouteTrace::FILTERED, halted ? RouteReason::Halted : RouteReason::Broadcast,
                      srcIfIdx, true, npdu.hopCount(), source, 0);
#endif
}

void NetworkLayerCoupler::broadcastConfirm(AckType ack, FrameFormat format, Priority priority, uint16_t source, NPDU& npdu, bool status, uint8_t srcIfIdx)
{
    HopCountType hopType = KNX_ANSWER_HOPTYPE(npdu);

    // Check if received frame is an echo from our sent frame, we are a normal device in this case.
    // From the primary interface only. 03_03_03 2.2.3 p.9 maps one L_Data.con to one N_Data_Broadcast.con,
    // while dataBroadcastRequest() sends on BOTH and both data link layers confirm. 2.4.2.4.1 d p.13 settles
    // which one counts: an entity handling an NPDU provided by ANOTHER layer 3 entity shall not pass it to
    // the transport layer. The primary is sent the caller's own NPDU, the secondary a copy -- the routed one.
    if (source == _deviceObj.individualAddress() && srcIfIdx == kPrimaryIfIndex)
    {
         _transportLayer.dataBroadcastConfirm(ack, hopType, priority, npdu.tpdu(), status);
    }
    // Do not process the frame any further
}

void NetworkLayerCoupler::systemBroadcastIndication(AckType ack, FrameFormat format, NPDU& npdu, Priority priority, uint16_t source, uint8_t srcIfIdx)
{
    // A 0533h IP system broadcast (03_02_06 4.1.3), not a ROUTING_INDICATION carrying a system broadcast cEMI.
    const bool ipMedium = _netLayerEntities[srcIfIdx].mediumType() == DptMedium::KNX_IP;
    const bool ipSbcFrame = ipMedium && _netLayerEntities[srcIfIdx].dataLinkLayer().indicatingIpSystemBroadcast();

    // Send it to our local stack first; a response produced meanwhile uses the mode of the request (03_02_06 4.3.5.3.1).
    // A ROUTING_INDICATION with a system broadcast cEMI is routed only, the management server ignores it (NOTE 2).
    if (!ipMedium || ipSbcFrame)
    {
        HopCountType hopType = KNX_ANSWER_HOPTYPE(npdu);
        _answerAsIpSbc = ipSbcFrame;
        _transportLayer.dataSystemBroadcastIndication(hopType, priority, source, npdu.tpdu());
        _answerAsIpSbc = false;
    }

    // A 0533h frame goes to TP only while the IP System Broadcast Routing Mode is enabled and only the eligible
    // services; the local stack gets every 0533h frame (4.3.5.2).
    if (ipSbcFrame && (_rtObjPrimary == nullptr || !_rtObjPrimary->isIpSbcRoutingEnabled() || !isSbcEligibleToTp(npdu.tpdu().apdu())))
    {
#ifdef OPENKNX_ROUTE_TRACE
        traceDecision(RouteTrace::FILTERED, RouteReason::IpSystemBroadcast, srcIfIdx, true, npdu.hopCount(), source, 0);
#endif
        return;
    }
    
    uint8_t lcconfig = LCCONFIG::PHYS_FRAME_ROUT | LCCONFIG::PHYS_REPEAT | LCCONFIG::BROADCAST_REPEAT | LCCONFIG::GROUP_IACK_ROUT | LCCONFIG::PHYS_IACK_NORMAL; // default value from spec. in case prop is not availible.
    Property* prop_lcconfig;
    if(srcIfIdx == kPrimaryIfIndex) // direction Prim -> Sec ( e.g. IP -> TP)
        prop_lcconfig = _rtObjPrimary->property(PID_MAIN_LCCONFIG);
    else // direction Sec -> Prim ( e.g. TP -> IP)
        prop_lcconfig = _rtObjPrimary->property(PID_SUB_LCCONFIG);
    if(prop_lcconfig)
        prop_lcconfig->read(lcconfig);

    // Route to other interface
    const bool halted = routingHalted();
    if(!(lcconfig & LCCONFIG::BROADCAST_LOCK) && !halted)
        sendMsgHopCount(ack, GroupAddress, 0, npdu, priority, SysBroadcast, srcIfIdx, source, RouteReason::Broadcast);
#ifdef OPENKNX_ROUTE_TRACE
    else
        traceDecision(halted ? RouteTrace::HALTED : RouteTrace::FILTERED, halted ? RouteReason::Halted : RouteReason::Broadcast,
                      srcIfIdx, true, npdu.hopCount(), source, 0);
#endif
}

void NetworkLayerCoupler::systemBroadcastConfirm(AckType ack, FrameFormat format, Priority priority, uint16_t source, NPDU& npdu, bool status, uint8_t srcIfIdx)
{
    // Same duplication and the same rule as broadcastConfirm(): dataSystemBroadcastRequest() also hands the
    // caller's NPDU to the primary and a copy to the secondary, so the primary is the requesting entity.
    if (source == _deviceObj.individualAddress() && srcIfIdx == kPrimaryIfIndex)
    {
        HopCountType hopType = KNX_ANSWER_HOPTYPE(npdu);
        _transportLayer.dataSystemBroadcastConfirm(ack, hopType, npdu.tpdu(), priority, status);
    }
    // Do not process the frame any further
}

void NetworkLayerCoupler::dataIndividualRequest(AckType ack, uint16_t destination, HopCountType hopType, Priority priority, TPDU& tpdu)
{
    NPDU& npdu = tpdu.frame().npdu();

    if (hopType == UnlimitedRouting)
        npdu.hopCount(7);
    else
        npdu.hopCount(hopCount());

    //if (tpdu.apdu().length() > 0)
    //{
    //    print.print("-> NL  ");
    //    tpdu.apdu().printPDU();
    //}
    routeDataIndividual(ack, destination, npdu, priority, _deviceObj.individualAddress(), kLocalIfIndex);
}

void NetworkLayerCoupler::dataGroupRequest(AckType ack, uint16_t destination, HopCountType hopType, Priority priority, TPDU& tpdu)
{
    NPDU& npdu = tpdu.frame().npdu();

    if (hopType == UnlimitedRouting)
        npdu.hopCount(7);
    else
        npdu.hopCount(hopCount());

    // If the group address is in the filter table, then we route it to the primary side too
    if (isGroupAddressInFilterTable(destination))
    {
        _netLayerEntities[kPrimaryIfIndex].sendDataRequest(npdu, ack, destination, _deviceObj.individualAddress(), priority, GroupAddress, Broadcast);
    }
    // We send it to our sub line in any case
    _netLayerEntities[kSecondaryIfIndex].sendDataRequest(npdu, ack, destination, _deviceObj.individualAddress(), priority, GroupAddress, Broadcast);
}

void NetworkLayerCoupler::dataBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, TPDU& tpdu)
{
    NPDU& npdu = tpdu.frame().npdu();

    if (hopType == UnlimitedRouting)
        npdu.hopCount(7);
    else
        npdu.hopCount(hopCount());

#ifdef KNX_IS_ROUTER
    if (_broadcastHopZero)
        npdu.hopCount(0);
    if (_broadcastOnlyIf == kPrimaryIfIndex || _broadcastOnlyIf == kSecondaryIfIndex)
    {
        _netLayerEntities[_broadcastOnlyIf].sendDataRequest(npdu, ack, 0, _deviceObj.individualAddress(), priority, GroupAddress, Broadcast);
        return;
    }
#endif
    CemiFrame tmpFrame(tpdu.frame());

    _netLayerEntities[kPrimaryIfIndex].sendDataRequest(npdu, ack, 0, _deviceObj.individualAddress(), priority, GroupAddress, Broadcast);
    _netLayerEntities[kSecondaryIfIndex].sendDataRequest(tmpFrame.npdu(), ack, 0, _deviceObj.individualAddress(), priority, GroupAddress, Broadcast);
}

void NetworkLayerCoupler::dataSystemBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, TPDU& tpdu)
{
    NPDU& npdu = tpdu.frame().npdu();

    if (hopType == UnlimitedRouting)
        npdu.hopCount(7);
    else
        npdu.hopCount(hopCount());


    CemiFrame tmpFrame(tpdu.frame());

    // for closed media like TP1 and IP
    bool isClosedMedium = (_netLayerEntities[kPrimaryIfIndex].mediumType() == DptMedium::KNX_TP1) || (_netLayerEntities[kPrimaryIfIndex].mediumType() == DptMedium::KNX_IP);
    SystemBroadcast broadcastType = (isClosedMedium && isApciSystemBroadcast(tpdu.apdu()) ? Broadcast : SysBroadcast);
    if (_answerAsIpSbc && _netLayerEntities[kPrimaryIfIndex].mediumType() == DptMedium::KNX_IP)
        broadcastType = SysBroadcast; // answer to an IP system broadcast (03_02_06 4.3.5.3.1)
    _netLayerEntities[kPrimaryIfIndex].sendDataRequest(npdu, ack, 0, _deviceObj.individualAddress(), priority, GroupAddress, broadcastType);

    isClosedMedium = (_netLayerEntities[kSecondaryIfIndex].mediumType() == DptMedium::KNX_TP1) || (_netLayerEntities[kSecondaryIfIndex].mediumType() == DptMedium::KNX_IP);
    broadcastType = (isClosedMedium && isApciSystemBroadcast(tmpFrame.apdu()) ? Broadcast : SysBroadcast);
#ifdef KNX_LOG_COUPLER
    println(broadcastType);
#endif
    _netLayerEntities[kSecondaryIfIndex].sendDataRequest(tmpFrame.npdu(), ack, 0, _deviceObj.individualAddress(), priority, GroupAddress, broadcastType);
}

void NetworkLayerCoupler::noteArrival(uint16_t source, uint8_t srcIfIndex)
{
    const uint32_t entry = ((uint32_t)source << 8) | (uint8_t)(srcIfIndex + 1);
    for (uint8_t i = 0; i < KNX_COUPLER_ARRIVAL_SLOTS; i++)
    {
        if (_arrivals[i] != 0 && (_arrivals[i] >> 8) == source)
        {
            _arrivals[i] = entry;
            return;
        }
    }
    _arrivals[_arrivalNext] = entry;
    _arrivalNext = (uint8_t)((_arrivalNext + 1) % KNX_COUPLER_ARRIVAL_SLOTS);
}

uint8_t NetworkLayerCoupler::arrivalInterface(uint16_t partner) const
{
    for (uint8_t i = 0; i < KNX_COUPLER_ARRIVAL_SLOTS; i++)
    {
        const uint32_t e = _arrivals[i];
        if (e != 0 && (e >> 8) == partner)
            return (uint8_t)(e & 0xFF) - 1;
    }
    return kLocalIfIndex;
}

#ifdef KNX_TUNNELING
bool NetworkLayerCoupler::isTunnelAddress(uint16_t destination)
{
    // tunnels are managed within the TP LinkLayer - kSecondaryIfIndex
    return _netLayerEntities[kSecondaryIfIndex].dataLinkLayer().isTunnelingPA(destination);
}
#endif