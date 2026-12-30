/**
 * @copyright   Copyright (c) 2018-2025, Ing-Dom, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "config.h"
#ifdef USE_IP

#include "ip_data_link_layer.h"

#include "bits.h"
#include "platform.h"
#include "device_object.h"
#include "knx_ip_routing_indication.h"
#include "knx_ip_routing_system_broadcast.h"
#include "knx_ip_search_request.h"
#include "knx_ip_search_response.h"
#include "knx_ip_search_request_extended.h"
#include "knx_ip_search_response_extended.h"
#include "knx_ip_description_request.h"
#include "knx_ip_description_response.h"
#include "knx_ip_connect_request.h"
#include "knx_ip_connect_response.h"
#include "knx_ip_state_request.h"
#include "knx_ip_state_response.h"
#include "knx_ip_disconnect_request.h"
#include "knx_ip_disconnect_response.h"
#include "knx_facade.h"
#ifdef KNX_IP_SECURE_ROUTING
#include "knx_random.h"
#endif

#include <new>
#include <stdio.h>
#include <string.h>

#define KNXIP_HEADER_LEN 0x6
#define KNXIP_PROTOCOL_VERSION 0x10

#if KNX_SERVICE_FAMILY_CORE >= 2
// Highest version this device supports for a service family, -1 if not supported. Device Management and
// Tunnelling are served by the tunnel server only, Routing only by a router.
static int supportedFamilyVersion(uint8_t family, bool remoteConf)
{
    (void)remoteConf; // only with KNX_SERVICE_FAMILY_REMOTE_CONF
    switch (family)
    {
#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1
        case RemoteConfigDiag:
            return remoteConf ? KNX_SERVICE_FAMILY_REMOTE_CONF : -1;
#endif
        case Core:
            return KNX_SERVICE_FAMILY_CORE;
#ifdef KNX_TUNNELING
        case DeviceManagement:
            return KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT;
        case Tunnelling:
            return KNX_SERVICE_FAMILY_TUNNELING;
#endif
#ifdef KNX_IS_ROUTER
        case Routing:
            return KNX_SERVICE_FAMILY_ROUTING;
#endif
#ifdef KNX_IP_SECURE
        case Security:
            return KNX_SERVICE_FAMILY_SECURITY;
#endif
        default:
            return -1;
    }
}
#endif


#define MIN_LEN_CEMI 10

IpDataLinkLayer::IpDataLinkLayer(DeviceObject& devObj, IpParameterObject& ipParam,
                                 NetworkLayerEntity &netLayerEntity,
                                 Platform& platform, BusAccessUnit& busAccessUnit,
#ifdef KNX_TUNNELING
                                IpTunnelServer& ipTunnelServer,
#endif
                                 DataLinkLayerCallbacks* dllcb) : DataLinkLayer(devObj, netLayerEntity, platform, busAccessUnit
#ifdef KNX_TUNNELING
                                                                                    , ipTunnelServer
#endif
                                ),
                                 _ipParameters(ipParam),
                                 _dllcb(dllcb)
{
}

bool IpDataLinkLayer::sendFrame(CemiFrame& frame)
{
    if (!_rxRoutingIndications)
    {
        dataConReceived(frame, false);
        return false;
    }
    // 03_02_06 4.1.3: a frame the coupler marks SysBroadcast (IP SBC routing mode on) or the answer to an IP system broadcast
    // (4.3.5.3.1) leaves as ROUTING_SYSTEM_BROADCAST, never as a ROUTING_INDICATION.
    if (frame.systemBroadcast() == SysBroadcast)
        return sendSystemBroadcast(frame);

    KnxIpRoutingIndication packet(frame);
#ifdef KNX_IS_ROUTER
    // Held back instead of dropped while ROUTING_BUSY, its slow start or the 50/s limit apply (03_08_05 2.3.5).
    const uint32_t now = millis();
    if (_txCount == 0 && canSendIndication(now))
    {
        const SendResult result = sendIndicationNow(packet.data(), packet.totalLength());
        if (result != RiHeld)
        {
            dataConReceived(frame, result == RiSent, _foreignSend);
            return result == RiSent;
        }
    }
    // Refused at once without an endpoint (03_08_05 3.7.2 p.13), with a full queue or tunnel share, or without memory.
#ifdef KNX_TUNNELING
    const bool fromTunnel = isTunnelingPA(frame.sourceAddress());
#else
    const bool fromTunnel = false;
#endif
    const uint8_t rank = priorityRank(frame.priority());
    const bool fits = indicationFits(fromTunnel);
    const int victim = fits ? -1 : txVictim(fromTunnel, rank);
    uint8_t* copy = (fits || victim >= 0) ? new (std::nothrow) uint8_t[packet.totalLength()] : nullptr;
    if (copy == nullptr)
    {
        if (_counters != nullptr)
            _counters->incrementOverflowToIp();
        dataConReceived(frame, false, _foreignSend);
        return false;
    }
    memcpy(copy, packet.data(), packet.totalLength());
    uint8_t* dropped = nullptr;
    uint16_t droppedLen = 0;
    bool droppedForeign = false;
    if (victim >= 0)
        droppedForeign = txRemove((uint8_t)victim, dropped, droppedLen);
    const uint8_t tail = txSlot(_txCount);
    _txQueue[tail] = copy;
    _txLen[tail] = packet.totalLength();
    _txFromTunnel[tail] = fromTunnel;
    _txForeign[tail] = _foreignSend;
    _txRank[tail] = rank;
    _txTunnelCount += fromTunnel ? 1 : 0;
    _txCount++;
    if (dropped != nullptr)
    {
        // 03_08_05 3.7.3 p.13: the telegram routed last goes; its negative L_Data.con follows the push, so the queue is consistent for a frame sent from it.
        if (_counters != nullptr)
            _counters->incrementOverflowToIp();
        CemiFrame lost(dropped + LEN_KNXIP_HEADER, droppedLen - LEN_KNXIP_HEADER);
        castOff(lost);
        dataConReceived(lost, false, droppedForeign);
        delete[] dropped;
    }
    return true; // the L_Data.con follows when the datagram leaves or is discarded (confirmQueued())
#else
    // only send 50 packet per second: see KNX 3.2.6 p.6
    if (isSendLimitReached())
    {
        if (_counters != nullptr)
            _counters->incrementOverflowToIp();
        // the send-limit drop was the only branch returning false without a dataCon -> the upper layer
        // waited for a confirmation that never arrived; emit the negative con to close that gap
        dataConReceived(frame, false);
        return false;
    }
    bool success = sendBytes(packet.data(), packet.totalLength());
#ifdef KNX_ACTIVITYCALLBACK
    if(_dllcb)
        _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_SEND << KNX_ACTIVITYCALLBACK_DIR));
#endif
    dataConReceived(frame, success);
    return success;
#endif
}

#ifdef KNX_IS_ROUTER
IpDataLinkLayer::SendResult IpDataLinkLayer::sendIndicationNow(uint8_t* data, uint16_t len)
{
    const uint32_t now = millis(); // read after canSendIndication() polled the chip, which takes time
    bool held = false;
    const bool success = sendBytes(data, len, &held);
    if (held)
        return RiHeld;
    if (success)
    {
        sendLimitRecord(now);
        _routingSentAt = now; // tslow spacing and the 5 ms pause before a ROUTING_LOST_MESSAGE (03_02_06 2.1)
        _routingSentUs = micros();
    }
#ifdef KNX_ACTIVITYCALLBACK
    if(_dllcb)
        _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_SEND << KNX_ACTIVITYCALLBACK_DIR));
#endif
    return success ? RiSent : RiFailed;
}

bool IpDataLinkLayer::canSendIndication(uint32_t now)
{
#ifdef KNX_IP_SECURE_ROUTING
    // the platform marks a plain ROUTING_BUSY only; secured, that one holds nothing (loopReceive())
    const bool marks = !_srtOn;
    if (_srtOn && _groupChangePending)
        return false; // a SECURE_WRAPPER waits in the queue for the group switch of the next loop(), as srtHoldNotify()
#else
    const bool marks = true;
#endif
    if (marks && _platform.routingBusyPending())
        return false; // a ROUTING_BUSY arrived and is not read yet
    if (_busyHold && (int32_t)(now - _busyUntil) < 0)
        return false; // tw + trandom of a received ROUTING_BUSY
    // 20 ms after every ROUTING_INDICATION (03_02_06 2.1 p.6, also covers tslow of 03_08_05 Figure 5); the 50/s window applies as well.
    if ((uint32_t)(micros() - _routingSentUs) < KNX_ROUTING_INDICATION_GAP_US)
        return false;
    if (sendLimitPeek(now))
        return false;
    _platform.pollReceive(); // a ROUTING_BUSY may still wait in the network chip
    return !(marks && _platform.routingBusyPending());
}

void IpDataLinkLayer::loopTxQueue()
{
    const uint32_t now = millis();
    if (_busyHold && (int32_t)(now - _busyUntil) >= 0)
        _busyHold = false;
    // N decays every 5 ms (tbd) from the resume; deviation: 03_08_05 2.3.5 p.11 starts the decay after tslowduration = N * 100 ms.
    // The 20 ms gap between ROUTING_INDICATIONs keeps the slow restart.
    if (_busyN > 0 && !_busyHold)
    {
        if (!_busyDecaying)
        {
            _busyDecaying = true;
            _busyNDecAt = now;
        }
        const uint32_t steps = (uint32_t)(now - _busyNDecAt) / kBusyDecayMs;
        if (steps > 0)
        {
            _busyN = (steps >= _busyN) ? 0 : (uint8_t)(_busyN - steps);
            _busyNDecAt += steps * kBusyDecayMs;
        }
    }
    if (_txCount == 0 || !canSendIndication(now))
        return;

    const uint8_t pos = txNext();
    const uint8_t slot = txSlot(pos);
    const SendResult result = sendIndicationNow(_txQueue[slot], _txLen[slot]);
    if (result == RiHeld)
        return; // stays queued; the ROUTING_BUSY is read in the next pass
    confirmQueued(result == RiSent, pos);
}

// 03_08_05 3.7.2 p.13: normal FIFO takes the oldest; priority/FIFO (PID 71) the oldest of the highest priority.
uint8_t IpDataLinkLayer::txNext() const
{
    if (!_ipParameters.priorityFifo())
        return 0;
    uint8_t best = 0;
    for (uint8_t pos = 0; pos < _txCount && _txRank[txSlot(best)] != 0; pos++)
        if (_txRank[txSlot(pos)] < _txRank[txSlot(best)])
            best = pos;
    return best;
}

// Priority/FIFO, the entry that goes instead of a new telegram of rank; -1 = the new one goes (normal FIFO, or nothing below it).
// Full queue: 03_08_05 3.7.3 p.13 for every telegram, the newest entry of the lowest priority below rank, tunnel or routed;
// a tunnel telegram may then take a routed one's place, so the tunnel entries can exceed their share until they leave.
// Not full, tunnel over its share: the share is a limit of this router and must not cost a routed telegram its place, so
// only a tunnel entry of a lower priority may go.
int IpDataLinkLayer::txVictim(bool fromTunnel, uint8_t rank) const
{
    if (!_enabled || !_ipParameters.priorityFifo())
        return -1;
    const bool full = _txCount >= kTxQueueSize;
    if (!full && !(fromTunnel && _txTunnelCount >= kTxTunnelMax))
        return -1;
    int victim = -1;
    for (uint8_t pos = 0; pos < _txCount; pos++)
    {
        const uint8_t at = txSlot(pos);
        if (_txRank[at] > rank && (full || _txFromTunnel[at]) && (victim < 0 || _txRank[at] >= _txRank[txSlot((uint8_t)victim)]))
            victim = pos;
    }
    return victim;
}

// Takes the entry pos places behind the head out of the queue; the younger ones move up a place, so the order stays.
bool IpDataLinkLayer::txRemove(uint8_t pos, uint8_t*& datagram, uint16_t& len)
{
    const uint8_t at = txSlot(pos);
    datagram = _txQueue[at];
    len = _txLen[at];
    const bool foreign = _txForeign[at];
    _txTunnelCount -= _txFromTunnel[at] ? 1 : 0;
    if (pos == 0)
    {
        _txQueue[at] = nullptr;
        _txHead = (uint8_t)((_txHead + 1) % kTxQueueSize);
    }
    else
    {
        for (uint8_t p = pos; p + 1 < _txCount; p++)
        {
            const uint8_t to = txSlot(p), from = txSlot((uint8_t)(p + 1));
            _txQueue[to] = _txQueue[from];
            _txLen[to] = _txLen[from];
            _txFromTunnel[to] = _txFromTunnel[from];
            _txForeign[to] = _txForeign[from];
            _txRank[to] = _txRank[from];
        }
        _txQueue[txSlot((uint8_t)(_txCount - 1))] = nullptr;
    }
    _txCount--;
    return foreign;
}

// Dequeues the entry before its L_Data.con: a frame sent from within the con finds a consistent queue.
void IpDataLinkLayer::confirmQueued(bool success, uint8_t pos)
{
    uint8_t* datagram = nullptr;
    uint16_t len = 0;
    const bool foreign = txRemove(pos, datagram, len);
    CemiFrame frame(datagram + LEN_KNXIP_HEADER, len - LEN_KNXIP_HEADER);
    dataConReceived(frame, success, foreign);
    delete[] datagram;
}

// 03_08_05 3.7.2 p.13: queued telegrams are discarded when the connection to the medium is lost; the pause goes too.
// Each gets a negative L_Data.con and counts in PID 72. Callers clear _enabled first, so a con cannot queue a new frame.
void IpDataLinkLayer::flushTxQueue()
{
    while (_txCount > 0)
    {
        if (_counters != nullptr)
            _counters->incrementOverflowToIp();
        confirmQueued(false);
    }
    while (_sbcCount != 0)
        releaseSbc(true);
    _busyHold = false;
    _sendRefusals = 0;
}

void IpDataLinkLayer::handleRoutingBusy(const uint8_t* buffer, uint16_t len, uint32_t remoteAddr)
{
    // 03_08_05 5.4 Figure 8 p.17: header + 6 (03_02_06 Figure 4 shows + 4, its own fields add to 6); a
    // shorter frame is ignored, our own one looped back as well.
    if (len < KNXIP_HEADER_LEN + 6 || remoteAddr == htonl(_platform.currentIpAddress()))
        return;
    if (_counters != nullptr)
        _counters->incrementBusyRx();

    // Every control field value stops sending for tw: we do not interpret it (03_08_05 p.11). Timed from reception.
    const uint32_t now = _platform.routingBusyReceivedAt(millis());
    uint16_t tw = getWord(buffer + KNXIP_HEADER_LEN + 2);
    if (tw > 100)
        tw = 100; // receiver-side deviation: the 100 ms cap of 03_08_05 2.3.5 p.11 binds the sender; a larger tw is cut to 100

    // N counts ROUTING_BUSY frames 10 ms or more apart (03_08_05 2.3.5); deviation: one sender's next one from KNX_ROUTING_BUSY_SAME_SOURCE_GAP_MS.
    // Signed gap, _busyRxAt kept at the latest: a later read may carry an earlier arrival.
    const bool first = _busyN == 0;
    const int32_t gap = (int32_t)(now - _busyRxAt);
    if (first || gap >= kBusyNoteGapMs || (remoteAddr == _busyRxSrc && gap >= KNX_ROUTING_BUSY_SAME_SOURCE_GAP_MS))
    {
        if (_busyN < 255)
            _busyN++;
    }
    if (first || gap > 0)
        _busyRxAt = now;
    _busyRxSrc = remoteAddr;

    if (!_busyHold || (int32_t)(now - _busyUntil) >= 0)
    {
        _busyBurstAt = now; // first ROUTING_BUSY of this pause
        _busyBurstTw = tw;
        // Slot scheme, deviation from the random real number of 03_08_05 2.3.5 p.11: 6 slots in turn from a random start; slot 0 waits 0, slot 3 the full range, the others a golden-ratio fraction.
        if (_busyPhase == 0)
        {
            _busyPhase = micros() * kBusySeedMul;
            _busyPauseSlot = (uint8_t)(_busyPhase % kBusyPauseSlots);
        }
        _busyPhase += kBusyPhaseStep;
        _busyPauseSlot = (uint8_t)((_busyPauseSlot + 1u) % kBusyPauseSlots);
    }

    // The higher of the remaining wait and the new tw applies (p.11).
    const uint32_t waitEnd = now + tw + 1; // +1: millis() granularity, the real wait is never below tw
    if (!_busyHold || (int32_t)(waitEnd - _busyWaitEnd) > 0)
        _busyWaitEnd = waitEnd;

    // trandom = slot fraction of a range of N * 50 ms less the resume margin and the tw growth of this pause, never below that of N = 1.
    // Deviation from 03_08_05 2.3.5 p.11: at N = 1 the range ends at 50 - margin (32 ms by default), so (32, 50] ms is never used.
    const int32_t moved = (int32_t)(_busyWaitEnd - (_busyBurstAt + _busyBurstTw + 1));
    // moved rests on read times, not on arrivals: a sequence gets KNX_ROUTING_BUSY_BURST_MARGIN_MS on top for that error.
    int32_t range = (int32_t)((uint32_t)_busyN * kBusyRandomStepMs - KNX_ROUTING_BUSY_RESUME_MARGIN_MS)
                  - (moved > 0 ? moved + KNX_ROUTING_BUSY_BURST_MARGIN_MS : 0);
    if (range < (int32_t)kBusyRandomStepMs - KNX_ROUTING_BUSY_RESUME_MARGIN_MS)
        range = (int32_t)kBusyRandomStepMs - KNX_ROUTING_BUSY_RESUME_MARGIN_MS;
    const uint32_t u = _busyPauseSlot == kBusySlotLow ? 0u : _busyPauseSlot == kBusySlotHigh ? 0xFFFFFFFFu : _busyPhase;
    const uint32_t trandom = (uint32_t)(((uint64_t)u * ((uint32_t)range + 1u)) >> 32);
    // The "higher value" rule applies to tw (_busyWaitEnd); the pause's phase is scaled to the range again after each
    // ROUTING_BUSY, so the resume follows the grown N and is never before the last tw.
    _busyUntil = _busyWaitEnd + trandom;
    _busyDecaying = false;
    _busyHold = true;
}

void IpDataLinkLayer::loopRoutingBusy(uint16_t txQueueFill)
{
    // ROUTING_BUSY from KNX_ROUTING_BUSY_TP_FILL queued TP frames or KNX_ROUTING_BUSY_RX_BACKLOG unread datagrams (03_08_05 2.3.5).
    // At most every tw/2; within one episode a repeat needs a ROUTING_INDICATION received since the last ROUTING_BUSY.
    if (!_enabled || (txQueueFill < KNX_ROUTING_BUSY_TP_FILL && _platform.multicastRxBacklog() < KNX_ROUTING_BUSY_RX_BACKLOG))
    {
        _busyEpisode = false;
        return;
    }
    const uint32_t now = millis();
    if ((uint32_t)(now - _routingSentAt) < KNX_ROUTING_SLOW_GAP_MS)
        return; // 5 ms pause after a ROUTING_INDICATION (03_02_06 2.1 p.6)

    uint16_t tw = 100;
    const Property* prop = _ipParameters.property(PID_ROUTING_BUSY_WAIT_TIME);
    if (prop != nullptr)
        prop->read(tw);
    if (tw < 20)
        tw = 20; // 03_08_05 p.11: 20 ms <= tw <= 100 ms
    else if (tw > 100)
        tw = 100;
    if (_busySent && (uint32_t)(now - _busySentAt) < (uint32_t)(tw / 2))
        return; // also across episodes: a queue hovering at the threshold must not send one per drained frame
    if (_busyEpisode && !_ipRxSinceBusy)
        return;

    uint8_t busy[] = {KNXIP_HEADER_LEN, KNXIP_PROTOCOL_VERSION, 0x05, 0x32, 0x00, 0x0C, 0x06, _ipParameters.deviceState(),
                      (uint8_t)(tw >> 8), (uint8_t)tw, 0x00, 0x00};
    if (!sendControlMultiCast(busy, sizeof(busy)))
        return; // not sent (secured unit not ready, group change waiting): the next pass tries again
    _busySentAt = now;
    _busySent = true;
    _busyEpisode = true;
    _ipRxSinceBusy = false;
}
#endif



void IpDataLinkLayer::loop()
{
#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1
    remoteSaveLoop();
#endif
    if (!_enabled)
        return;
    if (_groupChangePending)
    {
        _groupChangePending = false;
        enableSystemBroadcast(false);
        _platform.closeMultiCast();
        const uint32_t previous = _joinedGroup;
        _joinedGroup = _pendingGroup;
        _enabled = joinMultiCast();
#ifdef KNX_IP_SECURE_ROUTING
        // the key belongs to the requested group: not used on a group kept instead (03_08_09 2.2.2.1 p.15, 2.3.1.2.4 p.38)
        _srtGroupKept = !_enabled && previous != _pendingGroup;
        if (_srtGroupKept)
            println("routing group not joinable, previous group kept");
#endif
        if (!_enabled)
        {
            // Not joinable here: keep the endpoint on the group that worked rather than losing it until reboot.
            _platform.closeMultiCast();
            _joinedGroup = previous;
            _enabled = joinMultiCast();
#ifdef KNX_IS_ROUTER
            if (!_enabled)
                flushTxQueue();
#endif
#ifdef KNX_TCP
            if (!_enabled)
                tcpStop(); // no endpoint: TCP listener and connections end with it, as in networkChanged()
#endif
            if (!_enabled)
                return;
        }
#ifdef KNX_IP_SECURE_ROUTING
        if (_joinedGroup != previous)
            _srt.newDomain(); // E11, a new routing multicast address (03_08_09 2.2.2.3.2.5 p.19)
#endif
    }
    loopSystemBroadcast();

    // Up to kRxPerLoop datagrams of every service (routing, tunnelling, discovery) per pass, router and interface alike.
    // Router: the queue is served between datagrams; a plain ROUTING_BUSY still unread holds the send unless secured (canSendIndication()).
#ifdef KNX_IS_ROUTER
    if (_sbcCount != 0 && (uint32_t)(millis() - _routingSentAt) >= KNX_ROUTING_SLOW_GAP_MS)
        while (_sbcCount != 0)
            releaseSbc(false);
    loopTxQueue();
#endif
    uint8_t received = 0;
#ifdef KNX_IP_SECURE_ROUTING
    loopSecureRouting();
    // a frame in the unit holds every further datagram of the routing socket until it is done
    while (received < kRxPerLoop && !_srt.busy() && loopReceive())
#else
    while (received < kRxPerLoop && loopReceive())
#endif
    {
        received++;
#ifdef KNX_IS_ROUTER
        if (_txCount > 0 || _busyHold) // only while something waits to go out or a pause runs
        {
            _platform.pollReceive(); // stamps a ROUTING_BUSY waiting in a main-loop-pumped chip now
            loopTxQueue();
        }
#endif
    }
}

bool IpDataLinkLayer::loopReceive()
{
    uint8_t buffer[KNXIP_RX_MAX_DATAGRAM];
    uint16_t remotePort = 0;
    uint32_t remoteAddr = 0;
    int len = _platform.readBytesMultiCast(buffer, sizeof(buffer), remoteAddr, remotePort);
    if (len <= 0)
        return false;

    if (len < KNXIP_HEADER_LEN)
        return true;
    
    if (buffer[0] != KNXIP_HEADER_LEN
        || buffer[1] != KNXIP_PROTOCOL_VERSION)
    {
        // Stays a silent discard -- 08_TSSH 3.2.2 (ID 10202, p.16) expects no answer at all, and a
        // negative confirmation would fail that case. What 03_08_02 6.2 p.15 asks for on top is the
        // teardown of a connection whose version changed mid-stream, which needs the channel and the
        // sender, so the tunnel server decides it.
#ifdef KNX_TUNNELING
        if (buffer[0] == KNXIP_HEADER_LEN)
            _ipTunnelServer.shutdownOnProtocolVersionChange(buffer, (uint16_t)len, remoteAddr);
#endif
        return true;
    }

    // KNXnet/IP total length (octets 4-5) must equal the received datagram; a mismatch is malformed ->
    // discard (TSSH 3.2.4/3.2.5, both refs do). Well-formed short frames (declared==len) still pass.
    uint16_t declaredLen;
    popWord(declaredLen, buffer + 4);
    if (declaredLen != (uint16_t)len)
    {
        return true;
    }

#ifdef KNX_ACTIVITYCALLBACK
    if(_dllcb)
        _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_RECV << KNX_ACTIVITYCALLBACK_DIR));
#endif

    uint16_t code;
    popWord(code, buffer + 2);

#ifdef KNX_IS_ROUTER
    // 0530h-0532h only from the routing endpoint, a unicast has no effect (03_08_09 2.2.1.4.5 p.14; 08_TSSK 2.2.32 p.120); 0 = cannot tell
    if ((uint16_t)(code - RoutingIndication) < 3)
    {
        const uint32_t dest = _platform.lastMulticastDestination();
        if (dest != 0 && dest != _joinedGroup)
            return true;
    }
#endif

    // A system setup group joined apart from the routing group (joinMultiCastExtra(), RP2040 and ESP32) delivers only
    // knxIpSetupGroupService(): the platform receive callback drops the rest before it is queued.
    switch ((KnxIpServiceType)code)
    {
        case RoutingIndication:
        {
            // Interface mode (no routing): drop inbound group traffic from IP -- it must not enter the
            // local stack. Group communication happens on the TP link only.
            if (!_rxRoutingIndications)
                break;
#ifdef KNX_IP_SECURE_ROUTING
            if (_srtOn)
                break; // secured routing family: a plain ROUTING_INDICATION is not received (03_08_09 2.2.1.4.5 p.14)
#endif
            KnxIpRoutingIndication routingIndication(buffer, len);
            // validate the inbound multicast cEMI before forwarding it to TP -- a malformed/0-length routing
            // frame from ETS would otherwise be pushed onto the bus as garbage. valid() rejects a frame of up to
            // eight octets without reading past it.
            if (routingIndication.frame().totalLenght() != 0 && routingIndication.frame().valid())
            {
#ifdef KNX_IS_ROUTER
                _ipRxSinceBusy = true; // a sender still talks: our ROUTING_BUSY may be repeated
#endif
                frameReceived(routingIndication.frame());
            }
            break;
        }

        case RoutingSystemBroadcast:
            // 03_02_06 4.1.3: valid only on the system setup group; unicast is ignored by destination where the platform reports it.
#ifdef KNX_IS_ROUTER
            {
                // Where the platform reports the destination, only the system setup group counts (unicast is ignored).
                const uint32_t dest = _platform.lastMulticastDestination();
                if (dest != 0 ? dest == _setupGroup : _joinedGroup == _setupGroup)
                    receivedSystemBroadcast(buffer, len);
            }
#endif
            break;


        case SearchRequest:
        {
            // The discovery endpoint HPAI sits at buffer[6..13] (03_08_02 7.6.1). Without this bound a
            // 6-octet SEARCH_REQUEST -- which passes the header and declared-length checks above -- made
            // hpai() a view over uninitialised stack, and the SEARCH_RESPONSE went to whatever address and
            // port that stale memory happened to hold.
            if (len < KNXIP_HEADER_LEN + LEN_IPHPAI)
                break;

            KnxIpSearchRequest searchRequest(buffer, len);
            KnxIpSearchResponse searchResponse(_ipParameters, _deviceObject, remoteConfOn());

            auto hpai = searchRequest.hpai();
            if (hpai.code() != IPV4_UDP) break; // 03_08_02 Core 7.6.1: discovery is UDP-only -> discard a TCP-HPAI SEARCH_REQUEST
#ifdef KNX_ACTIVITYCALLBACK
            if(_dllcb)
                _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_SEND << KNX_ACTIVITYCALLBACK_DIR) | (KNX_ACTIVITYCALLBACK_IPUNICAST));
#endif
            // 03_08_02 8.6.2.2 p.49: 0.0.0.0:0 is route back to the sender; a zero address or port alone is invalid, ignored
            if ((hpai.ipAddress() == 0) != (hpai.ipPortNumber() == 0))
                break;
            sendControlUniCast(hpai.ipAddress() ? hpai.ipAddress() : remoteAddr, hpai.ipPortNumber() ? hpai.ipPortNumber() : remotePort,
                               searchResponse.data(), searchResponse.totalLength());
            break;
        }
        case DescriptionRequest:
        {
            // 03_08_02 Core 4.3: answered with or without tunnelling. A zero HPAI address or port falls back to the
            // sender, the same per-field rule as the tunnel server (08_TSSH 5.4.5/5.4.6 overrides 8.6.2.2).
            if (len < KNXIP_HEADER_LEN + LEN_IPHPAI)
                break;

            KnxIpDescriptionRequest descReq(buffer, len);
            if (descReq.hpaiCtrl().code() != IPV4_UDP)
                break;
            const uint32_t addr = descReq.hpaiCtrl().ipAddress() ? descReq.hpaiCtrl().ipAddress() : remoteAddr;
            const uint16_t port = descReq.hpaiCtrl().ipPortNumber() ? descReq.hpaiCtrl().ipPortNumber() : remotePort;
            KnxIpDescriptionResponse descRes(_ipParameters, _deviceObject, remoteConfOn());
#ifdef KNX_ACTIVITYCALLBACK
            if(_dllcb)
                _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_SEND << KNX_ACTIVITYCALLBACK_DIR) | (KNX_ACTIVITYCALLBACK_IPUNICAST));
#endif
            sendControlUniCast(addr, port, descRes.data(), descRes.totalLength());
            break;
        }
#ifndef KNX_TUNNELING
        case ConnectRequest:
        {
            // No tunnelling on this device: a well-formed request of any connection type gets E_CONNECTION_TYPE
            // (03_08_02 5.2 p.12 and 7.8.2 Table 8 p.39; 08_TSSH 3.4.2).
            if (len < KNXIP_HEADER_LEN + 2 * LEN_IPHPAI + 2)
                break;

            KnxIpConnectRequest connRequest(buffer, len);
            // Only a UDP HPAI is valid here: a TCP one on a UDP request is discarded (03_08_02 8.6.2.1 and 8.6.2.2, p.49-50),
            // a code Table 10 p.49 does not define is an invalid packet and ignored (6.2 p.15).
            if (connRequest.hpaiCtrl().code() != IPV4_UDP || connRequest.hpaiData().code() != IPV4_UDP)
                break;
            // A CRI whose length octet does not fit the datagram is structurally invalid and ignored (03_08_02 6.2 p.15). Without
            // tunnelling no type-specific CRI rule applies, so a TUNNEL_CONNECTION CRI of length 2 gets E_CONNECTION_TYPE too.
            if (connRequest.cri().length() < 2 || KNXIP_HEADER_LEN + 2 * LEN_IPHPAI + connRequest.cri().length() > len)
                break;
            const uint32_t addr = connRequest.hpaiCtrl().ipAddress() ? connRequest.hpaiCtrl().ipAddress() : remoteAddr;
            const uint16_t port = connRequest.hpaiCtrl().ipPortNumber() ? connRequest.hpaiCtrl().ipPortNumber() : remotePort;
            KnxIpConnectResponse connRes(0x00, E_CONNECTION_TYPE);
#ifdef KNX_ACTIVITYCALLBACK
            if(_dllcb)
                _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_SEND << KNX_ACTIVITYCALLBACK_DIR) | (KNX_ACTIVITYCALLBACK_IPUNICAST));
#endif
            sendControlUniCast(addr, port, connRes.data(), connRes.totalLength());
            break;
        }
        case ConnectionStateRequest:
        {
            // No data connection exists without tunnelling, so every channel is unknown: E_CONNECTION_ID with the request's
            // channel id (03_08_02 7.8.4 Table 9 p.40; 08_TSSH 3.5.2).
            if (len < KNXIP_HEADER_LEN + 2 + LEN_IPHPAI)
                break;

            KnxIpStateRequest stateReq(buffer, len);
            if (stateReq.hpaiCtrl().code() != IPV4_UDP)
                break;
            const uint32_t addr = stateReq.hpaiCtrl().ipAddress() ? stateReq.hpaiCtrl().ipAddress() : remoteAddr;
            const uint16_t port = stateReq.hpaiCtrl().ipPortNumber() ? stateReq.hpaiCtrl().ipPortNumber() : remotePort;
            KnxIpStateResponse stateRes(stateReq.channelId(), E_CONNECTION_ID);
#ifdef KNX_ACTIVITYCALLBACK
            if(_dllcb)
                _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_SEND << KNX_ACTIVITYCALLBACK_DIR) | (KNX_ACTIVITYCALLBACK_IPUNICAST));
#endif
            sendControlUniCast(addr, port, stateRes.data(), stateRes.totalLength());
            break;
        }
        case DisconnectRequest:
        {
            // Acknowledged with a DISCONNECT_RESPONSE (03_08_02 5.5 p.14); no channel exists, so E_CONNECTION_ID with the
            // request's channel id (08_TSSH 3.6.2 p.23).
            if (len < KNXIP_HEADER_LEN + 2 + LEN_IPHPAI)
                break;

            KnxIpDisconnectRequest discReq(buffer, len);
            if (discReq.hpaiCtrl().code() != IPV4_UDP)
                break;
            const uint32_t addr = discReq.hpaiCtrl().ipAddress() ? discReq.hpaiCtrl().ipAddress() : remoteAddr;
            const uint16_t port = discReq.hpaiCtrl().ipPortNumber() ? discReq.hpaiCtrl().ipPortNumber() : remotePort;
            KnxIpDisconnectResponse discRes(discReq.channelId(), E_CONNECTION_ID);
#ifdef KNX_ACTIVITYCALLBACK
            if(_dllcb)
                _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_SEND << KNX_ACTIVITYCALLBACK_DIR) | (KNX_ACTIVITYCALLBACK_IPUNICAST));
#endif
            sendControlUniCast(addr, port, discRes.data(), discRes.totalLength());
            break;
        }
        // Without tunnelling no connection exists, so these responses and the tunnel-only frames are dropped quietly.
        case ConnectResponse:
        case ConnectionStateResponse:
        case DisconnectResponse:
        case DeviceConfigurationRequest:
        case DeviceConfigurationAck:
        case TunnelingRequest:
        case TunnelingAck:
            break;
#endif
        case SearchRequestExt:
        {
            #if KNX_SERVICE_FAMILY_CORE >= 2
            // the discovery endpoint HPAI follows the header, as for SEARCH_REQUEST above
            if (len < KNXIP_HEADER_LEN + LEN_IPHPAI)
                break;

            loopHandleSearchRequestExtended(buffer, len, remoteAddr, remotePort);
            #endif
            break;
        }
        // Both consumed without a log line per datagram.
        case RoutingLostMessage:
        {
            // 03_08_05 5.3 p.16: struct length, DeviceState, NumberOfLostMessages (2 octets).
            // A truncated frame is ignored (03_08_02 6.2); our own report, if looped back, is not counted.
            const uint32_t ownAddr = _platform.currentIpAddress();
            if (_counters != nullptr && len >= KNXIP_HEADER_LEN + 4 && remoteAddr != htonl(ownAddr))
                _counters->incrementLostMessageRx(getWord(buffer + KNXIP_HEADER_LEN + 2));
            break;
        }
#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1
        case RemoteDiagnosticRequest:
        case RemoteBasicConfigurationRequest:
        case RemoteResetRequest:
#ifdef USE_DATASECURE
            if (!remoteConfOn())
                break; // device Security Mode: the family is ignored (03_08_09 2.2.1.4.7 p.14)
#endif
            if (_remoteConf)
                handleRemote(code, buffer, (uint16_t)len, remoteAddr, remotePort);
            break;
        case RemoteDiagnosticResponse:
            break; // a server answers none (08_TSSH 7.3.1 p.127)
#endif
#ifdef KNX_IP_SECURE_ROUTING
        case SecureWrapper:
        case TimerNotify:
            secureRoutingReceived(buffer, (uint16_t)len, remoteAddr);
            break;
#endif
        case RoutingBusy:
#ifdef KNX_IS_ROUTER
#ifdef KNX_IP_SECURE_ROUTING
            if (_srtOn)
                break; // secured: only a ROUTING_BUSY in a SECURE_WRAPPER holds sending (srtDeliver())
#endif
            handleRoutingBusy(buffer, (uint16_t)len, remoteAddr);
#else
            // 03_08_05 5.4 Figure 8 p.17: header + 6 (03_02_06 Figure 4 shows + 4, its own fields add to 6); a
            // shorter frame is ignored. Holding back own ROUTING_INDICATIONs is implemented for the router only.
            if (_counters != nullptr && len >= KNXIP_HEADER_LEN + 6)
                _counters->incrementBusyRx();
#endif
            break;
        default:
        {
#ifdef KNX_TUNNELING
            if(!_ipTunnelServer.HandleIpFrame(buffer, len, remoteAddr, remotePort))
#endif
            {
                print("Unhandled KNX-IP service identifier: ");
                println(code, HEX);
            }
            break;
        }

    }
    return true;
}

#if KNX_SERVICE_FAMILY_CORE >= 2
void IpDataLinkLayer::loopHandleSearchRequestExtended(uint8_t* buffer, uint16_t length, uint32_t remoteAddr, uint16_t remotePort)
{
    KnxIpSearchRequestExtended searchRequest(buffer, length);
    if (!searchRequest.valid) return;
#ifdef KNX_TCP
    // To the control endpoint over TCP (03_08_02 7.6.3.1 p.33; 08_TSSK 2.5.11): only the TCP route-back HPAI (8.6.2.1 p.49)
    if (_replyTcpSlot >= 0)
    {
        if (searchRequest.hpai().code() != IPV4_TCP || searchRequest.hpai().ipAddress() != 0 || searchRequest.hpai().ipPortNumber() != 0)
            return;
    }
    else
#endif
    if (searchRequest.hpai().code() != IPV4_UDP) return;

    if(searchRequest.srpByProgMode)
    {
        if(!_deviceObject.progMode()) return;
    }

    if(searchRequest.srpByMacAddr)
    {
        if (searchRequest.srpMacAddr == nullptr)
            return;
        // PID_MAC_ADDRESS is a CallbackProperty and keeps no data block, so propertyData() has nothing to
        // hand out - the old unchecked cast compared the requested MAC against six octets of code. Read it
        // through the property and answer nothing when it cannot be read.
        uint8_t mac[6] = {0};
        uint8_t macCount = 1;
        _ipParameters.readProperty(PID_MAC_ADDRESS, 1, macCount, mac);
        if (macCount == 0)
            return;
        for(int i = 0; i<6;i++)
            if(searchRequest.srpMacAddr[i] != mac[i])
                return;
    }

    //defaults: "Device Information DIB", "Extended Device Information DIB" and "Supported Services DIB".
    int dibLength = LEN_DEVICE_INFORMATION_DIB + lenSuppSvcDib(LEN_SUPP_SVC_DIB_EXT, remoteConfOn()) + LEN_EXTENDED_DEVICE_INFORMATION_DIB;

    // every Select By Service SRP on its own (03_08_02 7.6.3.3.1 p.34); the parser has checked each block fits
    for (uint16_t pos = 0; searchRequest.srpByService && pos + 2 <= searchRequest.srpLength; pos += searchRequest.srpBegin[pos])
    {
        const uint8_t* srp = searchRequest.srpBegin + pos;
        if ((srp[1] & 0x7F) != 0x03)
            continue;
        const uint8_t length = srp[0];
        const uint8_t* currentPos = srp + 2;
        for(int i = 0; i < (length-2)/2; i++)
        {
            uint8_t serviceFamily = (currentPos + i*2)[0];
            uint8_t version = (currentPos + i*2)[1];
            // 03_08_02 7.6.3.3.5: not supported, or supported only in a lower version -> no response.
            const int supported = supportedFamilyVersion(serviceFamily, remoteConfOn());
            if (supported < 0 || version > supported) return;
        }
    }

    if(searchRequest.srpRequestDIBs)
    {
        //println("srpRequestDIBs");
        if(searchRequest.requestedDIB(IP_CONFIG))
            dibLength += LEN_IP_CONFIG_DIB; //16

        if(searchRequest.requestedDIB(IP_CUR_CONFIG))
            dibLength += LEN_IP_CURRENT_CONFIG_DIB; //20

        if(searchRequest.requestedDIB(KNX_ADDRESSES))
        {uint16_t length = 0;
            _ipParameters.readPropertyLength(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, length);
            dibLength += 4 + length*2;
        }

    }

#ifdef KNX_IP_SECURE
    // 03_08_09 2.6.2.2 p.54: the Secured Service Families DIB whenever a family requires security, else not at all
    uint8_t secured[3][2];
    uint8_t securedCount = 0;
    for (uint8_t family : {(uint8_t)DeviceManagement, (uint8_t)Tunnelling, (uint8_t)Routing})
    {
        const uint8_t version = _ipParameters.securedFamilyVersion(family);
        if (version != 0)
        {
            secured[securedCount][0] = family;
            secured[securedCount][1] = version;
            securedCount++;
        }
    }
    if (securedCount != 0)
        dibLength += 2 + 2 * securedCount;
#endif

#ifdef KNX_TUNNELING
    // a tunnelling device always adds the Tunnelling Information DIB to 020Ch
    // (06 Profiles 5.8.3.3.2 p.67 no. 4), one slot per address PID 79 lists
    uint16_t tunnelIa[KNX_TUNNELING];
    uint16_t tunnelStatus[KNX_TUNNELING];
    // bit U of a reserved slot for this requester, matched as the connect path matches it: the source (the TCP peer over
    // TCP), and only if the HPAI is route back or points there (03_08_04 5.4.3.3.3 p.30)
    const uint32_t searchHpaiIp = searchRequest.hpai().ipAddress();
    const uint32_t requester = (searchHpaiIp == 0 || searchHpaiIp == remoteAddr) ? remoteAddr : 0;
    // inside a secure session bit A tells this user's rights (03_08_02 7.5.4.8 p.30)
    const uint8_t tunnelSlotCount = _ipTunnelServer.tunnellingSlots(tunnelIa, tunnelStatus, nullptr, nullptr,
#ifdef KNX_TCP
                                                                     _replySessionId != 0 ? _replyUserId : 0,
#else
                                                                     0,
#endif
                                                                     &requester);
    dibLength += 4 + tunnelSlotCount * 4;
#endif

    KnxIpSearchResponseExtended searchResponse(_ipParameters, _deviceObject, dibLength);

    searchResponse.setDeviceInfo(_ipParameters, _deviceObject); //DescriptionTypeCode::DeviceInfo 1
    searchResponse.setSupportedServices(remoteConfOn()); //DescriptionTypeCode::SUPP_SVC_FAMILIES 2
    // DIB APDU limits from PID 68/69; an unwired server keeps the encoder default.
    uint16_t busApduLength = MAX_APDU_OCTET_COUNT;
    uint16_t localApduLength = MAX_APDU_OCTET_COUNT;
#ifdef USE_CEMI_SERVER
    if (_cemiServerObject != nullptr)
    {
        // property() answers nullptr for a PID the object does not carry - fall back, do not crash.
        Property* busProp = _cemiServerObject->property(PID_MAX_INTERFACE_APDU_LENGTH);
        Property* localProp = _cemiServerObject->property(PID_MAX_LOCAL_APDU_LENGTH);
        if (busProp != nullptr) busProp->read(busApduLength);
        if (localProp != nullptr) localProp->read(localApduLength);
    }
#endif

    // 08_TSSK 2.6.18 p.258-259: follows the TP1 line; the KNX fault bit of PID 69 is the source of the router's PID 51 too
    searchResponse.setExtendedDeviceInfo(localApduLength, _ipParameters.deviceState() & IpParameterObject::DeviceStateKnxFault);

    if(searchRequest.srpRequestDIBs)
    {
        if(searchRequest.requestedDIB(IP_CONFIG))
            searchResponse.setIpConfig(_ipParameters);

        if(searchRequest.requestedDIB(IP_CUR_CONFIG))
            searchResponse.setIpCurrentConfig(_ipParameters);

        if(searchRequest.requestedDIB(KNX_ADDRESSES))
            searchResponse.setKnxAddresses(_ipParameters, _deviceObject);
    }
#ifdef KNX_IP_SECURE
    if (securedCount != 0)
        searchResponse.setSecuredServices(secured, securedCount);
#endif

#ifdef KNX_TUNNELING
    searchResponse.setTunnelingInfo(tunnelIa, tunnelStatus, tunnelSlotCount, busApduLength);
#else
    (void)busApduLength; // only the Tunnelling Information DIB carries it
#endif

    if(searchResponse.totalLength() > 500)
    {
        printf("skipped response length > 500. Length: %d bytes\n", searchResponse.totalLength());
        return;
    }

    // 03_08_02 8.6.2.2 p.49: 0.0.0.0:0 is route back to the sender; a zero address or port alone is invalid, ignored
    const uint32_t hpaiAddr = searchRequest.hpai().ipAddress();
    const uint16_t hpaiPort = searchRequest.hpai().ipPortNumber();
    if ((hpaiAddr == 0) != (hpaiPort == 0))
        return;
    sendControlUniCast(hpaiAddr ? hpaiAddr : remoteAddr, hpaiPort ? hpaiPort : remotePort, searchResponse.data(), searchResponse.totalLength());
}
#endif



// The system setup group is where every IP system broadcast goes, whatever the routing group is set to
// (03_02_06 4.1.3). Sending to a multicast address needs no membership -- only receiving does -- so the
// unicast API, which is the only one carrying a destination, does the job here.
// The 50/s limit of 03_02_06 2.1 p.6 covers ROUTING_INDICATIONs only: a ROUTING_SYSTEM_BROADCAST is neither refused nor counted by it.
bool IpDataLinkLayer::sendSystemBroadcast(CemiFrame& frame)
{
    KnxIpRoutingSystemBroadcast packet(frame);
#ifdef KNX_IS_ROUTER
    // 03_02_06 2.1 p.6: held for the pause after a ROUTING_INDICATION; a ROUTING_BUSY does not hold it (4.3.5.4 p.13).
    // Held on the routing group (the "assigned multicast address") and behind one already held; kSbcSlots held, a further one is cast off
    // (03_08_05 3.7.3 p.13). Not held without an endpoint.
    if (_sbcCount != 0 && (uint32_t)(millis() - _routingSentAt) >= KNX_ROUTING_SLOW_GAP_MS)
        while (_sbcCount != 0)
            releaseSbc(false); // pause over before loop() released them: the held ones go first
    if (_enabled && (_sbcCount != 0 || (_joinedGroup == _setupGroup && (uint32_t)(millis() - _routingSentAt) < KNX_ROUTING_SLOW_GAP_MS)))
    {
        uint8_t* copy = _sbcCount < kSbcSlots ? new (std::nothrow) uint8_t[packet.totalLength()] : nullptr;
        if (copy == nullptr)
        {
            if (_counters != nullptr)
                _counters->incrementOverflowToIp();
            dataConReceived(frame, false);
            return false;
        }
        memcpy(copy, packet.data(), packet.totalLength());
        _sbcPending[_sbcCount] = copy;
        _sbcPendingLen[_sbcCount] = packet.totalLength();
        _sbcCount++;
        return true; // the L_Data.con follows from releaseSbc()
    }
#endif
    const bool success = sendUniCastCounted(systemSetupMultiCastAddress(), KNXIP_MULTICAST_PORT,
                                            packet.data(), packet.totalLength());
    dataConReceived(frame, success);
    return success;
}

#ifdef KNX_IS_ROUTER
// Dequeues the oldest held ROUTING_SYSTEM_BROADCAST before its L_Data.con; sends it unless discard.
void IpDataLinkLayer::releaseSbc(bool discard)
{
    uint8_t* const datagram = _sbcPending[0];
    const uint16_t len = _sbcPendingLen[0];
    for (uint8_t i = 1; i < _sbcCount; i++)
    {
        _sbcPending[i - 1] = _sbcPending[i];
        _sbcPendingLen[i - 1] = _sbcPendingLen[i];
    }
    _sbcCount--;
    _sbcPending[_sbcCount] = nullptr;
    bool success = false;
    if (discard)
    {
        if (_counters != nullptr)
            _counters->incrementOverflowToIp();
    }
    else
        success = sendUniCastCounted(systemSetupMultiCastAddress(), KNXIP_MULTICAST_PORT, datagram, len);
    CemiFrame frame(datagram + LEN_KNXIP_HEADER, len - LEN_KNXIP_HEADER);
    dataConReceived(frame, success);
    delete[] datagram;
}
#endif

// Opened only while the router holds the mode enabled (it falls back after 20 s), and only where the platform keeps
// it apart from the routing socket. Where the routing socket takes the system setup group itself it is not needed.
void IpDataLinkLayer::enableSystemBroadcast(bool value)
{
    if (value && (_setupOnRoutingSocket || !_platform.multiCastSecondaryIsolated()))
        value = false;
    if (!value)
        _sbcOpenFailed = false;
    if (value == _sbcSocketOpen || (value && _sbcOpenFailed))
        return; // one attempt per mode activation: a refused open must not repeat every pass

    if (!value)
    {
        _platform.closeMultiCastSecondary();
        _sbcSocketOpen = false;
        return;
    }

    if (!_enabled)
        return;

    _sbcSocketOpen = _platform.setupMultiCastSecondary(systemSetupMultiCastAddress(), KNXIP_MULTICAST_PORT);

    if (!_sbcSocketOpen)
    {
        _sbcOpenFailed = true;
        println("IP system broadcast: the system setup group could not be joined");
    }
}

// Only where the platform isolates a second socket (multiCastSecondaryIsolated()); RP2040 and ESP32 use the routing socket.
void IpDataLinkLayer::loopSystemBroadcast()
{
    if (!_sbcSocketOpen)
        return;

    uint8_t buffer[KNXIP_RX_MAX_DATAGRAM];
    int len = _platform.readBytesMultiCastSecondary(buffer, sizeof(buffer));
    receivedSystemBroadcast(buffer, len);
}

void IpDataLinkLayer::changeRoutingGroup(uint32_t group)
{
    if (!_enabled)
    {
#ifdef KNX_IP_SECURE_ROUTING
        if (_joinedGroup != 0 && group != _joinedGroup)
            _srt.newDomain(); // E11 also without an endpoint (03_08_09 2.2.2.3.2.5 p.19)
        _srtGroupKept = false;
#endif
        _joinedGroup = group; // joined with the endpoint
        _groupChangePending = false;
        return;
    }
    _pendingGroup = group;
    _groupChangePending = true;
}

void IpDataLinkLayer::receivedSystemBroadcast(uint8_t* buffer, int len)
{
    if (len < KNXIP_HEADER_LEN)
        return;

    if (buffer[0] != KNXIP_HEADER_LEN || buffer[1] != KNXIP_PROTOCOL_VERSION)
        return;

    uint16_t declaredLen;
    popWord(declaredLen, buffer + 4);
    if (declaredLen != (uint16_t)len)
        return;

    uint16_t code;
    popWord(code, buffer + 2);
    if ((KnxIpServiceType)code != RoutingSystemBroadcast)
        return; // every other service is served on the routing socket

    KnxIpRoutingSystemBroadcast sbc(buffer, len);

    // As on the routing path: valid() rejects a frame of up to eight octets without reading past it.
    if (sbc.frame().totalLenght() == 0 || !sbc.frame().valid())
        return;

    // 03_02_06 4.1.3: a frame whose cEMI does not meet the conditions shall be ignored.
    if (!sbc.cemiIsSystemBroadcast())
        return;
#ifdef KNX_LTE_ROUTING
    // An LTE-HEE zone address 0000h is not the broadcast address 4.1.3 asks for (10_01 7.2 p.62); valid() lets it pass.
    if (sbc.frame().extendedFrameFormat() != 0)
        return;
#endif

    _indicatingSbc = true;
    frameReceived(sbc.frame());
    _indicatingSbc = false;
}

uint32_t IpDataLinkLayer::systemSetupMultiCastAddress()
{
    return _ipParameters.propertyValue<uint32_t>(PID_SYSTEM_SETUP_MULTICAST_ADDRESS);
}

uint32_t IpDataLinkLayer::multiCastAddress()
{
#ifdef KNX_IS_ROUTER
    return _ipParameters.propertyValue<uint32_t>(PID_ROUTING_MULTICAST_ADDRESS);
#else
    // Non-routing device: the fixed system-setup multicast (PID 65) so SEARCH_REQUEST still reaches us.
    // Only one group is joined, so moving 57B0 to PID 66 would cut it off from SEARCH_REQUEST as soon as
    // ETS configures a non-default routing multicast.
    return _ipParameters.propertyValue<uint32_t>(PID_SYSTEM_SETUP_MULTICAST_ADDRESS);
#endif
}

uint32_t IpDataLinkLayer::usableGroup(uint32_t group)
{
    const uint8_t firstOctet = (uint8_t)(group >> 24);
    const bool linkLocal = (group >> 8) == 0xE00000; // 224.0.0.0/24: lwIP refuses these
    if (firstOctet < 224 || firstOctet > 239 || linkLocal)
        return 0xE000170C; // 224.0.23.12, 03_08_02 8.5.2.1
    return group;
}

void IpDataLinkLayer::reinitialise()
{
    // 03_05_02 3.7.1.1.1: PID 67 and PID 66 apply after the restart.
    // Re-joins for a changed group, or for a changed TTL where the platform sets it at the join only.
    const uint8_t ttl = readTtl();
    bool rejoin = false;
#ifdef KNX_IS_ROUTER
    rejoin = (ttl != _ttl) && _platform.multicastTtlAtJoinOnly(); // only a router sends multicast
#endif
    _ttl = ttl;
    _platform.multicastTtl(ttl);
    const uint32_t group = usableGroup(multiCastAddress());
#ifdef KNX_IP_SECURE_ROUTING
    rejoin = rejoin || _srtGroupKept; // a restart retries the requested group and lifts the hold
#endif
    if (group != _joinedGroup || rejoin)
        changeRoutingGroup(group);
}

uint8_t IpDataLinkLayer::readTtl()
{
    uint8_t ttl = 16; // stays the default if the property holds no element
    const Property* ttlProp = _ipParameters.property(PID_TTL);
    if (ttlProp != nullptr)
        ttlProp->read(ttl);
    return ttl;
}

bool IpDataLinkLayer::joinMultiCast()
{
    if (!_platform.setupMultiCast(_joinedGroup, KNXIP_MULTICAST_PORT))
        return false;
#ifdef KNX_IS_ROUTER
    // 03_02_06 4.3.5.2: IP system broadcasts and discovery come on the system setup group whatever the routing
    // group is. Joined on the routing socket where the platform can tell the groups apart per datagram.
    const uint32_t setup = systemSetupMultiCastAddress();
    _setupGroup = setup;
    _setupOnRoutingSocket = (_joinedGroup == setup) || _platform.joinMultiCastExtra(setup);
    if (!_setupOnRoutingSocket)
        println("routing group differs from the system setup group, which is not joined: IP system broadcast and discovery requests on it are not received");
#endif
    return true;
}

/** @brief Rebuild the endpoint after the IP interface changed. Also re-opens unicast where both share a socket. */
// Returns false only when a rebuild was attempted and failed, so the caller can retry; "nothing to
// rebuild" and "address not joinable, socket kept" are both an intact endpoint.
bool IpDataLinkLayer::networkChanged(bool afterOutage)
{
    // No endpoint at all -- including a join that failed at boot. Always try, outage or not: without this
    // the device would keep link and address but answer no SEARCH_REQUEST for the rest of its runtime.
    if (!_enabled)
    {
        // On RP2040 setupMultiCast() joins before it binds and never rolls the join back, so a previous attempt may
        // still hold the membership. Leave first, else every retry only bumps lwIP's use counter silently.
        _platform.closeMultiCast();
        enabled(true);
        return _enabled;
    }

    if (!afterOutage) return true; // endpoint is fresh; a needless Leave prunes the group on a switch

    // Same for the system broadcast socket: it was bound to the interface that just went away. Dropping
    // it here lets the next loop pass rebuild it while the mode is still on.
    enableSystemBroadcast(false);
    _platform.closeMultiCast();
    _enabled = false;
#ifdef KNX_IS_ROUTER
    flushTxQueue();
#endif
    _enabled = joinMultiCast(); // the socket is gone if this failed; enabled() must not claim otherwise
#ifdef KNX_IP_SECURE_ROUTING
    if (_enabled && _srtGroupKept)
        _groupChangePending = true; // loop() tries the requested group again
#endif
#ifdef KNX_TCP
    // the listener was bound to the interface that went away: rebuilt with the endpoint, its connections are gone
    tcpStop();
    if (_enabled)
        tcpStart();
#endif
    return _enabled;
}

void IpDataLinkLayer::enabled(bool value)
{
//    _print("own address: ");
//    _println(_deviceObject.individualAddress());
    if (value && !_enabled)
    {
        // 03_08_03 2.5.17: a runtime write to PID 66 becomes active on reset, so read the property once
        // per device lifetime. An unusable value falls back to the default instead of leaving no endpoint.
        if (_joinedGroup == 0)
            _joinedGroup = usableGroup(multiCastAddress());
        // 03_08_03 2.5.18: PID 67 is the TTL of every multicast send; read per enable, kept across re-joins.
        const uint8_t ttl = readTtl();
        if (ttl == 0)
            println("PID_TTL is 0: multicast datagrams are sent with TTL 0");
        _ttl = ttl;
        _platform.multicastTtl(ttl);
        _enabled = joinMultiCast();        // no endpoint, no enabled(): enabled() must not report a lie
#ifdef KNX_IP_SECURE_ROUTING
        if (_enabled && _srtGroupKept)
            _groupChangePending = true; // loop() tries the requested group again
#endif
#ifdef KNX_TCP
        if (_enabled)
            tcpStart();
#endif
        return;
    }

    if(!value && _enabled)
    {
        // The system broadcast socket goes with it: the mode may still be on, and the next loop pass
        // re-opens it once the endpoint is back. Without this it would survive as a stale handle.
        enableSystemBroadcast(false);
        _platform.closeMultiCast();
        _enabled = false;
#ifdef KNX_TCP
        tcpStop();
#endif
#ifdef KNX_IS_ROUTER
        flushTxQueue();
#endif
        return;
    }
}

bool IpDataLinkLayer::enabled() const
{
    return _enabled;
}

DptMedium IpDataLinkLayer::mediumType() const
{
    return DptMedium::KNX_IP;
}

bool IpDataLinkLayer::sendUniCastCounted(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len)
{
    const bool sent = _platform.sendBytesUniCast(addr, port, buffer, len);
    if (_counters != nullptr)
    {
        if (sent)
            _counters->incrementTransmitToIp();
        else
            _counters->incrementOverflowToIp();
    }
    return sent;
}

// A control datagram (SEARCH responses) is no KNX message: PID 74 when it leaves, never PID 72 (03_08_05 2.3.4).
bool IpDataLinkLayer::sendControlUniCast(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len)
{
#ifdef KNX_TCP
    // 03_08_02 8.4.1 p.43: the answer to a request received over TCP goes back on that connection
    bool sent;
#ifdef KNX_TCP_SECURE
    if (_replySessionId != 0)
        return _secure.send(_replySessionId, buffer, len); // inside a session: wrapped (03_08_09 2.4.1 p.48), counted in secSendTcp
#endif
    sent = _replyTcpSlot >= 0 ? _platform.sendBytesTcp((uint8_t)_replyTcpSlot, buffer, len)
                              : _platform.sendBytesUniCast(addr, port, buffer, len);
#else
    const bool sent = _platform.sendBytesUniCast(addr, port, buffer, len);
#endif
    if (sent && _counters != nullptr)
        _counters->incrementTransmitToIp();
    return sent;
}

#ifdef KNX_IS_ROUTER
// ROUTING_BUSY, ROUTING_LOST_MESSAGE: counted as sendBytes() counts a sent datagram, never PID 72. Callers hold _enabled.
bool IpDataLinkLayer::sendControlMultiCast(uint8_t* bytes, uint16_t length)
{
#ifdef KNX_IP_SECURE_ROUTING
    // secured: the own ROUTING_BUSY and ROUTING_LOST_MESSAGE in a SECURE_WRAPPER, held as Routing.ind on a group change; TIMER_NOTIFY plain
    const bool sent = _srtOn && getWord(bytes + 2) != TimerNotify ? !srtHoldNotify(this) && _srt.send(bytes, length)
                                                                  : _platform.sendBytesMultiCast(bytes, length);
#else
    const bool sent = _platform.sendBytesMultiCast(bytes, length);
#endif
    if (sent && _counters != nullptr && !(_ipParameters.deviceState() & IpParameterObject::DeviceStateIpFault))
        _counters->incrementTransmitToIp();
    return sent;
}
#endif

bool IpDataLinkLayer::sendBytes(uint8_t* bytes, uint16_t length, bool* held)
{
    if (!_enabled)
    {
        if (_counters != nullptr)
            _counters->incrementOverflowToIp(); // no IP endpoint: 03_08_05 7.3.3 case 3.1
        return false;
    }

#ifdef KNX_IP_SECURE_ROUTING
    // secured routing family: every ROUTING_INDICATION leaves in a SECURE_WRAPPER (03_08_09 2.2.1.4.5 p.14)
    const bool sent = _srtOn ? !_srtGroupKept && _srt.send(bytes, length) : _platform.sendBytesMultiCast(bytes, length);
#else
    const bool sent = _platform.sendBytesMultiCast(bytes, length);
#endif
#ifdef KNX_IS_ROUTER
    // A ROUTING_INDICATION the network driver refused stays queued: the W5500 driver refuses it for a ROUTING_BUSY in its
    // receive buffer. Other refusals are counted; the KNX_ROUTING_SEND_RETRIES-th refused attempt counts it as lost.
    if (held != nullptr)
    {
#ifdef KNX_IP_SECURE_ROUTING
        const bool retry = !(_srtOn && _srtGroupKept); // nothing leaves on a group kept: lost at once
#else
        const bool retry = true;
#endif
        if (!sent && retry)
        {
            _platform.pollReceive();
            *held = true;
#ifdef KNX_IP_SECURE_ROUTING
            if (!_srtOn && _platform.routingBusyPending()) // secured, a plain ROUTING_BUSY holds nothing (loopReceive())
#else
            if (_platform.routingBusyPending())
#endif
                return false;
            if (++_sendRefusals < KNX_ROUTING_SEND_RETRIES)
            {
                _routingSentUs = micros();
                return false;
            }
            *held = false;
        }
        _sendRefusals = 0;
    }
#else
    (void)held;
#endif
    if (_counters != nullptr)
    {
        // A send can succeed with the link up but the IP network unreachable; while the IP fault bit (03_08_03 3.5.3) is set, count a loss.
        if (sent && !(_ipParameters.deviceState() & IpParameterObject::DeviceStateIpFault))
            _counters->incrementTransmitToIp();
        else
            _counters->incrementOverflowToIp();
    }
    return sent;
}

#ifdef KNX_IS_ROUTER
// 03_08_05 5.3 Figure 7 p.16. The first loss after a quiet second is reported at once, later ones are summed
// (08_TSSH 6.2.2 p.112: about one second apart). Not subject to the 50/s ROUTING_INDICATION limit.
void IpDataLinkLayer::loopLostMessage()
{
    if (_counters == nullptr || !_enabled)
        return;

    const uint32_t pending = _counters->lostToKnx() - _lostReported; // modulo 2^32, exact across the wrap
    if (pending == 0)
        return;

    const uint32_t now = millis();
    if (now - _lostSentAt < 1000)
        return;
    if (now - _routingSentAt < KNX_ROUTING_SLOW_GAP_MS) // 03_02_06 2.1 p.6: >= 5 ms after a ROUTING_INDICATION
        return;

    const uint8_t deviceState = _ipParameters.deviceState();
    if (deviceState & IpParameterObject::DeviceStateIpFault)
        return; // keep the count until the LAN is back

    const uint16_t count = pending > 0xFFFF ? 0xFFFF : (uint16_t)pending;
    uint8_t frame[KNXIP_HEADER_LEN + 4] = {KNXIP_HEADER_LEN, KNXIP_PROTOCOL_VERSION,
                                           (uint8_t)(RoutingLostMessage >> 8), (uint8_t)RoutingLostMessage,
                                           0x00, KNXIP_HEADER_LEN + 4,
                                           0x04, deviceState, (uint8_t)(count >> 8), (uint8_t)count};
    _lostSentAt = now;
    if (sendControlMultiCast(frame, sizeof(frame)))
        _lostReported += count;
}
#endif

bool IpDataLinkLayer::isSendLimitReached()
{
    // The 51st datagram is refused while the oldest of the last 50 is under 1005 ms old; 5 ms for millis() steps and send-path jitter.
    const uint32_t now = millis();
    if (sendLimitPeek(now))
    {
        println("Dropping packet due to 50p/s limit");
        return true;   // drop packet
    }
    sendLimitRecord(now);
    return false;
}

bool IpDataLinkLayer::sendLimitPeek(uint32_t now) const
{
    return _sendCount >= kSendLimit && (uint32_t)(now - _sendTimes[_sendIdx]) < kSendWindowMs;
}

void IpDataLinkLayer::sendLimitRecord(uint32_t now)
{
    _sendTimes[_sendIdx] = now;
    _sendIdx = (_sendIdx + 1) % kSendLimit;
    if (_sendCount < kSendLimit)
        _sendCount++;
}
#ifdef KNX_TCP
void IpDataLinkLayer::closeAllTcp()
{
    for (uint8_t i = 0; i < KNX_TCP_CONNECTIONS; i++)
        if (_platform.tcpConnectionId(i) != 0)
            closeTcpConnection(i, TcpEndRestart);
}

uint32_t IpDataLinkLayer::tcpNowS() const
{
#ifdef KNX_TUNNELING
    return _ipTunnelServer.uptimeS(); // free of the millis() wrap
#else
    return millis() / 1000;
#endif
}

void IpDataLinkLayer::tcpEnded(uint8_t slot, uint8_t why)
{
    const TcpFrameState& fs = _tcpFs[slot];
    if (fs.id == 0 || why >= TcpEndCount)
        return; // never taken up by the stack: neither accepted nor ended
    if (_platform.tcpConnectionId(slot) != fs.id)
        why = TcpEndPeer; // the platform closed it first, not yet seen by tcpSyncSlot()
    _tcpStats.ended[why]++;
    const uint32_t nowS = tcpNowS();
    TcpLast& last = _tcpLast[slot];
    last.ip = fs.ip;
    last.port = fs.port;
    last.endS = nowS;
    last.durS = nowS - fs.openS;
    last.end = why;
}

void IpDataLinkLayer::tcpConnection(uint8_t slot, TcpConnInfo& out) const
{
    out = TcpConnInfo();
    if (slot >= KNX_TCP_CONNECTIONS)
        return;
    const uint32_t nowS = tcpNowS();
    const TcpLast& last = _tcpLast[slot];
    out.lastEnd = last.end;
    if (last.end != TcpEndNone)
    {
        out.lastIp = last.ip;
        out.lastPort = last.port;
        out.lastAgoS = nowS - last.endS;
        out.lastDurS = last.durS;
    }
    const TcpFrameState& fs = _tcpFs[slot];
    if (fs.id == 0)
        return;
    out.id = fs.id;
    out.remoteIp = fs.ip;
    out.remotePort = fs.port;
    out.openS = nowS - fs.openS;
    out.waiting = _platform.tcpAvailable(slot);
    out.frames = fs.frames;
    out.skipped = fs.skipped;
#ifdef KNX_TUNNELING
    out.channels = _ipTunnelServer.tcpChannels(slot, fs.id);
#endif
#ifdef KNX_TCP_SECURE
    out.sessions = _secure.sessionsOn(slot);
#endif
    out.idle = out.channels == 0 && out.sessions == 0; // as tcpInnerActive()
    if (out.idle)
        out.idleMs = millis() - fs.lastRxMs;
}

bool IpDataLinkLayer::tcpTimedOut(uint8_t slot, uint32_t id)
{
    bool timedOut = _tcpSessionTimedOut[slot];
    _tcpSessionTimedOut[slot] = false;
#ifdef KNX_TUNNELING
    timedOut = _ipTunnelServer.takeTcpTimeout(slot, id) || timedOut;
#else
    (void)id;
#endif
    return timedOut;
}

void IpDataLinkLayer::tcpStart()
{
#ifdef KNX_TCP_SECURE
    _ipTunnelServer.secureSender(secTunnelSend, this);
#endif
    for (uint8_t i = 0; i < KNX_TCP_CONNECTIONS; i++)
        _tcpFs[i] = TcpFrameState();
    // the control endpoint takes UDP and TCP on the same port (03_08_02 8.6.3.3 p.51)
    _tcpListening = _platform.setupTcpServer(KNXIP_MULTICAST_PORT);
    _tcpSetupMs = millis();
}

void IpDataLinkLayer::tcpStop()
{
    for (uint8_t i = 0; i < KNX_TCP_CONNECTIONS; i++)
        tcpEnded(i, TcpEndEndpoint); // before the platform closes them: one already gone stays an end by the peer
    if (_tcpListening)
        _platform.closeTcpServer();
    _tcpListening = false;
    for (uint8_t i = 0; i < KNX_TCP_CONNECTIONS; i++)
    {
        if (_tcpFs[i].id != 0)
            dropTcpInner(i, _tcpFs[i].id);
        _tcpFs[i] = TcpFrameState();
        _platform.tcpSlotRelease(i);
    }
}

void IpDataLinkLayer::dropTcpInner(uint8_t slot, uint32_t id)
{
    // closing a TCP connection closes every connection and session inside it (03_08_02 8.4.3.5 p.46)
    _tcpSessionTimedOut[slot] = false;
#ifdef KNX_TCP_SECURE
    _secure.tcpConnectionClosed(slot);
#endif
#ifdef KNX_TUNNELING
    _ipTunnelServer.dropTcpChannels(slot, id);
#else
    (void)slot;
    (void)id;
#endif
}

bool IpDataLinkLayer::tcpInnerActive(uint8_t slot, uint32_t id)
{
#ifdef KNX_TCP_SECURE
    if (_secure.active(slot))
        return true; // a Secure Session is active (03_08_02 8.4.3.3 p.46)
#endif
#ifdef KNX_TUNNELING
    return _ipTunnelServer.hasTcpChannel(slot, id);
#else
    (void)slot;
    (void)id;
    return false;
#endif
}

void IpDataLinkLayer::closeTcpConnection(uint8_t slot, uint8_t why)
{
    tcpEnded(slot, why);
    if (_tcpFs[slot].id != 0)
        dropTcpInner(slot, _tcpFs[slot].id);
    _tcpFs[slot] = TcpFrameState();
    _platform.closeTcp(slot);
}

void IpDataLinkLayer::tcpSyncSlot(uint8_t slot, uint32_t now)
{
    TcpFrameState& fs = _tcpFs[slot];
    const uint32_t id = _platform.tcpConnectionId(slot);
    if (id != fs.id)
    {
        if (fs.id != 0)
        {
            tcpEnded(slot, TcpEndPeer);
            dropTcpInner(slot, fs.id); // the previous connection in this slot is gone, maybe closed from a network callback
        }
        fs = TcpFrameState();
        fs.id = id;
        fs.lastRxMs = now; // an idle connection times out 10 s after it was set up (08_TSSK 2.5.17)
        if (id != 0)
        {
            _tcpStats.accepted++;
            fs.ip = _platform.tcpRemoteIp(slot);
            fs.port = _platform.tcpRemotePort(slot);
            fs.openS = tcpNowS();
        }
    }
    if (id == 0)
        _platform.tcpSlotRelease(slot); // its inner state is gone: a new connection may take the slot
}

void IpDataLinkLayer::loopTcp()
{
    if (!_enabled)
        return;
    const uint32_t now = millis();
    if (!_tcpListening)
    {
        if ((uint32_t)(now - _tcpSetupMs) < kTcpSetupRetryMs)
            return;
        _tcpListening = _platform.setupTcpServer(KNXIP_MULTICAST_PORT);
        _tcpSetupMs = now;
        if (!_tcpListening)
            return;
    }
    _platform.loopTcpServer();
    for (uint8_t slot = 0; slot < KNX_TCP_CONNECTIONS; slot++)
        tcpSyncSlot(slot, now);
#ifdef KNX_TCP_SECURE
    _secure.loop(); // session timers (03_08_09 2.2.3.5.2 E06), after the sessions of gone connections were dropped
#endif
    uint8_t frame[KNX_TCP_FRAME_CAP];

    for (uint8_t slot = 0; slot < KNX_TCP_CONNECTIONS; slot++)
    {
        TcpFrameState& fs = _tcpFs[slot];
        const uint32_t id = fs.id;
        if (id == 0)
            continue;

        uint32_t consumed = 0;
        uint16_t avail = _platform.tcpAvailable(slot);
        uint8_t frames = 0;
        bool closed = false;
        // 03_08_02 Core 8.4.3.3 p.45: frames are recovered from the octet stream by their header
        while (!closed)
        {
            // rest of an oversized frame: skipped, the connection stays (up to 65535 octets)
            if (fs.skip > 0)
            {
                const uint16_t n = _platform.tcpConsume(slot, fs.skip < avail ? (uint16_t)fs.skip : avail);
                fs.skip -= n;
                consumed += n;
                avail -= n;
                if (fs.skip > 0)
                    break;
            }
            if (avail < KNXIP_HEADER_LEN || frames >= kRxPerLoop)
                break; // wait for the rest; a partial frame is no error
            uint8_t hdr[KNXIP_HEADER_LEN];
            // a slot closed from a network callback is not taken again before tcpSyncSlot(): the id tells
            if (_platform.tcpPeek(slot, hdr, sizeof(hdr)) != sizeof(hdr) || _platform.tcpConnectionId(slot) != id)
            {
                closed = true;
                break;
            }
            const uint16_t total = getWord(hdr + 4);
            if (hdr[0] != KNXIP_HEADER_LEN || hdr[1] != KNXIP_PROTOCOL_VERSION || total < KNXIP_HEADER_LEN)
            {
                closeTcpConnection(slot, TcpEndHeader); // header not well-formed: close the TCP connection
                closed = true;
                break;
            }
            if (total > KNX_TCP_FRAME_CAP)
            {
                _platform.tcpConsume(slot, KNXIP_HEADER_LEN); // longer than the receive buffer: skip the body
                fs.skip = total - KNXIP_HEADER_LEN;
                fs.skipped++;
                consumed += KNXIP_HEADER_LEN;
                avail -= KNXIP_HEADER_LEN;
                continue;
            }
            if (avail < total)
                break;
            if (_platform.tcpPeek(slot, frame, total) != total || _platform.tcpConnectionId(slot) != id)
            {
                closed = true;
                break;
            }
            _platform.tcpConsume(slot, total);
            consumed += total;
            frames++;
            fs.frames++;
            dispatchTcpFrame(frame, total, slot, id);
            if (fs.id != id || _platform.tcpConnectionId(slot) != id)
            {
                closed = true; // closed while the frame was handled: tcpSyncSlot() drops what was inside it
                break;
            }
            avail = _platform.tcpAvailable(slot);
        }
        if (closed)
            continue;

        // Receive timeout (8.4.3.2a p.44, 8.4.3.3 p.45): restarted by every received octet; none while an inner
        // connection is active. Octets arrived when some were consumed or the ring holds more than after the last pass.
        const uint16_t left = _platform.tcpAvailable(slot);
        if (consumed > 0 || left > fs.lastAvail)
            fs.lastRxMs = now;
        fs.lastAvail = left;
        // the last inner connection or session ended by a server timeout: close at once (8.4.3.2b p.44, 8.4.3.3 p.45)
        if (tcpTimedOut(slot, id) && !tcpInnerActive(slot, id))
        {
            closeTcpConnection(slot, TcpEndInnerTimeout);
            continue;
        }
        if (tcpInnerActive(slot, id))
            fs.lastRxMs = now; // the 10 s start over when the last inner connection ends (08_TSSK 2.5.17)
        else if ((uint32_t)(now - fs.lastRxMs) >= KNX_TCP_IDLE_MS)
            closeTcpConnection(slot, TcpEndIdle);
    }
}

void IpDataLinkLayer::dispatchTcpFrame(uint8_t* frame, uint16_t length, uint8_t slot, uint32_t id, uint16_t sessionId, uint8_t userId)
{
    const int16_t outerSlot = _replyTcpSlot; // a session's inner frame is handled inside the outer wrapper's dispatch
    const uint16_t outerSession = _replySessionId;
    const uint8_t outerUser = _replyUserId;
    _replySessionId = sessionId;
    _replyUserId = userId;
#ifdef KNX_ACTIVITYCALLBACK
    if (_dllcb)
        _dllcb->activity((_netIndex << KNX_ACTIVITYCALLBACK_NET) | (KNX_ACTIVITYCALLBACK_DIR_RECV << KNX_ACTIVITYCALLBACK_DIR));
#endif
    _replyTcpSlot = slot;
    switch ((KnxIpServiceType)getWord(frame + 2))
    {
        case DescriptionRequest:
        {
            // 03_08_02 7.7.2 p.36: answered on this connection, which stays open; 8.6.2.1 p.49: TCP route back only
            if (length < KNXIP_HEADER_LEN + LEN_IPHPAI)
                break;
            KnxIpDescriptionRequest descReq(frame, length);
            if (descReq.hpaiCtrl().code() != IPV4_TCP || descReq.hpaiCtrl().ipAddress() != 0 || descReq.hpaiCtrl().ipPortNumber() != 0)
                break;
            KnxIpDescriptionResponse descRes(_ipParameters, _deviceObject, remoteConfOn());
            sendControlUniCast(0, 0, descRes.data(), descRes.totalLength());
            break;
        }
#if KNX_SERVICE_FAMILY_CORE >= 2
        case SearchRequestExt:
            // to the control endpoint over UDP or TCP (03_08_02 7.6.3.1 p.33)
            if (length >= KNXIP_HEADER_LEN + LEN_IPHPAI)
                loopHandleSearchRequestExtended(frame, length, _platform.tcpRemoteIp(slot), 0); // the peer: the requester of a reserved slot
            break;
#endif
        // Discovery is UDP only (7.6.1 p.31, 8.6.3.2 p.50); routing is multicast (8.4.1 p.43). Skipped, the
        // connection stays open (8.4.3.3 p.45), like every service not handled here.
#ifdef KNX_TCP_SECURE
        case SessionRequest:
        case SecureWrapper:
            if (sessionId == 0) // sessions are not nested (03_08_09 2.2.3.5.1 p.27)
                _secure.received(slot, true, frame, length);
            break;
#endif
        case SearchRequest:
        case RoutingIndication:
        case RoutingSystemBroadcast:
        case RoutingLostMessage:
        case RoutingBusy:
            break;
        default:
#ifdef KNX_TUNNELING
            _ipTunnelServer.HandleTcpFrame(frame, length, slot, id, _platform.tcpRemoteIp(slot), sessionId, userId);
#else
            (void)id;
            (void)userId;
#endif
            break;
    }
    _replyTcpSlot = outerSlot;
    _replySessionId = outerSession;
    _replyUserId = outerUser;
}

#ifdef KNX_TCP_SECURE
bool IpDataLinkLayer::secSendTcp(void* ctx, uint8_t tcp, const uint8_t* data, uint16_t len)
{
    // every frame of a session leaves here, wrapped or not: PID 74 counts it once (its callers do not)
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    const bool sent = self->_platform.sendBytesTcp(tcp, data, len);
    if (sent && self->_counters != nullptr)
        self->_counters->incrementTransmitToIp();
    return sent;
}

bool IpDataLinkLayer::secDac(void* ctx, uint8_t key[16])
{
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    if (self->_dacFn != nullptr)
        return self->_dacFn(self->_keyCtx, key);
    return self->_ipParameters.deviceAuthenticationCode(key); // PID 92 (03_08_09 2.3.1.3 p.38)
}

bool IpDataLinkLayer::secHash(void* ctx, uint8_t userId, uint8_t key[16])
{
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    if (self->_hashFn != nullptr)
        return self->_hashFn(self->_keyCtx, userId, key);
    return self->_ipParameters.passwordHash(userId, key); // PID 93 (2.3.1.4 p.39)
}

void IpDataLinkLayer::secSerial(void* ctx, uint8_t serial[6])
{
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    memcpy(serial, self->_deviceObject.propertyData(PID_SERIAL_NUMBER), 6);
}

void IpDataLinkLayer::secDeliver(void* ctx, uint16_t sessionId, uint8_t userId, uint8_t tcp, uint8_t* frame, uint16_t len)
{
    // decrypted frame of a session (03_08_09 2.2.1.4): dispatchTcpFrame drops routing and nested sessions, the tunnel
    // server checks the user at CONNECT_REQUEST, a channel takes frames of its own session only (sameTransport)
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    self->dispatchTcpFrame(frame, len, tcp, self->_tcpFs[tcp].id, sessionId, userId);
}

void IpDataLinkLayer::secClose(void* ctx, uint16_t sessionId)
{
    // A2, A3, A5, A6: the connections in the session end without a frame to the client
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
#ifdef KNX_TUNNELING
    self->_ipTunnelServer.dropSessionChannels(sessionId);
#else
    (void)self;
    (void)sessionId;
#endif
}

void IpDataLinkLayer::secTimedOut(void* ctx, uint16_t sessionId, uint8_t tcp)
{
    (void)sessionId;
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    if (tcp < KNX_TCP_CONNECTIONS)
        self->_tcpSessionTimedOut[tcp] = true;
}

bool IpDataLinkLayer::secTunnelSend(void* ctx, uint16_t sessionId, const uint8_t* frame, uint16_t len)
{
    return ((IpDataLinkLayer*)ctx)->_secure.send(sessionId, frame, len);
}
#endif
#endif

#ifdef KNX_IP_SECURE_ROUTING
bool IpDataLinkLayer::routingSecured(bool on, bool powerUp)
{
    _srtOn = on;
    _srtPowerUp = powerUp;
    if (!on)
    {
        _srt.stop(); // plain: no TIMER_NOTIFY sent or received (03_08_09 2.2.1.4.5 p.14)
        return true;
    }
    if (!KnxRandom::instantiated())
    {
        uint8_t serial[6];
        srtSerial(this, serial);
        KnxRandom::instantiate(serial, sizeof(serial)); // without entropy no random tag: no periodic TIMER_NOTIFY (knx_random.h)
    }
    if (!_srt.running() && !_srt.start(powerUp))
        return false;
    _srtPowerUp = false;
    return true;
}

// SECURE_WRAPPER and TIMER_NOTIFY of the routing endpoint only (03_08_09 2.2.1.4.5 p.14); our own ones looped back are ignored.
void IpDataLinkLayer::secureRoutingReceived(const uint8_t* buffer, uint16_t len, uint32_t remoteAddr)
{
    if (!_srtOn || _srtGroupKept || remoteAddr == htonl(_platform.currentIpAddress()))
        return;
    const uint32_t dest = _platform.lastMulticastDestination();
    if (dest != 0 && dest != _joinedGroup)
        return;
    _srtRemote = remoteAddr;
    _srtRxUs = micros();
    _srt.received(buffer, len); // loop() reads no datagram while the unit is busy, so it is taken
}

void IpDataLinkLayer::loopSecureRouting()
{
    if (_srtOn && !_srt.running() && _srt.start(_srtPowerUp)) // secured before the timer storage was ready: start once it is
        _srtPowerUp = false;
    _srt.loop();
    // every frame with a valid MAC gives its reception time to the DRBG (03_08_09 2.2.4.1 p.36)
    const KnxIpSecureRouting::Counters& c = _srt.counters();
    const uint32_t authentic = c.rxWrapper + c.rxNotify + c.dropOutdated + c.dropInner;
    if (authentic != _srtAuthentic)
    {
        _srtAuthentic = authentic;
        KnxRandom::frameEvent(_srtRxUs);
    }
}

// SECURE_WRAPPER (counted once, by sendBytes() or sendControlMultiCast()) and TIMER_NOTIFY (a control datagram) to the routing group
bool IpDataLinkLayer::srtSend(void* ctx, const uint8_t* data, uint16_t len)
{
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    if (!self->_enabled)
        return false;
    if (getWord(data + 2) == TimerNotify)
        return self->sendControlMultiCast(const_cast<uint8_t*>(data), len);
    return self->_platform.sendBytesMultiCast(const_cast<uint8_t*>(data), len);
}

// a domain address write applies the new key at once and the new group in the next loop(): nothing secured goes to the old
// group under the new key, neither while the change waits nor when the old group is kept (03_05_02 2.13 step 4 p.26;
// 03_08_09 2.3.1.2.4 p.38)
bool IpDataLinkLayer::srtHoldNotify(void* ctx)
{
    const IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    return self->_groupChangePending || self->_srtGroupKept;
}

void IpDataLinkLayer::srtSerial(void* ctx, uint8_t serial[6])
{
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    memcpy(serial, self->_deviceObject.propertyData(PID_SERIAL_NUMBER), 6);
}

// A2: the routing frame of an accepted SECURE_WRAPPER (header and length checked by the unit), handled as a plain one
void IpDataLinkLayer::srtDeliver(void* ctx, uint8_t* frame, uint16_t len)
{
    IpDataLinkLayer* self = (IpDataLinkLayer*)ctx;
    switch (getWord(frame + 2))
    {
        case RoutingIndication:
        {
            if (!self->_rxRoutingIndications)
                break;
            KnxIpRoutingIndication routingIndication(frame, len);
            if (routingIndication.frame().totalLenght() != 0 && routingIndication.frame().valid())
            {
                self->_ipRxSinceBusy = true;
                self->frameReceived(routingIndication.frame());
            }
            break;
        }
        case RoutingBusy:
            self->handleRoutingBusy(frame, len, self->_srtRemote);
            break;
        case RoutingLostMessage:
            if (self->_counters != nullptr && len >= KNXIP_HEADER_LEN + 4)
                self->_counters->incrementLostMessageRx(getWord(frame + KNXIP_HEADER_LEN + 2));
            break;
        default:
            break; // ROUTING_SYSTEM_BROADCAST is received plain on the system setup group only (08_TSSK 2.4.3)
    }
}
#endif

#endif
