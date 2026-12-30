/**
 * @copyright   Copyright (c) 2018-2025, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"
#ifdef USE_IP

#include <stdint.h>
#include "data_link_layer.h"
#include "ip_parameter_object.h"
#include "knx_ip_counters.h"
#include "service_families.h"
#include "ip_tunnel_server.h"
#if defined(KNX_TCP) && defined(KNX_IP_SECURE)
    #include "knx_ip_secure_session.h"
    #if defined(KNX_CRYPTO_AVAILABLE)
        #define KNX_TCP_SECURE // secure unicast sessions run inside the TCP connections (03_08_09 2.2.3)
    #endif
#endif
#ifdef USE_CEMI_SERVER
    #include "cemi_server_object.h"
#endif
#ifdef KNX_IP_SECURE_ROUTING
    #include "knx_ip_secure_routing.h"
    #ifndef KNX_CRYPTO_AVAILABLE
        #error "KNX_IP_SECURE_ROUTING needs a backend of the crypto facade (knx_crypto.h)"
    #endif
#endif

class IpDataLinkLayer : public DataLinkLayer
{
    using DataLinkLayer::_deviceObject;

  public:
    /** @brief KNXnet/IP telegram counters (03_08_03); null on builds that do not keep them. */
    void setCounters(KnxIpCounters* counters) { _counters = counters; }

    /** @brief Source of the extended DIBs' APDU lengths (PID 68/69). Unset = encoder default. */
#ifdef USE_CEMI_SERVER
    void cemiServerObject(CemiServerObject& obj)
    {
        _cemiServerObject = &obj;
#if defined(KNX_TUNNELING) && KNX_SERVICE_FAMILY_TUNNELING >= 2
        _ipTunnelServer.cemiServerObject(&obj);
#endif
    }
#endif
    IpDataLinkLayer(DeviceObject& devObj, IpParameterObject& ipParam,
                    NetworkLayerEntity& netLayerEntity,
                    Platform& platform, BusAccessUnit& busAccessUnit,
#ifdef KNX_TUNNELING
                    IpTunnelServer& ipTunnelServer,
#endif
                    DataLinkLayerCallbacks* dllcb = nullptr);

    void loop();
#ifdef KNX_TCP
    /** @brief TCP side of the control endpoint (03_08_02 Core 8.4.3): frames out of each connection's octet stream.
     *         Called beside loop(), not from it, so its frame buffer is not on the stack together with loop()'s. */
    void loopTcp();
    /** @brief Closes every KNX TCP connection and the channels in them (A_Restart, M_Reset: 03_08_02 8.4.3.2d p.44); the listener stays. */
    void closeAllTcp();

    /** @brief How a TCP connection the stack took up ended; index into TcpStats::ended. */
    enum TcpEnd : uint8_t
    {
        TcpEndPeer = 0,     // closed below the stack: FIN or RST of the peer, network error, partial send (ESP32)
        TcpEndIdle,         // no octet and no inner connection for KNX_TCP_IDLE_MS (03_08_02 8.4.3.2a p.44)
        TcpEndInnerTimeout, // the last inner connection or session ended by a server timeout (8.4.3.2b p.44)
        TcpEndHeader,       // header not well-formed (8.4.3.3 p.45)
        TcpEndRestart,      // A_Restart or M_Reset (8.4.3.2d p.44)
        TcpEndEndpoint,     // the IP endpoint went down or was rebuilt (disable, link change, failed group change); a
                            // connection lwIP already aborted for a new own address counts as peer
        TcpEndCount
    };
    static constexpr uint8_t TcpEndNone = 0xFF;
    /** @brief Counters since start of the connections the KNX loop took up; accepted = open now + the sum of ended. */
    struct TcpStats
    {
        uint32_t accepted = 0;
        uint32_t ended[TcpEndCount] = {};
    };
    /** @brief One TCP slot: the connection in it, if any, and how the previous one ended. */
    struct TcpConnInfo
    {
        uint32_t id = 0;         // Platform::tcpConnectionId(); 0: no connection
        uint32_t remoteIp = 0;   // order of Platform::tcpRemoteIp()
        uint16_t remotePort = 0; // 0: not reported by the platform
        uint8_t channels = 0;    // tunnelling and device management connections inside
        uint8_t sessions = 0;    // secure sessions inside, authenticated or not
        bool idle = false;       // no inner connection or session: the idle timeout runs
        uint32_t idleMs = 0;     // while idle: since the last octet, the accept or the end of the last inner connection
        uint32_t openS = 0;      // seconds since the stack took it up
        uint16_t waiting = 0;    // received octets not handled yet
        uint32_t frames = 0;     // frames handled
        uint32_t skipped = 0;    // frames over KNX_TCP_FRAME_CAP skipped
        uint8_t lastEnd = TcpEndNone; // TcpEnd of the previous connection in this slot
        uint32_t lastIp = 0;
        uint16_t lastPort = 0;
        uint32_t lastAgoS = 0;   // seconds since it ended
        uint32_t lastDurS = 0;   // seconds it was open
    };
    /** @brief The listener takes connections. */
    bool tcpListening() const { return _enabled && _tcpListening; }
    /** @brief State of TCP slot (below KNX_TCP_CONNECTIONS) as the KNX loop last saw it; KNX loop only. */
    void tcpConnection(uint8_t slot, TcpConnInfo& out) const;
    const TcpStats& tcpStats() const { return _tcpStats; }
    /** @brief Connections refused because every slot was taken. */
    uint32_t tcpRefused() const { return _platform.tcpRefusedCount(); }
#endif
#ifdef KNX_TCP_SECURE
    /** @brief Another source of the Device Authentication Code and the password hashes; unset: PID 92 and PID 93. */
    void secureKeySource(void* context, bool (*dac)(void* context, uint8_t key[16]), bool (*hash)(void* context, uint8_t userId, uint8_t key[16]))
    {
        _keyCtx = context;
        _dacFn = dac;
        _hashFn = hash;
    }
    KnxIpSecureSessions& secureSessions() { return _secure; }
#endif
    void enabled(bool value);
    bool enabled() const;
#ifdef KNX_IS_ROUTER
    void foreignSend(bool on) override { _foreignSend = on; }
#endif

    /** @brief Link returned: rebuild the endpoint (03_08_02 Core 4.2). false only if the rebuild failed. */
    bool networkChanged(bool afterOutage);
    DptMedium mediumType() const override;
#ifndef KNX_IS_ROUTER
    bool confirmPending() override { return false; } // every L_Data.con comes within sendFrame()
#endif

    // Interface mode: when false, inbound KNXnet/IP RoutingIndications are ignored. A Tunnelling-only
    // interface (e.g. Bau07B0IP) does not receive group communication over IP -- group comm is on TP.
    // Discovery (SearchRequest) and the tunnel receive-path stay active regardless.
    void enableRoutingIndications(bool value) { _rxRoutingIndications = value; }

    // System setup group socket (03_02_06 4.1.3): opened while the IP SBC mode is on, unless _setupOnRoutingSocket or not isolated.
    void enableSystemBroadcast(bool value);
    /** @brief Move the routing endpoint to another multicast group at the next loop pass (A_DomainAddressSerialNumber_Write). */
    void changeRoutingGroup(uint32_t group);
    bool indicatingIpSystemBroadcast() const override { return _indicatingSbc; }
    /** @brief M_Reset.req: applies PID 67 and the routing group (03_05_02 3.7.1.1.1); re-joins only when one of them requires it. */
    void reinitialise();

#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1
    /** @brief Remote Diagnosis and Configuration (03_08_07): off = the family is not reported and 0740h-0743h are ignored. */
    void remoteConfDiag(bool on) { _remoteConf = on; }
    bool remoteConfDiag() const { return _remoteConf; }
#ifdef USE_DATASECURE
    /** @brief Device Security Mode: while on, the family is not reported and 0740h-0743h are ignored (03_08_09 2.2.1.4.7 p.14). */
    void securityMode(bool (*on)(void* context), void* context)
    {
        _securityModeOn = on;
        _securityModeContext = context;
    }
#endif
#endif

#ifdef KNX_IS_ROUTER
    /** @brief Report LAN->KNX losses with ROUTING_LOST_MESSAGE (03_08_05 2.3.4), about once per second (08_TSSH 6.2.2). */
    void loopLostMessage();
    /** @brief Send ROUTING_BUSY while the TP transmit queue holds too many frames (03_08_05 2.3.5 p.11). */
    void loopRoutingBusy(uint16_t txQueueFill);
    /** @brief True while a received ROUTING_BUSY holds back ROUTING_INDICATIONs; the TP side then acknowledges routed frames with BUSY. */
    bool routingPaused() const { return _busyHold && (int32_t)(millis() - _busyUntil) < 0; }
    /** @brief True while sendFrame() takes one more frame; one from a tunnel also needs room in the tunnel share. */
    bool indicationFits(bool fromTunnel) const { return _enabled && _txCount < kTxQueueSize && (!fromTunnel || _txTunnelCount < kTxTunnelMax); }
    /** @brief The queue takes a ROUTING_INDICATION of this priority: it fits, or priority/FIFO casts off a queued one for it. */
    bool indicationAdmits(bool fromTunnel, Priority priority) const { return indicationFits(fromTunnel) || txVictim(fromTunnel, priorityRank(priority)) >= 0; }
    /** @brief 0 system, 1 urgent, 2 normal, 3 low: the order of priority/FIFO (03_08_05 3.7.2 p.13). */
    static uint8_t priorityRank(Priority p) { return p == SystemPriority ? 0 : p == UrgentPriority ? 1 : p == NormalPriority ? 2 : 3; }
#endif
#ifdef KNX_IP_SECURE_ROUTING
    /** @brief Secure multicast of the routing endpoint: backbone key (PID 91), PID 95/96, mc_timer storage. */
    KnxIpSecureRouting& secureRouting() { return _srt; }
    /**
     * @brief Routing family secured (PID 94, 05h): ROUTING_INDICATIONs leave wrapped, plain ones are ignored (03_08_09 2.2.1.4.5 p.14).
     * @return false when the unit is not running (no mc_timer storage, or not ready yet: loop() starts it once it is, while the endpoint is up);
     *         the family stays secured, no ROUTING_INDICATION leaves or is taken over IP until then.
     */
    bool routingSecured(bool on, bool powerUp);
    bool routingSecured() const { return _srtOn; }
#endif

  private:
#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1
    bool _remoteConf = false;
#ifdef USE_DATASECURE
    bool (*_securityModeOn)(void* context) = nullptr;
    void* _securityModeContext = nullptr;
#endif
    bool _remoteSaved = false;    // a remote configuration was saved since the start
    bool _remoteSaveDue = false;  // a remote configuration waits for its save
    uint32_t _remoteSavedAt = 0;  // millis() of the last save of a remote configuration
    /** @brief Saves a remote configuration at once when the last such save is 5 s ago or none was made since the start;
     *         else at that save + 5 s (remoteSaveLoop()). Nothing moves that time. */
    void remoteSave();
    /** @brief Writes the memory and stamps the time. */
    void remoteSaveNow();
    /** @brief Writes a due remote configuration 5 s after the last save; runs in loop(), also with the endpoint down. */
    void remoteSaveLoop();
    /** @brief 0740h, 0742h and 0743h (03_08_07 4.4 p.6-8); len is the checked datagram length. */
    void handleRemote(uint16_t code, const uint8_t* buffer, uint16_t len, uint32_t remoteAddr, uint16_t remotePort);
    bool remoteSelectorMatches(const uint8_t* selector);
    /** @brief Applies the DIBs of a REMOTE_BASIC_CONFIGURATION_REQUEST; false if one of them does not fit the datagram. */
    bool remoteConfigure(const uint8_t* dibs, uint16_t length, bool apply);
#endif
    bool remoteConfOn() const
    {
#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1
    #ifdef USE_DATASECURE
        if (_securityModeOn != nullptr && _securityModeOn(_securityModeContext))
            return false; // not foreseen with device Security Mode: not reported, 0740h-0743h ignored (03_08_09 2.2.1.4.7 p.14)
    #endif
        return _remoteConf;
#else
        return false;
#endif
    }
    bool joinMultiCast();        // join _joinedGroup
    static uint32_t usableGroup(uint32_t group); // the group, or 224.0.23.12 outside 224.0.0.0/4 or in 224.0.0.0/24
    uint32_t multiCastAddress(); // property source; read once at enable, then latched
    uint32_t systemSetupMultiCastAddress();
    void loopSystemBroadcast();
    void receivedSystemBroadcast(uint8_t* buffer, int len);
    uint32_t _pendingGroup = 0;
    uint8_t readTtl();           // PID 67
    uint8_t _ttl = 16;           // PID 67 as last applied
    bool _indicatingSbc = false; // set around frameReceived() of a 0533h frame
    bool _sbcOpenFailed = false; // the secondary socket could not be opened; no retry until the mode goes off
    bool _setupOnRoutingSocket = false; // the routing socket receives the system setup group (same group, or joined extra)
    uint32_t _setupGroup = 0;           // PID 65 as read at the join
    bool _groupChangePending = false;
    bool sendSystemBroadcast(CemiFrame& frame);
    bool _sbcSocketOpen = false;
    uint32_t _joinedGroup = 0; // 03_08_03 2.5.17: PID 66 becomes active on reset, not at runtime
    KnxIpCounters* _counters = nullptr;
    bool sendUniCastCounted(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len); // a KNX message: PID 74 or 72
#ifdef KNX_TCP
    struct TcpFrameState
    {
        uint32_t id = 0;        // Platform::tcpConnectionId() this state belongs to; 0: no connection
        uint32_t lastRxMs = 0;  // millis() of the last received octet (03_08_02 Core 8.4.3.3 p.45)
        uint32_t skip = 0;      // body octets of an oversized frame still to discard (up to 65529)
        uint16_t lastAvail = 0; // ring fill after the previous pass: more now means octets arrived
        uint16_t port = 0;      // peer, kept for the record of its end
        uint32_t ip = 0;
        uint32_t openS = 0;     // tcpNowS() when the connection was taken up
        uint32_t frames = 0;    // frames handled
        uint32_t skipped = 0;   // oversized frames skipped
    };
    TcpFrameState _tcpFs[KNX_TCP_CONNECTIONS];
    struct TcpLast
    {
        uint32_t ip = 0;
        uint32_t endS = 0;
        uint32_t durS = 0;
        uint16_t port = 0;
        uint8_t end = TcpEndNone;
    };
    TcpLast _tcpLast[KNX_TCP_CONNECTIONS];
    TcpStats _tcpStats;
    uint32_t tcpNowS() const;
    void tcpEnded(uint8_t slot, uint8_t why); // counts and records the end of the connection in _tcpFs[slot]; call before closing it
    bool _tcpListening = false;
    uint32_t _tcpSetupMs = 0; // millis() of the last setupTcpServer(); a failed one is tried again
    static constexpr uint32_t kTcpSetupRetryMs = 1000;
    int16_t _replyTcpSlot = -1; // >= 0 while a frame from that TCP connection is handled: replies go back on it
    uint16_t _replySessionId = 0; // != 0 while an inner frame of that secure session is handled: replies go wrapped
    uint8_t _replyUserId = 0;     // user of that session
    bool _tcpSessionTimedOut[KNX_TCP_CONNECTIONS] = {}; // a session in this connection ended by its timer
    void tcpStart();
    void tcpStop();
    void tcpSyncSlot(uint8_t slot, uint32_t now);
    void dispatchTcpFrame(uint8_t* frame, uint16_t length, uint8_t slot, uint32_t id, uint16_t sessionId = 0, uint8_t userId = 0);
    bool tcpTimedOut(uint8_t slot, uint32_t id);
#ifdef KNX_TCP_SECURE
    void* _keyCtx = nullptr;
    bool (*_dacFn)(void*, uint8_t[16]) = nullptr;
    bool (*_hashFn)(void*, uint8_t, uint8_t[16]) = nullptr;
    static bool secSendTcp(void* ctx, uint8_t tcp, const uint8_t* data, uint16_t len);
    static bool secDac(void* ctx, uint8_t key[16]);
    static bool secHash(void* ctx, uint8_t userId, uint8_t key[16]);
    static void secSerial(void* ctx, uint8_t serial[6]);
    static void secDeliver(void* ctx, uint16_t sessionId, uint8_t userId, uint8_t tcp, uint8_t* frame, uint16_t len);
    static void secClose(void* ctx, uint16_t sessionId);
    static void secTimedOut(void* ctx, uint16_t sessionId, uint8_t tcp);
    static bool secTunnelSend(void* ctx, uint16_t sessionId, const uint8_t* frame, uint16_t len);
    KnxIpSecureSessions _secure{KnxIpSecureSessions::Callbacks{this, secSendTcp, secDac, secHash, secSerial, secDeliver, secClose, secTimedOut}};
#endif
    void closeTcpConnection(uint8_t slot, uint8_t why);
    void dropTcpInner(uint8_t slot, uint32_t id);
    bool tcpInnerActive(uint8_t slot, uint32_t id);
#endif
    bool sendControlUniCast(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len); // PID 74 only
    bool _enabled = false;
    bool _rxRoutingIndications = true;
    // 03_02_06 2.1 p.6: at most 50 ROUTING_INDICATIONs within one second; last 50 send times.
    static constexpr uint8_t kSendLimit = 50;
    static constexpr uint32_t kSendWindowMs = 1005; // 1 s + 5 ms for millis() steps and send-path jitter
    uint32_t _sendTimes[kSendLimit] = {0};
    uint8_t _sendIdx = 0;   // oldest entry once the ring is full
    uint8_t _sendCount = 0;
#ifdef KNX_IS_ROUTER
    uint32_t _lostReported = 0; // KnxIpCounters::lostToKnx() covered by sent reports
    uint32_t _lostSentAt = 0;   // millis() of the last report attempt
    uint32_t _routingSentAt = 0; // millis() of the last ROUTING_INDICATION sent
    uint32_t _routingSentUs = 0; // micros() of the same, for the 20 ms pacing
    // ROUTING_BUSY flow control, 03_08_05 2.3.5 p.10-11
    static_assert(KNX_IP_TX_QUEUE_SIZE >= 1 && KNX_IP_TX_QUEUE_SIZE <= 255, "uint8_t queue indices");
    static constexpr uint8_t kTxQueueSize = KNX_IP_TX_QUEUE_SIZE;
    uint8_t* _txQueue[kTxQueueSize] = {nullptr}; // complete ROUTING_INDICATION datagrams, oldest at _txHead
    uint16_t _txLen[kTxQueueSize] = {0};
    uint8_t _txHead = 0;
    uint8_t _txCount = 0;
    static_assert(KNX_IP_TX_QUEUE_TUNNEL_MAX >= 1 && KNX_IP_TX_QUEUE_TUNNEL_MAX <= KNX_IP_TX_QUEUE_SIZE, "tunnel share within the queue");
    static constexpr uint8_t kTxTunnelMax = KNX_IP_TX_QUEUE_TUNNEL_MAX;
    bool _txFromTunnel[kTxQueueSize] = {false}; // entry was sent by a tunnel client
    uint8_t _txRank[kTxQueueSize] = {0};        // 0 system, 1 urgent, 2 normal, 3 low: the order of priority/FIFO (PID 71)
    uint8_t _txTunnelCount = 0;                 // entries with _txFromTunnel set
    bool _txForeign[kTxQueueSize] = {false};    // entry was routed for another sender with the device IA (foreignSend())
    bool _foreignSend = false;                  // set by the coupler while it routes such a frame
    uint8_t txSlot(uint8_t pos) const { return (uint8_t)((_txHead + pos) % kTxQueueSize); }
    uint8_t txNext() const;
    int txVictim(bool fromTunnel, uint8_t rank) const;
    bool txRemove(uint8_t pos, uint8_t*& datagram, uint16_t& len); // returns _txForeign of the entry
    volatile bool _busyHold = false;  // a ROUTING_BUSY wait is running; cleared once it expired
    volatile uint32_t _busyUntil = 0; // no ROUTING_INDICATION before this time (tw + trandom); read by the TP ACK decision
    uint32_t _busyWaitEnd = 0;        // end of tw alone, for the "higher remaining time" rule
    uint32_t _busyRxAt = 0;           // last ROUTING_BUSY received
    uint32_t _busyRxSrc = 0;          // its sender (network order)
    uint32_t _busyBurstAt = 0;        // first ROUTING_BUSY of the running pause
    uint16_t _busyBurstTw = 0;        // its tw
    uint8_t _sendRefusals = 0;        // routing indications the network driver refused in a row
    uint32_t _busyNDecAt = 0;         // last decrement of _busyN
    uint8_t _busyN = 0;               // ROUTING_BUSY frames in the moving period
    uint32_t _busySentAt = 0;         // last ROUTING_BUSY sent
    bool _busySent = false;
    bool _ipRxSinceBusy = false;      // a ROUTING_INDICATION arrived since our last ROUTING_BUSY
    bool _busyEpisode = false;        // the TP queue is above the threshold and a ROUTING_BUSY went out for it
    bool _busyDecaying = false;       // N decay running (from the resume on)
    void flushTxQueue();
    void confirmQueued(bool success, uint8_t pos = 0); // dequeues the entry pos places behind the head and emits its L_Data.con
    static constexpr uint8_t kSbcSlots = 2;      // 03_08_05 3.7.1 p.13: queues of at least two telegrams
    uint8_t* _sbcPending[kSbcSlots] = {};        // ROUTING_SYSTEM_BROADCASTs held for the pause after a ROUTING_INDICATION, oldest first
    uint16_t _sbcPendingLen[kSbcSlots] = {};
    uint8_t _sbcCount = 0;
    void releaseSbc(bool discard);
    uint32_t _busyPhase = 0;          // golden-ratio sequence for trandom, 0 = not seeded
    uint8_t _busyPauseSlot = 0;       // 0..5: slot 0 takes the low end of the range, slot 3 the high end
    static constexpr int32_t kBusyNoteGapMs = 10;           // N counts ROUTING_BUSY frames this far apart (03_08_05 2.3.5 note 3)
    static constexpr uint32_t kBusyRandomStepMs = 50;       // trandom range per N (03_08_05 2.3.5)
    static constexpr uint32_t kBusyDecayMs = 5;             // tbd: N decay step (03_08_05 2.3.5)
    static constexpr uint32_t kBusySeedMul = 2654435761u;   // Knuth multiplicative hash of the micros() seed
    static constexpr uint32_t kBusyPhaseStep = 0x9E3779B9u; // 2^32 / golden ratio
    static constexpr uint8_t kBusyPauseSlots = 6;
    static constexpr uint8_t kBusySlotLow = 0;              // pause slot that takes the low end of the range
    static constexpr uint8_t kBusySlotHigh = 3;             // pause slot that takes the high end of the range
    void handleRoutingBusy(const uint8_t* buffer, uint16_t len, uint32_t remoteAddr);
    bool canSendIndication(uint32_t now);
    void loopTxQueue();
    enum SendResult : uint8_t { RiSent, RiFailed, RiHeld };
    /** @brief RiHeld: the network driver withheld the datagram for a ROUTING_BUSY waiting in the chip; keep it queued. */
    SendResult sendIndicationNow(uint8_t* data, uint16_t len);
#endif
    bool sendFrame(CemiFrame& frame);
#ifdef KNX_IP_SECURE_ROUTING
    bool _srtOn = false;
    bool _srtPowerUp = false;   // routingSecured(true, true) not started yet: the waiting start is still the power-up one
    bool _srtGroupKept = false; // the requested routing group was not joined, the previous one kept: the key is not used there
    uint32_t _srtRemote = 0;    // sender of the datagram in the unit, as readBytesMultiCast() gives it
    uint32_t _srtRxUs = 0;      // micros() at its intake: entropy for the DRBG (03_08_09 2.2.4.1 p.36)
    uint32_t _srtAuthentic = 0; // frames with a valid MAC already handed to the DRBG
    void secureRoutingReceived(const uint8_t* buffer, uint16_t len, uint32_t remoteAddr);
    void loopSecureRouting();
    static bool srtSend(void* ctx, const uint8_t* data, uint16_t len);
    static void srtSerial(void* ctx, uint8_t serial[6]);
    static void srtDeliver(void* ctx, uint8_t* frame, uint16_t len);
    /** @brief While a routing group change waits for loop() or the previous group is kept, the due TIMER_NOTIFY waits. */
    static bool srtHoldNotify(void* ctx);
    KnxIpSecureRouting _srt{KnxIpSecureRouting::Callbacks{this, srtSend, srtSerial, srtDeliver, nullptr, srtHoldNotify}};
#endif
    static_assert(KNX_IP_RX_PER_LOOP >= 1 && KNX_IP_RX_PER_LOOP <= 255, "uint8_t counter");
    static constexpr uint8_t kRxPerLoop = KNX_IP_RX_PER_LOOP; // datagrams read per loop() at most
#ifdef KNX_IS_ROUTER
    static_assert(KNX_ROUTING_BUSY_TP_FILL >= 1 && KNX_ROUTING_BUSY_TP_FILL <= 0xFFFF, "uint16_t queue fill");
    static_assert(KNX_ROUTING_BUSY_RX_BACKLOG >= 1 && KNX_ROUTING_BUSY_RX_BACKLOG <= 0xFFFF, "uint16_t backlog");
    // >= 6: the real gap exceeds the value - 1 ms; <= 20: the 20 ms pause 03_02_06 2.1 allows, at most 50/s.
    static_assert(KNX_ROUTING_SLOW_GAP_MS >= 6 && KNX_ROUTING_SLOW_GAP_MS <= 20, "KNX_ROUTING_SLOW_GAP_MS out of 6..20");
    static_assert(KNX_ROUTING_INDICATION_GAP_US >= 20001 && KNX_ROUTING_INDICATION_GAP_US <= 100000, "KNX_ROUTING_INDICATION_GAP_US out of 20001..100000");
    static_assert(KNX_ROUTING_SEND_RETRIES >= 1 && KNX_ROUTING_SEND_RETRIES <= 255, "KNX_ROUTING_SEND_RETRIES out of 1..255");
    static_assert(KNX_ROUTING_BUSY_SAME_SOURCE_GAP_MS >= 1 && KNX_ROUTING_BUSY_SAME_SOURCE_GAP_MS <= 10, "KNX_ROUTING_BUSY_SAME_SOURCE_GAP_MS out of 1..10");
    static_assert(KNX_ROUTING_BUSY_BURST_MARGIN_MS >= 0 && KNX_ROUTING_BUSY_BURST_MARGIN_MS <= 20, "KNX_ROUTING_BUSY_BURST_MARGIN_MS out of 0..20");
    static_assert(KNX_ROUTING_BUSY_RESUME_MARGIN_MS >= 0 && KNX_ROUTING_BUSY_RESUME_MARGIN_MS < 50, "KNX_ROUTING_BUSY_RESUME_MARGIN_MS out of 0..49");
#endif
    /** @brief Reads and dispatches one datagram of any service; false when the platform returned none (also after an oversize drop). */
    bool loopReceive();

#if KNX_SERVICE_FAMILY_CORE >= 2
    void loopHandleSearchRequestExtended(uint8_t* buffer, uint16_t length, uint32_t remoteAddr, uint16_t remotePort);
#endif
    bool sendBytes(uint8_t* buffer, uint16_t length, bool* held = nullptr); // a ROUTING_INDICATION: PID 74 or 72
#ifdef KNX_IS_ROUTER
    bool sendControlMultiCast(uint8_t* buffer, uint16_t length); // PID 74 only
#endif
    bool isSendLimitReached();
    bool sendLimitPeek(uint32_t now) const; // true while a send now would exceed 50 per second
    void sendLimitRecord(uint32_t now);

    IpParameterObject& _ipParameters;
    DataLinkLayerCallbacks* _dllcb;
#ifdef USE_CEMI_SERVER
    CemiServerObject* _cemiServerObject = nullptr;
#endif
};
#endif