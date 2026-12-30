/**
 * @copyright   Copyright (c) 2019-2026, Ing-Dom and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"
#ifdef KNX_TUNNELING
// Defined in config.h. No fallback here on purpose: it sizes tunnels[], so a second definition that ever
// diverged would change sizeof(IpTunnelServer) between translation units.
#ifndef KNX_TUNNELING_DEVMGMT
    #error "KNX_TUNNELING_DEVMGMT must be defined (config.h, or by a NO_KNX_CONFIG build)"
#endif
#if defined(KNX_TUNNEL_SPILL) && !defined(KNX_TUNNEL_RESEND)
    #error "KNX_TUNNEL_SPILL needs KNX_TUNNEL_RESEND: it holds frames for the send FIFO"
#endif
#if defined(KNX_TUNNEL_SPILL) && KNX_TUNNEL_BACKPRESSURE <= KNX_TUNNEL_RESEND_DEPTH
    #error "KNX_TUNNEL_SPILL needs KNX_TUNNEL_BACKPRESSURE off (KNX_TUNNEL_RESEND_DEPTH + 1): while frames wait the FIFO stays full, so a withheld ACK makes the client disconnect itself"
#endif

#include <stdint.h>
#include <atomic>
#include "knx_types.h"
#include "knx_ip_tunnel_connection.h"
#include "knx_ip_counters.h"
#include "cemi_frame.h"
#include "ip_parameter_object.h"
#include "service_families.h" // KNX_SERVICE_FAMILY_TUNNELING decides members below: never by include order

class CemiServer;
class CemiServerObject;

/**
 * @brief Source of the KNX-side bus state for the CONNECTIONSTATE_RESPONSE (E_KNX_CONNECTION, 03_08_02).
 * Implemented by TpUartDataLinkLayer; registered by the BAU of every product, with or without a HW busmonitor.
 */
class IKnxBusState
{
  public:
    virtual ~IKnxBusState() = default;
    virtual bool knxBusOperational() = 0; // link alive, chip answering, bus voltage present; true in busmonitor
};

#ifdef OPENKNX_HW_BUSMON
// KNX_BUSMON_CONNECTIONS is defined in config.h. Deliberately NO fallback here: the value sizes a member
// array, so a second definition that ever diverged would change sizeof(IpTunnelServer) between translation
// units. A build that bypasses config.h (NO_KNX_CONFIG) must supply it.
#ifndef KNX_BUSMON_CONNECTIONS
    #error "KNX_BUSMON_CONNECTIONS must be defined (config.h, or by a NO_KNX_CONFIG build)"
#endif

class KnxIpConnectRequest;

/**
 * @brief Bridge that lets the tunnel server drive the TP chip's HW busmonitor mode.
 * Keeps the IP layer decoupled from the concrete TP data link layer. Implemented by
 * TpUartDataLinkLayer; registered by the router BAU via setHwBusMonitorDll().
 */
class IHwBusMonitorDll
{
  public:
    virtual bool hwBusMonEnter() = 0;     // U_BUSMON_REQ: chip passive, routing paused; false = refused
    virtual bool hwBusMonExit() = 0;      // leave monitor mode -> BCU_CONNECTED; returns true if it actually reset (false if a local console busmon still owns the chip)
    virtual uint32_t hwBusMonResetIndCount() = 0; // U_Reset.ind counter: did the chip execute the reset?
    virtual bool hwBusMonRxDesynced() = 0;        // receiver lost sync -> a missing indication proves nothing
    virtual bool hwBusMonActive() = 0;    // chip currently in monitor mode (any owner: ETS tunnel or local `bcu mon`)
};
#endif

class IpTunnelServer
{
  public:
    /** @brief Read-only view of the data tunnel connection objects (KNX_TUNNELING entries), for diagnostics. */
    const KnxIpTunnelConnection* tunnelSlots() const { return tunnels; }
    /**
     * @brief The slots of the Tunnelling Information DIB (03_08_02 7.5.4.8 p.28-30), one per address PID 79 lists.
     * @param ia the IA reported per slot; status its status word (Figure 22 p.29); id, if not null, its PID 79 identifier;
     *        holder, if not null, the index in the connection table of the connection holding the slot, 0xFF for none.
     *        sessionUser: User ID of the secure session the DIB goes to, 0 outside a session (bit A, p.30).
     *        client: IPv4 of the client the DIB goes to, matched like the connect path (0: not identified); a slot reserved
     *        for another client reads Usable = 0 (03_08_04 5.4.3.3.3 p.30). nullptr: reservations not applied.
     * @return the slot count. Reads the live connections: KNX loop only.
     */
    uint8_t tunnellingSlots(uint16_t ia[KNX_TUNNELING], uint16_t status[KNX_TUNNELING], uint8_t* id = nullptr,
                            uint8_t* holder = nullptr, uint8_t sessionUser = 0, const uint32_t* client = nullptr) const;
    /**
     * The constructor.
     * @param bau methods are called here depending of the content of the APDU
     */
    IpTunnelServer(DeviceObject& devObj, IpParameterObject& ipParam, Platform& platform, CemiServer& cemiServer);

    void loop();
    void dataRequestToChannelId(CemiFrame& frame, uint8_t channelId);
    void dataConfirmationToTunnel(CemiFrame& frame);
    void dataIndicationToTunnel(CemiFrame& frame);
    bool isTunnelAddress(uint16_t addr);
    /** @brief Notes the source of an L_Data.req on the tunnel of channelId, so its L_Data.con finds the tunnel; not a tunnel or device IA. */
    void requestSource(uint8_t channelId, uint16_t source);
    /** @brief True for a tunnel IA and for the source of an L_Data.req that waits for its L_Data.con. */
    bool isConfirmSource(uint16_t addr);
    bool isSentToTunnel(uint16_t address, bool isGrpAddr);
    /**
     * @brief True for an entry of PID 53 (ETS-written, or filled at boot on an interface), connected or not.
     * @details 03_08_04 2.2.2 p.7 asks the server to defend its additional individual addresses so an
     *          address-in-use check finds them occupied. Reads a cached copy of
     *          PID_ADDITIONAL_INDIVIDUAL_ADDRESSES: this runs on the TP acknowledge path, where a property
     *          lookup per received frame has no business being.
     */
    bool isConfiguredTunnelPa(uint16_t addr) const;
    /**
     * @brief True when a frame carrying this channel id really came from that channel's client.
     * @details A channel id is ONE octet and was the only thing matched, so any host on the LAN could
     *          sweep 255 values and act on a foreign session -- an injected M_Reset or DISCONNECT ends
     *          a running ETS download in about two seconds. 03_08_02 5.2 p.12 calls the channel "the
     *          data endpoint connection BETWEEN a client and a server", and the client announces that
     *          endpoint in its CONNECT_REQUEST, so the server has the address already. Only the IP is
     *          compared, never the port: a client may use different source ports for its control and
     *          data endpoints.
     */
    static bool fromTunnelPeer(const KnxIpTunnelConnection* tun, uint32_t src_addr);
    bool HandleIpFrame(uint8_t* buffer, uint16_t length, uint32_t& src_addr, uint16_t& src_port);
#ifdef KNX_TCP
    /**
     * @brief A frame received on the TCP connection in slot (generation id, peer remoteIp in host order).
     * Replies go back on that connection; channels opened here belong to it (03_08_02 Core 8.4.3.5 p.46).
     * @return false: a service the tunnel server does not take; the caller skips it.
     */
    bool HandleTcpFrame(uint8_t* buffer, uint16_t length, uint8_t slot, uint32_t id, uint32_t remoteIp, uint16_t sessionId = 0,
                        uint8_t userId = 0);
    /** @brief Sender for frames of channels inside a secure session: wraps and sends (KnxIpSecureSessions::send()). */
    using SecureSend = bool (*)(void* context, uint16_t sessionId, const uint8_t* frame, uint16_t length);
    void secureSender(SecureSend send, void* context) { _secureSend = send; _secureCtx = context; }
    /** @brief The session ended: its channels end without a frame (03_08_09 2.4.2 p.49); returns the count. */
    uint8_t dropSessionChannels(uint16_t sessionId);
    /** @brief True once after the last-before channel of (slot, id) ended by the server's heartbeat timeout. */
    bool takeTcpTimeout(uint8_t slot, uint32_t id);
    /** @brief Any channel open on the TCP connection (slot, id)? */
    bool hasTcpChannel(uint8_t slot, uint32_t id) const;
    /** @brief Channels open on the TCP connection (slot, id), for diagnostics. */
    uint8_t tcpChannels(uint8_t slot, uint32_t id) const;
    /** @brief The TCP connection (slot, id) is gone: its channels end without a frame (Core 8.4.3.5 p.46); returns the count. */
    uint8_t dropTcpChannels(uint8_t slot, uint32_t id);
#endif

    // Read-only tunnel introspection for diagnostics/UI (display widget, group objects).
    // "Data" tunnels only: the first KNX_TUNNELING slots; device-management connections are excluded.
    /** @brief Uptime in seconds, wrap-free. Pair with TunnelEvent::startS to get "how long ago". */
    uint32_t uptimeS() const { return _uptimeS; }
    /**
     * @brief Seconds since a recorded startS, clamped. Use this instead of uptimeS() - startS, which
     * underflows whenever the stamp is read after the counter has moved on.
     */
    uint32_t secondsSince(uint32_t startS) const { const uint32_t u = _uptimeS; return u >= startS ? u - startS : 0; }
#ifdef KNX_TUNNEL_SPILL
    /** @brief Undroppable frames waiting for a free FIFO slot, over all tunnels. */
    uint8_t spillCount() const { return _spillCount; }
    /** @brief Spilled frames freed without a session to deliver them to. */
    uint16_t spillOrphans() const { return _spillOrphans; }
#endif
    /** @brief Connectable data-tunnel count (spec/config maximum). */
    uint8_t tunnelMax() const { return KNX_TUNNELING; }
    /** @brief Currently open data tunnels (ChannelId != 0). */
    uint8_t tunnelCount() const;
    /** @brief KNXnet/IP telegram counters (03_08_03); null on builds that do not keep them. */
    void setCounters(KnxIpCounters* counters) { _counters = counters; }

    /**
     * @brief Read-only i-th open data tunnel (0..tunnelCount()-1); nullptr if out of range.
     * @details Hands out a pointer into the live array with no synchronisation, so the slot can be reaped
     *          between the call and the read. Safe only from the same context as loop(); anything running
     *          on a second core or task must use activeTunnels(), which snapshots under a seqlock.
     */
    const KnxIpTunnelConnection* tunnelAt(uint8_t index) const;

    // Tunnel connection type + how a session ended, for the active list / history.
    enum TunnelType : uint8_t { TUN_DATA = 0, TUN_CONFIG = 1, TUN_BUSMON = 2, TUN_OTHER = 3 };
    // A refused CONNECT_REQUEST is recorded too (else a client hammering an unsupported type is invisible);
    // `detail` carries the offending CRI type / KNX layer octet.
    enum TunnelEndReason : uint8_t
    {
        END_ACTIVE = 0,
        END_CLOSED = 1,   // the client asked to disconnect -- the only ending it caused itself
        END_TIMEOUT = 2,  // no heartbeat within 120 s (03_08_02 Core 5.4)
        END_BUSMON = 3,   // closed so a busmonitor can own the bus alone (03_08_04 2.2.4)
        END_EVICTED = 4,  // the slot was handed to the client it is reserved for
        END_NOACK = 5,    // no ACK after the last repeat (03_08_04 2.6.1)
        END_OVERFLOW = 6, // send queue overflowed with a frame that must not be dropped (not with KNX_TUNNEL_SPILL: it spills)
        END_LOCAL = 7,       // closed on the device's own request (web / console / before a restart)
        END_BUSMON_LOST = 8, // HW monitor mode ended underneath the connection -- nobody asked for it
        END_VERSION = 9,     // the protocol version changed mid-stream on this channel (03_08_02 6.2)
        // Everything below is a REFUSED connect, not a session. The `reason >= END_REJ_TYPE` test in the
        // products relies on that split, so a new SESSION reason goes above this line, never appended.
        END_REJ_TYPE = 10,  // connection type not supported (03_08_02 Table 7) -> detail = CRI type
        END_REJ_LAYER = 11, // tunnelling layer not supported (03_08_04 Table 10) -> detail = layer
        END_REJ_BUSY = 12,     // no connection available right now (busmon owns the bus / all slots taken)
        END_REJ_TRANSPORT = 13 // Device Management refused: a FOREIGN transport connection holds the layer
                               // (03_08_03 2.6.1.2 / 08_TSSH 8.3.2). Own reason because it also answers
                               // 0x24, and reporting it as "no free tunnel" on a device with 16 free
                               // tunnels sends every diagnosis in the wrong direction.
    };
    // One tunnel session. Times are millis()-relative (uptime); the console converts start to an absolute
    // wall-clock time on the fly when the clock is valid, so it stays correct even if the clock arrives later.
    struct TunnelEvent
    {
        uint32_t ip = 0;
        uint16_t pa = 0;               // KNX individual address (0 for config/busmon)
        uint8_t type = TUN_DATA;       // TunnelType
        uint8_t reason = END_ACTIVE;   // TunnelEndReason (END_ACTIVE for the live list)
        uint8_t detail = 0;            // rejected attempts: the offending CRI type / KNX layer octet
        uint8_t slot = 0xFF;           // index in tunnels[], 0xFF when it does not belong to one
        uint8_t resSlot = 0xFF;        // slot reserved for this client at connect time, 0xFF for none
        uint8_t chId = 0;              // KNXnet/IP channel id; live list only, 0 in a history entry
        unsigned long startMillis = 0; // millis() at connect
        unsigned long endMillis = 0;   // millis() at disconnect (0 while active)
        unsigned long hbMillis = 0;    // millis() of the last accepted datagram; 0 for history entries
        uint32_t startS = 0;           // uptime seconds at connect -- "how long ago did this START"
        uint32_t ageS = 0;             // seconds this session has run (final duration for a history entry)
        // Copies of the connection's per-session counters (0 on a refused connect, which never had one).
        uint32_t toClient = 0;
        uint32_t fromClient = 0;
        uint16_t resend = 0;
        uint16_t seqGap = 0;
        uint16_t backpressure = 0;
        uint16_t ackErr = 0;
        uint16_t txDrop = 0;
        uint16_t grpDrop = 0;
        uint8_t queuePeak = 0;
        uint8_t queueDepth = 0; // FIFO slots this build provides, so "1 / 3" needs no constant in the UI
#ifdef KNX_TUNNEL_ACCESS
        uint16_t accessDenied = 0;     // requests refused by the rights of the connection
        uint8_t accessProfile = 0xFF;  // TunnelAccess the connection is held to, ACCESS_NONE for a busmonitor or a refused connect
#endif
#ifdef KNX_TCP
        uint8_t tcpSlot = KnxIpTunnelConnection::NoTcp; // TCP connection (platform slot) it ran over; NoTcp: UDP
#endif
#ifdef KNX_IP_SECURE
        uint8_t secUser = 0; // User ID of the secure session it was opened in (01h-7Fh, 03_08_09 2.4.1 p.47); 0: plain
#endif
    };
    /**
     * @brief Reserved-tunnel configuration as ETS wrote it, for diagnostics only.
     * One control byte per tunnel (bit 7 reserved, bits 6-5 behaviour when busy) and one IPv4 each.
     * Both return nullptr unless the property carries exactly KNX_TUNNELING entries.
     * The returned memory belongs to the property and is freed on the next ETS write to it, so this
     * must only be called from the KNX loop -- never from a web handler on another task.
     */
    const uint8_t* reservedTunnelsCtrl();
    const uint8_t* reservedTunnelsIp();

    /** @brief Snapshot of all currently open connections (data + config + busmon); returns count. */
    uint8_t activeTunnels(TunnelEvent* out, uint8_t maxOut) const;
    /** @brief Number of recorded finished sessions (up to the ring size). */
    uint8_t tunnelHistoryCount() const;
    /**
     * @brief Copy out the i-th finished session, index 0 = newest; false if out of range or torn.
     * A COPY, not a pointer: the web handler runs on another task on ESP32 while the KNX loop can be
     * overwriting the very slot it is reading, which used to splice two sessions into one plausible
     * but wrong row. A caller that gets false must SKIP the row, not abort the list; `out` is then
     * UNSPECIFIED -- an out-of-range index leaves it untouched, a torn copy leaves a half-written one.
     */
    bool tunnelHistoryCopy(uint8_t index, TunnelEvent& out) const;

    /** @brief True if the channel is a KNXnet/IP Device Management connection (not a tunnel). */
    bool isConfigChannel(uint8_t channelId) const;

    /**
     * @brief Close one open connection by its KNXnet/IP channel id; false if no such channel is open.
     * @param sent optional out: whether the client could be told (the slot is reaped either way).
     * Sends DISCONNECT_REQUEST to the client's control endpoint, which 03_08_02 §9.2 lists as mandatory
     * in the server->client direction. Must run in the KNX loop, not from a web task.
     */
    bool closeTunnel(uint8_t channelId, uint8_t reason = END_LOCAL, bool* sent = nullptr);

    // 03_08_02 6.2 p.15: a protocol version that changes mid-stream on an established connection shall
    // shut that connection down. Only the endpoint owning the channel can trigger it.
    bool shutdownOnProtocolVersionChange(uint8_t* buffer, uint16_t length, uint32_t src_addr);
    /**
     * @brief Close every open connection and return how many were closed.
     * @param withBusMon also end a KNX-Busmonitor tunnel, which leaves HW monitor mode with it.
     * @param sent optional out: how many clients could actually be told (the slot is reaped either way).
     */
    uint8_t closeAllTunnels(uint8_t reason = END_LOCAL, bool withBusMon = true, uint8_t* sent = nullptr);

#ifdef KNX_TUNNEL_ACCESS
    /** @brief Rights of a connection: everything, group addresses only, GroupValue_Read only, a group address range. */
    enum TunnelAccess : uint8_t { ACCESS_FULL = 0, ACCESS_GROUP_ONLY = 1, ACCESS_READ_ONLY = 2, ACCESS_GA_RANGE = 3, ACCESS_NONE = 0xFF };
    /** @brief Service classes of the refusal mask, one bit each (03_03_07 Table 1 p.9-11). */
    enum TunnelDenyClass : uint8_t
    {
        DENY_MEMORY_WRITE = 0x01,   // A_Memory_Write, A_MemoryExtended_Write, A_UserMemory_Write, A_MemoryBit_Write, A_UserMemoryBit_Write, USERMSG
        DENY_ADDRESS_WRITE = 0x02,  // A_IndividualAddress_Write, A_IndividualAddressSerialNumber_Write
        DENY_RESTART = 0x04,        // A_Restart (basic restart and master reset, reserved bits ignored), M_Reset.req on a data tunnel
        DENY_PROPERTY_WRITE = 0x08, // A_PropertyValue_Write, A_PropertyExtValue_WriteCon/-UnCon, A_FunctionPropertyCommand, -ExtCommand
        DENY_AUTHORIZE = 0x10,      // A_Authorize_Request, A_Key_Write
        DENY_COUPLER = 0x20,        // A_FilterTable_Open, A_FilterTable_Write, A_RouterMemory_Write, A_RouterStatus_Write
        DENY_NETWORK_PARAM = 0x40,  // A_NetworkParameter_Write, A_SystemNetworkParameter_Write, A_Link_Write, A_DomainAddress_Write, A_DomainAddressSerialNumber_Write
    };
    /** @brief Rights of tunnel slot `slot` (index of its IA in PID 53); gaFrom/gaTo only count for ACCESS_GA_RANGE. */
    void tunnelAccess(uint8_t slot, uint8_t profile, uint16_t gaFrom = 0, uint16_t gaTo = 0);
    /** @brief Service classes refused on every tunnel slot, full rights included, never on device management. */
    void tunnelDenyMask(uint8_t mask) { _denyMask = mask; }
    /** @brief Rights of the device-management connection; anything but ACCESS_FULL refuses every write and transport service. */
    void devMgmtAccess(uint8_t profile) { _devMgmtAccess = profile; }
    /** @brief Rights of tunnel slot `slot` as set, ACCESS_NONE past the slots. */
    uint8_t slotAccess(uint8_t slot) const { return slot < KNX_TUNNELING ? _access[slot] : (uint8_t)ACCESS_NONE; }
    /** @brief Group address range of tunnel slot `slot` as set; it counts only for ACCESS_GA_RANGE. 0-0 past the slots. */
    void slotGaRange(uint8_t slot, uint16_t& from, uint16_t& to) const
    {
        from = slot < KNX_TUNNELING ? _accessGaFrom[slot] : 0;
        to = slot < KNX_TUNNELING ? _accessGaTo[slot] : 0;
    }
    /** @brief Service classes refused on every tunnel slot (TunnelDenyClass bits). */
    uint8_t denyMask() const { return _denyMask; }
    /** @brief Rights of the device-management connection as set. */
    uint8_t devMgmtProfile() const { return _devMgmtAccess; }
    /** @brief True for a connection without full rights (device management or the slot of a data tunnel): it may read only. */
    bool connectionReadOnly(uint8_t channelId) const;
    /**
     * @brief True when the request from this channel may be served. A tunnel has the rights of its reserved slot, else of
     *        the slot of the IA it got at connect. A refusal counts on the connection. KNX loop only.
     */
    bool accessAllows(uint8_t channelId, CemiFrame& frame);
#endif
    /** @brief Send one cEMI frame to every open device management connection (evented M_PropInfo.ind). */
    void dataRequestToAllDevMgmt(CemiFrame& frame);

    /** @brief Register the KNX-side bus state answered in CONNECTIONSTATE_RESPONSE (every product). */
    void setKnxBusState(IKnxBusState* state) { _knxBusState = state; }
#ifdef USE_DATASECURE
    /** @brief Device Security Mode: feature 06h read-only (03_08_04 3.6.7 p.15), Raw refused with 23h (5.4.3.3.2 4.b p.28). */
    void securityMode(bool (*on)(void* context), void* context)
    {
        _securityModeOn = on;
        _securityModeContext = context;
    }
#endif

#ifdef OPENKNX_HW_BUSMON
    /** @brief Register the TP DLL bridge used to enter/leave HW busmonitor mode (router BAU only). */
    void setHwBusMonitorDll(IHwBusMonitorDll* dll) { _hwBusMon = dll; }
    /** @brief Accept (default) or refuse KNXnet/IP busmonitor connects; refused with E_TUNNELLING_LAYER. */
    void busMonitorAllowed(bool allowed) { _busMonAllowed = allowed; }
    /** @brief True while at least one KNX-Busmonitor tunnel is open (chip in HW monitor mode). */
    bool busMonitorActive()
    {
        for (uint8_t i = 0; i < KNX_BUSMON_CONNECTIONS; i++)
            if (_busMonTunnel[i].ChannelId != 0)
                return true;
        return false;
    }
    /** @brief Channel id of the FIRST open busmonitor tunnel, 0 if none. Saves snapshotting the whole list. */
    uint8_t busMonitorChannelId() const
    {
        for (uint8_t i = 0; i < KNX_BUSMON_CONNECTIONS; i++)
            if (_busMonTunnel[i].ChannelId != 0)
                return _busMonTunnel[i].ChannelId;
        return 0;
    }
    /** @brief Number of open busmonitor tunnels. */
    uint8_t busMonitorCount() const
    {
        uint8_t n = 0;
        for (uint8_t i = 0; i < KNX_BUSMON_CONNECTIONS; i++)
            if (_busMonTunnel[i].ChannelId != 0)
                n++;
        return n;
    }
    /** @brief Forward one raw monitor-mode LPDU (incl. FCS) to every open busmon tunnel as L_Busmon.ind. */
    void busMonitorFrame(uint8_t* lpdu, uint16_t len, uint8_t status = 0);
    /** @brief Close every open data/config tunnel so a busmonitor is the only connection (03_08_04 §2.2.4).
     *  Used by the ETS busmon connect AND the local console `bcu mon` toggle so both are equally exclusive. */
    void closeTunnelsForBusmon();
#endif

  private:

    /** @brief Data tunnel with an L_Data.req from addr that waits for its L_Data.con; nullptr if none. */
    KnxIpTunnelConnection* requestTunnel(uint16_t addr);
    void sendFrameToTunnel(KnxIpTunnelConnection *tunnel, CemiFrame& frame);
    bool sendDisconnectRequest(KnxIpTunnelConnection *t); // tell the client; false = datagram never left
#ifdef KNX_TUNNEL_RESEND
    void pumpTunnel(KnxIpTunnelConnection *t);                 // send the FIFO head if nothing is in flight
    bool evictOldestGroupFrame(KnxIpTunnelConnection *t, bool indicationOnly = false); // free one slot by dropping
                                                              // the oldest queued group telegram (only an L_Data.ind
                                                              // with indicationOnly); false = nothing evictable
    void repeatOrDisconnect(KnxIpTunnelConnection *t);         // repeat the head once, then tear down
    void disconnectTunnel(KnxIpTunnelConnection *t, uint8_t reason); // server-initiated teardown + reap
    void handleTunnelAck(uint8_t *buffer, uint16_t length, uint32_t src_addr); // pop the acked head + pump the next
    // svc + body after the connection header -> FIFO end + pump; the caller checked that a slot is free
    void enqueueTunnelFrame(KnxIpTunnelConnection *t, uint16_t svc, const uint8_t *body, uint16_t bodyLen, bool isGroup);
    // a datagram that may not be dropped: takes the place of a queued group telegram, else spills (or disconnects without spill)
    void enqueueDatagramToTunnel(KnxIpTunnelConnection *t, uint16_t svc, const uint8_t *body, uint16_t bodyLen, bool isGroup);
#endif
#ifdef KNX_TUNNEL_SPILL

    /**
     * @brief Heap node of an undroppable frame that found its tunnel FIFO full; the body after the connection header follows the node.
     * @details A TP reset confirms the whole TX queue in one pass. The frame waits here instead of costing the connection.
     */
    struct TunnelSpill
    {
        TunnelSpill *next;
        uint16_t len;   // body octets after the node
        uint16_t stamp; // millis() & 0xFFFF when spilled; ages are taken wrap-safe in 16 bits
        uint8_t slot;  // index in tunnels[]
        uint8_t gen;   // KnxIpTunnelConnection::Gen when spilled
        bool isGroup;  // _txIsGroup of the FIFO slot it moves into
        uint8_t svcLo; // low octet of the service; the high octet is that of the connection's service family
    };
    void spillFrame(KnxIpTunnelConnection *t, uint16_t svc, const uint8_t *body, uint16_t bodyLen, bool isGroup); // append, or drop
    void drainSpill(KnxIpTunnelConnection *t); // move t's waiting frames into its free FIFO slots, oldest first
    uint8_t dropSpill(const KnxIpTunnelConnection *conn); // teardown: free its nodes, returns how many were its own
    void unlinkSpill(TunnelSpill *prev, TunnelSpill *n); // take n out of the list and free it
    void expireSpill(); // drop the nodes older than KNX_TUNNEL_SPILL_TTL_MS, oldest first
    bool displaceSpill(const KnxIpTunnelConnection *t, uint32_t need); // room from the tunnel above its share; false = none
#endif
    void HandleConnectRequest(uint8_t* buffer, uint16_t length, uint32_t& src_addr, uint16_t& src_port);
    // src_addr/src_port: the UDP sender, needed to resolve a route-back control HPAI (03_08_02 8.6.2.2).
    void HandleConnectionStateRequest(uint8_t* buffer, uint16_t length, uint32_t src_addr, uint16_t src_port);
    void HandleDisconnectRequest(uint8_t* buffer, uint16_t length, uint32_t src_addr, uint16_t src_port);
    void HandleDeviceConfigurationRequest(uint8_t* buffer, uint16_t length, uint32_t src_addr);
    /** @brief A DEVICE_CONFIGURATION_REQUEST accepted on UDP or TCP: its cEMI to the cEMI server, an L_Data.req dropped. */
    void deviceConfigurationService(CemiFrame& frame, uint8_t channelId);
    void HandleTunnelingRequest(uint8_t* buffer, uint16_t length, uint32_t src_addr);
    /**
     * @brief Channel, sender and sequence check of a datagram with a connection header from a data tunnel, and its
     * TUNNELLING_ACK (03_08_04 2.6.1 p.9; feature services the same, 3.1 p.11).
     * @return the connection when the datagram is new and was acknowledged; nullptr when it is to be ignored or a repeat.
     */
    KnxIpTunnelConnection* acceptTunnelDatagram(uint8_t* buffer, uint32_t src_addr);
#if KNX_SERVICE_FAMILY_TUNNELING >= 2
    /** @brief TUNNELLING_FEATURE_GET/SET: acknowledge, then TUNNELLING_FEATURE_RESPONSE (03_08_04 3.2/3.3 p.11). */
    void HandleTunnelingFeature(uint8_t* buffer, uint16_t length, uint32_t src_addr, bool set);
    /** @brief Value of an Interface Feature for this connection; returns the return code (03_03_07 3.4.5.5 p.77). */
    uint8_t tunnelFeatureRead(const KnxIpTunnelConnection* t, uint8_t featureId, uint8_t* value, uint8_t& valueLen);
    /** @brief Writes an Interface Feature; value/valueLen out: the value the response carries. Returns the return code. */
    uint8_t tunnelFeatureWrite(KnxIpTunnelConnection* t, uint8_t featureId, const uint8_t* in, uint16_t inLen, uint8_t* value, uint8_t& valueLen);
    /** @brief Sends a server-to-client datagram with a connection header on t: queued like a TUNNELLING_REQUEST, never dropped. */
    void sendTunnelDatagram(KnxIpTunnelConnection* t, uint8_t* datagram, uint16_t length);
    /** @brief PID_MAX_INTERFACE_APDU_LENGTH (68) of the cEMI server object, MAX_APDU_OCTET_COUNT without one. */
    uint16_t maxInterfaceApduLength() const;
    /** @brief TUNNELLING_FEATURE_INFO to every data tunnel whose feature 08h is Enable (03_08_04 3.4 p.11). */
    void sendTunnelFeatureInfo(uint8_t featureId, const uint8_t* value, uint8_t valueLen);
    /** @brief The same to one connection, if its feature 08h is Enable. */
    void sendTunnelFeatureInfo(KnxIpTunnelConnection* t, uint8_t featureId, const uint8_t* value, uint8_t valueLen);
    /** @brief Refusal of an Extended CRI for ia (03_08_04 5.4.3.3.2 steps 6-8, p.28-29): 2Dh, 28h, 2Eh, or 0 to grant it. */
    uint8_t extendedCriRefusal(uint16_t ia, const uint16_t slotPa[KNX_TUNNELING], const uint8_t* resCtrl, const uint8_t* resIp, uint32_t clientIp);
    /** @brief ia may become the IA of connection t: not 0, not the host IA, not in PID 53, not held by another connection. */
    bool tunnelAddressAvailable(const KnxIpTunnelConnection* t, uint16_t ia);
    /** @brief Sends the INFO of feature 03h when the bus state changed since the last call (03_08_04 3.6.4 p.13). */
    void pollBusConnection();
    CemiServerObject* _cemiServerObject = nullptr;
    bool _busConnected = true;   // last state seen by pollBusConnection()
    bool _busStateKnown = false; // false until the first poll: the start-up state is no change
  public:
    /** @brief Interface Feature 03h: the TP bus is usable, the state CONNECTIONSTATE_RESPONSE reports too; true without a source. */
    bool busConnected();
    /** @brief The cEMI server object, source of Interface Feature 07h (03_08_04 3.6.8 p.16). */
    void cemiServerObject(CemiServerObject* obj) { _cemiServerObject = obj; }
  private:
#endif
    /**
     * @brief Whether a client may use the tunnelling address ia (03_08_04 5.4.3.3.2 steps 7 and 9, p.29): always while
     *        Tunnelling is not secured; else only in a secure session, user 01h every address, others through PID 97.
     */
    bool tunnelAddressAuthorised(uint16_t ia, uint16_t sessionId, uint8_t userId) const;


    KnxIpTunnelConnection tunnels[KNX_TUNNELING+KNX_TUNNELING_DEVMGMT];
#ifdef KNX_TUNNEL_ACCESS
    uint8_t _access[KNX_TUNNELING] = {};       // TunnelAccess per slot, ACCESS_FULL until the product sets it
    uint16_t _accessGaFrom[KNX_TUNNELING] = {};
    uint16_t _accessGaTo[KNX_TUNNELING] = {};
    uint8_t _denyMask = 0;
    uint8_t _devMgmtAccess = 0;                 // ACCESS_FULL
    bool slotAllows(uint8_t slot, CemiFrame& frame);
    /** @brief TunnelAccess connection c of tunnels[] is held to: its slot's, device management's, or full for no slot. */
    uint8_t connectionProfile(const KnxIpTunnelConnection& c) const;
    bool devMgmtAllows(CemiFrame& frame) const;
    bool refusedByMask(ApduType type, bool toGroup) const;
#endif
    uint8_t _lastChannelId = 0;
#ifdef KNX_TUNNEL_SPILL
    uint8_t _spillCount = 0;           // nodes in the spill list, over all tunnels
    uint16_t _spillBytes = 0;          // node headers + cEMI of all nodes, held to KNX_TUNNEL_SPILL_BYTES
    TunnelSpill* _spillHead = nullptr; // oldest first; only allocated while a frame waits
    TunnelSpill* _spillTail = nullptr;
#endif

    // Rolling connect/disconnect history (newest overwrites oldest).
    // 32 = 16 tunnels each connecting + disconnecting once, so a full round is retained.
    static const uint8_t TUNNEL_HISTORY_SIZE = 32;
    // Seqlock over _history/_historyHead/_historyCount: odd while an entry is being written. One
    // writer only (the KNX loop), so a plain load+store beats a read-modify-write.
    std::atomic<uint32_t> _histSeq{0};
    TunnelEvent _history[TUNNEL_HISTORY_SIZE];
    uint8_t _historyHead = 0;  // next write slot
    uint8_t _historyCount = 0;
#ifdef KNX_TUNNEL_SPILL
    uint16_t _spillOrphans = 0; // spill nodes freed because their session had ended without taking them along
#endif

    // Uptime in seconds, accumulated in loop() from millis() deltas so it is immune to the 49.7-day wrap.
    uint32_t _uptimeS = 0;
    uint32_t _lastMs = 0;
    uint32_t _msAcc = 0;
    bool _timeInit = false;

    // Cached copy of PID_ADDITIONAL_INDIVIDUAL_ADDRESSES for isConfiguredTunnelPa(). 32 bytes so the TP
    // acknowledge path never walks the property store. Refreshed from loop() once a second and at the end of
    // the loop pass in which PID 53 was written.
    uint16_t _tunnelPaPool[KNX_TUNNELING] = {0};
    uint8_t _tunnelPaPoolCount = 0;
    uint32_t _tunnelPaPoolMs = 0;
    void refreshTunnelPaPool();
    // T_Connect to a PID 53 entry no tunnel held; sendIdleDisconnect() decides in loop(), outside the receive path.
    // One entry: a second T_Connect before the next loop() pass replaces the first.
    uint16_t _idleDisconnectFrom = 0;
    uint16_t _idleDisconnectTo = 0;
    void sendIdleDisconnect();
    // conn carries the per-session counters into the history entry; nullptr for a refused connect.
    void copyCounters(TunnelEvent& e, const KnxIpTunnelConnection& c) const;
    void recordTunnelSession(uint32_t ip, uint16_t pa, uint8_t type, unsigned long startMillis, uint8_t reason,
                             uint8_t detail = 0, const KnxIpTunnelConnection* conn = nullptr);
    // Refused CONNECT_REQUEST -> history; coalesces an identical repeat into the newest entry so a
    // retrying client cannot push the real sessions out of the 32-entry ring.
    void recordRejectedConnect(uint32_t ip, uint8_t type, uint8_t reason, uint8_t detail);
    IpParameterObject& _ipParameters;
    DeviceObject& _deviceObject;
    // Funnel for every datagram this server emits: PID 74 (PID_MSG_TRANSMIT_TO_IP) counts each one that leaves
    // (03_08_03 2.5.25). A failure is no PID 72 loss here: a control datagram is no KNX message, the FIFO head is resent.
    bool sendCounted(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len);
#ifdef KNX_TCP
    // Answer to the request being handled: over its TCP connection, else sendCounted(addr, port).
    bool reply(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len);
    // To channel t: its data endpoint (ctrl false) or its control endpoint (ctrl true), over its TCP connection if it has one.
    bool sendToTunnel(const KnxIpTunnelConnection* t, bool ctrl, uint8_t* buffer, uint16_t len);
    // fromTunnelPeer()/control-peer check plus: the channel rides on the transport the request came over.
    bool peerData(const KnxIpTunnelConnection* tun, uint32_t src_addr) const;
    bool peerCtrl(const KnxIpTunnelConnection* tun, uint32_t src_addr) const;
    bool sameTransport(const KnxIpTunnelConnection* tun) const;
#else
    // Without TCP every answer and channel is UDP: the plain sends and peer checks, inline.
    bool reply(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len) { return sendCounted(addr, port, buffer, len); }
    bool sendToTunnel(const KnxIpTunnelConnection* t, bool ctrl, uint8_t* buffer, uint16_t len)
    {
        return ctrl ? sendCounted(t->IpCtrl, t->PortCtrl, buffer, len) : sendCounted(t->IpAddress, t->PortData, buffer, len);
    }
    bool peerData(const KnxIpTunnelConnection* tun, uint32_t src_addr) const { return fromTunnelPeer(tun, src_addr); }
    bool peerCtrl(const KnxIpTunnelConnection* tun, uint32_t src_addr) const;
#endif
    // secure session and its user of the request being handled; 0 for a plain request
#ifdef KNX_TCP
    uint16_t rxSession() const { return _rxSessionId; }
    uint8_t rxUser() const { return _rxUserId; }
#else
    uint16_t rxSession() const { return 0; }
    uint8_t rxUser() const { return 0; }
#endif
#ifdef KNX_TCP
    uint8_t _rxTcpSlot = KnxIpTunnelConnection::NoTcp; // transport of the request being handled; NoTcp: UDP
    uint32_t _rxTcpId = 0;
    uint16_t _rxSessionId = 0; // secure session of the request being handled; 0: plain
    uint8_t _rxUserId = 0;
    SecureSend _secureSend = nullptr;
    void* _secureCtx = nullptr;
    uint32_t _tcpTimeoutId[KNX_TCP_CONNECTIONS] = {}; // connection whose channel the heartbeat timer ended
    // TCP channels have no send FIFO: no acknowledge comes back (03_08_04 2.6.2 p.10); the datagram goes out at once.
    void sendTcpDirect(KnxIpTunnelConnection* t, uint16_t svc, const uint8_t* body, uint16_t bodyLen);
#endif
    // A busmonitor frame: sendCounted(), and a failure counts in PID 72.
    bool sendMessageCounted(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len);
    // PID 72 and lostToIp: n KNX messages finally lost on the way to IP (03_08_03 2.5.23 p.15).
    void countLostToIp(uint8_t n);
    /** @brief One frame of tunnel t lost: PID 72 for a tunnelling connection, nothing for device management. */
    void countTunnelLoss(const KnxIpTunnelConnection& t);

    KnxIpCounters* _counters = nullptr;
    Platform& _platform;
    CemiServer& _cemiServer;
    IKnxBusState* _knxBusState = nullptr; // E_KNX_CONNECTION source; null = bus state unknown, answered as usable
    bool securityModeOn() const
    {
#ifdef USE_DATASECURE
        return _securityModeOn != nullptr && _securityModeOn(_securityModeContext);
#else
        return false;
#endif
    }
#ifdef USE_DATASECURE
    bool (*_securityModeOn)(void* context) = nullptr;
    void* _securityModeContext = nullptr;
#endif

#ifdef OPENKNX_HW_BUSMON
    void HandleBusMonitorConnect(KnxIpConnectRequest& connRequest, uint32_t src_addr, uint16_t src_port);
    void busMonitorTeardown(uint8_t slot, uint8_t reason = END_CLOSED);
    int busMonSlotByChannel(uint8_t channelId);  // index of the busmon slot holding channelId, -1 if none
    int busMonFreeSlot();                        // index of a free busmon slot, -1 if all are taken

    // Busmon connections. 03_08_04 2.2.4 p.8 asks for one per subnetwork, which is the DEFAULT; the count
    // is configurable because the raw capture stream itself is fan-out friendly (pending KNXA alignment).
    KnxIpTunnelConnection _busMonTunnel[KNX_BUSMON_CONNECTIONS]; // kept out of the L_Data fan-out
    IHwBusMonitorDll* _hwBusMon = nullptr;    // TP chip bridge (null on non-router BAUs)
    uint8_t _busMonSeq = 0;                   // rolling status/sequence nibble for L_Busmon.ind
    bool _busMonAllowed = true;               // false: busmonitor connects refused (product parameter)
    bool _busMonLostPending = false; // a capture was dropped; the next indication carries the Lost bit
    bool _busMonExitPending = false;          // exit-recovery poll running (non-blocking)
    uint32_t _busMonExitStart = 0;
    uint32_t _busMonExitResetInd = 0;         // U_Reset.ind count when the poll was armed
#endif
};


#endif