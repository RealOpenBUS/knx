/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

// Routing diagnostics for a coupler: the last decisions as a list, plus a long-running count per
// group address. Both exist only with OPENKNX_ROUTE_TRACE, which no product but the IP router sets --
// without it this header defines only the RouteReason codes and costs no byte anywhere.

#include <stdint.h>

/** @brief Why the coupler decided as it did; passed along by the coupler in every build, stored only by RouteTrace. */
enum class RouteReason : uint8_t
{
    None = 0,
    FilterTable,         // group: routing by the filter table, and the table said so
    FilterTableUnloaded, // group: routing by the filter table, but the table is not Loaded
    GroupLocked,         // group: main groups locked by PID 54/55
    GroupUnlocked,       // group: main groups passed by PID 54/55
    IndividualConfig,    // individual: PHYS_FRAME lock or unlock in PID 52/53
    IndividualTopology,  // individual: destination compared with the coupler's line or area
    NoCouplerAddress,    // individual: own address has a device part, so nothing is routed
    Broadcast,           // broadcast: BROADCAST_LOCK in PID 52/53
    IpSystemBroadcast,   // 0533h frame: IP system broadcast routing off or service not eligible
    HopCount,            // hop count 0 on arrival
    Halted,              // application stopped, coupling held
    NotSent,             // routed, but the other data link layer refused it (full queue, no memory, not ready, too long) or a full queue cast it off
    Rule,                // an extra routing rule decided (Entry::rule names it)
    Hand,                // manual operation passed it
    Loop,                // sender blocked after a routing loop
    Proxy,               // held by the extended routing of the Security Proxy (AN192 2.2.2)
    Lte                  // LTE-HEE frame: the LTE Address Routing Table decided
};

#ifdef OPENKNX_ROUTE_TRACE

    #include <string.h>

    #include "bits.h" // millis()

class RouteTrace
{
  public:
    // What the coupler did with the telegram; the entry's RouteReason says why.
    enum Decision : uint8_t
    {
        ROUTED = 0,
        FILTERED = 1,      // not routed by the settings, an extra rule or a blocked sender (RouteReason says which)
        HOPCOUNT = 2,      // arrived with hop count 0: it has used up its couplers
        PHYS_LOCKED = 3,   // individual address, forwarding locked by configuration
        PHYS_NOT_ROUTED = 4, // individual address outside the routed range
        NOT_SENT = 5,      // routed, but the other data link layer refused it at once
        HALTED = 6         // application stopped: nothing is coupled
    };

    static const uint8_t TRACE_SIZE = 32;
    static const uint8_t TOP_SIZE = 16; // twice the eight shown, so the tail cannot squat the table

    struct Entry
    {
        uint32_t at;   // millis() of the decision
        uint16_t dst;  // group or individual address, as addressed
        uint16_t src;  // sender
        uint8_t flags; // decision | toIp << 3 | group << 4 | hop << 5
        RouteReason why;
        bool topo;     // sender belongs to the other side of the coupler (diagnosis only)
        uint8_t rule;  // number of the deciding extra rule with RouteReason::Rule, else 0
    };
    static_assert(sizeof(Entry) == 12, "why, topo and rule live in the padding of the 9-octet entry");

    // Field order matters: count first packs the struct into 8 bytes instead of 12.
    struct Top
    {
        uint32_t count;
        uint16_t ga;
        bool toIp;
    };

    /** @brief One decision. Called from the routing path, so it only stores. */
    void record(Decision dec, RouteReason why, bool toIp, bool group, uint8_t hop, uint16_t src, uint16_t dst, bool topo,
                uint8_t rule = 0)
    {
        Entry &e = _entries[_next];
        const uint32_t now = _now();
        e.at = now;
        e.dst = dst;
        e.src = src;
        e.flags = (uint8_t)(dec | (toIp ? 0x08 : 0) | (group ? 0x10 : 0) | ((hop & 0x07) << 5));
        e.why = why;
        e.topo = topo;
        e.rule = rule;
        _next = (uint8_t)((_next + 1) % TRACE_SIZE);
        if (_count < TRACE_SIZE) _count++;
        if (topo)
        {
            if (_topoCount < 0xFFFFFFFF) _topoCount++;
            _topoSrc = src;
            _topoAt = now;
        }

        // Only the decisions a group address can be counted under. A hop-count drop is not a forward,
        // and destination 0 is broadcast, not a routable address. NOT_SENT was routed and is counted
        // as routed, as the routed counter of KnxIpCounters does.
        if (group && dst != 0 && (dec == ROUTED || dec == FILTERED || dec == NOT_SENT))
            bump(dec == FILTERED ? _topFiltered : _topRouted, dst, toIp);
    }

    /**
     * @brief A routed telegram a full queue cast off later: the newest ROUTED entry of src, dst and direction becomes NOT_SENT.
     * Entries with the same addresses cannot be told apart; one of them changes, which keeps the counts right.
     */
    void castOff(uint16_t src, uint16_t dst, bool toIp)
    {
        for (uint8_t i = 0; i < _count; i++)
        {
            Entry &e = _entries[(uint8_t)((_next + TRACE_SIZE - 1 - i) % TRACE_SIZE)];
            if ((e.flags & 0x07) == ROUTED && e.src == src && e.dst == dst && ((e.flags & 0x08) != 0) == toIp)
            {
                e.flags = (uint8_t)((e.flags & ~0x07) | NOT_SENT);
                e.why = RouteReason::NotSent;
                return;
            }
        }
    }

    /** @brief Short code of a reason for the web page; "" for None or an unknown value. */
    static const char *reasonCode(RouteReason why)
    {
        switch (why)
        {
            case RouteReason::FilterTable: return "ft";
            case RouteReason::FilterTableUnloaded: return "ftnl";
            case RouteReason::GroupLocked: return "block";
            case RouteReason::GroupUnlocked: return "fwd";
            case RouteReason::IndividualConfig: return "pa";
            case RouteReason::IndividualTopology: return "line";
            case RouteReason::NoCouplerAddress: return "nocpl";
            case RouteReason::Broadcast: return "bc";
            case RouteReason::IpSystemBroadcast: return "sbc";
            case RouteReason::HopCount: return "hop";
            case RouteReason::Halted: return "stop";
            case RouteReason::NotSent: return "tx";
            case RouteReason::Rule: return "rule";
            case RouteReason::Hand: return "hand";
            case RouteReason::Loop: return "loop";
            case RouteReason::Proxy: return "proxy";
            case RouteReason::Lte: return "lte";
            default: return "";
        }
    }

    /** @brief Telegrams with a sender of the other side since start (saturates). */
    uint32_t topoCount() const { return _topoCount; }

    /** @brief Last such sender and millis() of its telegram; false when there was none. */
    bool topoLast(uint16_t &src, uint32_t &at) const
    {
        src = _topoSrc;
        at = _topoAt;
        return _topoCount != 0;
    }

    uint8_t traceCount() const { return _count; }

    // Both readers copy: on the ESP32 the web request runs in the httpd task while the routing path
    // writes from the main loop, and a returned pointer could be overwritten while it is being read.
    /** @brief i-th entry, 0 = newest; false when out of range. */
    bool traceAt(uint8_t i, Entry &out) const
    {
        if (i >= _count) return false;
        out = _entries[(uint8_t)((_next + TRACE_SIZE - 1 - i) % TRACE_SIZE)];
        return true;
    }

    bool topAt(bool filtered, uint8_t i, Top &out) const
    {
        if (i >= TOP_SIZE) return false;
        out = (filtered ? _topFiltered : _topRouted)[i];
        return out.count != 0;
    }

    /** @brief Clear the long-running counts and the topology hint (the list keeps running). */
    void resetTop()
    {
        memset(_topFiltered, 0, sizeof(_topFiltered));
        memset(_topRouted, 0, sizeof(_topRouted));
        _topSince = _now();
        _topoSrc = 0; // count last: a record in between then leaves a consistent pair or nothing
        _topoAt = 0;
        _topoCount = 0;
    }

    uint32_t topSince() const { return _topSince; }

  private:
    // Space-Saving: on a miss the smallest counter is taken over, so a heavy hitter that starts late
    // still climbs. A plain "first come, first served" table would freeze after the first minute.
    static void bump(Top *tab, uint16_t ga, bool toIp)
    {
        uint8_t min = 0;
        for (uint8_t i = 0; i < TOP_SIZE; i++)
        {
            if (tab[i].count && tab[i].ga == ga && tab[i].toIp == toIp)
            {
                if (tab[i].count < 0xFFFFFFFF) tab[i].count++; // 0 means "slot free" - must not wrap
                return;
            }
            if (tab[i].count < tab[min].count) min = i;
        }
        const uint32_t taken = tab[min].count;
        tab[min].ga = ga;
        tab[min].toIp = toIp;
        tab[min].count = (taken < 0xFFFFFFFF) ? taken + 1 : taken;
    }

    static uint32_t _now() { return millis(); }

    Entry _entries[TRACE_SIZE] = {};
    Top _topFiltered[TOP_SIZE] = {};
    Top _topRouted[TOP_SIZE] = {};
    uint32_t _topSince = 0;
    uint32_t _topoCount = 0;
    uint32_t _topoAt = 0;
    uint16_t _topoSrc = 0;
    uint8_t _next = 0;
    uint8_t _count = 0;
};

#endif // OPENKNX_ROUTE_TRACE
