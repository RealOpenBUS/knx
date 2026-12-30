/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

// Routing loop detection of a coupler. Like route_trace.h it exists only with OPENKNX_ROUTE_TRACE, which no
// product but the IP router sets -- without it this header defines nothing.

#ifdef OPENKNX_ROUTE_TRACE

    #include <stdint.h>

    #include "bits.h" // millis()

/**
 * @brief Detects a group telegram that comes back to the coupler after it was routed, optionally blocks its sender.
 * @details A coupler decrements the hop count of what it routes (03_03_03 2.4.2.4.5.2.2 p.17; 03_08_05 3.9 p.13 keeps
 *          7, which this coupler never sends), so a copy that passed another coupler arrives with a lower hop count
 *          than this coupler first sent it with. A layer-2 repetition or a copy that passed no coupler keeps the hop
 *          count (03_02_02 2.2.2 p.26-27, 03_03_02 3.2 p.15).
 */
class RouteLoopGuard
{
  public:
    static const uint8_t RING_SIZE = 16;    // routed group telegrams remembered
    static const uint8_t BLOCK_SIZE = 4;    // senders blocked at the same time
    static const uint32_t WINDOW_MS = 500;  // a copy has to come back within this time after the routing
    static const uint32_t BLOCK_MS = 60000; // a blocked sender is not routed for this time

    /** @brief What arrival() learnt about a telegram, handed to routed() for the same telegram. */
    struct Seen
    {
        uint32_t now = 0;  // millis() of arrival(); routed() uses the same reading
        uint16_t hash = 0;
        uint8_t idx = RING_SIZE; // its place in the ring, RING_SIZE = none
        bool track = false;      // a group telegram looked at while detection is on
    };

    /** @brief Detection on or off; block = also block the sender of a detected loop. Releases every block. */
    void configure(bool detect, bool block)
    {
        _detect = detect;
        _block = detect && block;
        for (uint8_t i = 0; i < BLOCK_SIZE; i++)
            _blocks[i].used = false;
        _blockN = 0;
    }

    bool detecting() const { return _detect; }
    bool blocking() const { return _block; }

    /**
     * @brief A telegram the coupler is about to decide on, with the hop count it arrived with.
     * @param tpdu TPCI and APDU octets, len their number.
     * @return true when its sender is blocked: the coupler drops the telegram.
     */
    bool arrival(Seen &seen, bool group, uint16_t src, uint16_t dst, const uint8_t *tpdu, uint16_t len, uint8_t hop)
    {
        seen.track = false;
        seen.idx = RING_SIZE;
        const bool look = _detect && group && dst != 0;
        if (_blockN == 0 && !look)
            return false; // nothing to check: no clock read either
        const uint32_t now = millis();
        seen.now = now;
        if (_blockN != 0 && blocked(src, now))
            return countDrop();
        if (!look)
            return false;
        seen.hash = hashOf(tpdu, len);
        seen.track = true;
        seen.idx = find(src, dst, seen.hash);
        if (seen.idx == RING_SIZE)
            return false;
        Entry *e = &_ring[seen.idx];
        if ((uint32_t)(now - e->at) > WINDOW_MS || hop >= e->hopOut || e->reported)
            return false;
        e->reported = true; // one event per telegram, however often its copies come back
        if (_events < 0xFFFFFFFF) _events++;
        _lastSrc = src;
        _lastDst = dst;
        _lastAt = now;
        if (!_block)
            return false;
        addBlock(src, now);
        return countDrop();
    }

    /**
     * @brief The telegram of the last arrival() was routed with hopOut.
     * @details Within the window the hop count of the first routing stays: a parallel coupler's copy that this coupler
     *          routes back must not lower it, else the next copy of the loop arrives with the same value.
     */
    void routed(const Seen &seen, uint16_t src, uint16_t dst, uint8_t hopOut)
    {
        if (!seen.track)
            return;
        const uint32_t now = seen.now; // the window decision of arrival() holds here as well
        Entry *e;
        if (seen.idx < RING_SIZE)
        {
            e = &_ring[seen.idx];
            if ((uint32_t)(now - e->at) > WINDOW_MS)
            {
                e->reported = false; // the same telegram sent again later is a new one
                e->hopOut = hopOut;
            }
        }
        else
        {
            e = &_ring[_next];
            _next = (uint8_t)((_next + 1) % RING_SIZE);
            e->src = src;
            e->dst = dst;
            e->hash = seen.hash;
            e->used = true;
            e->reported = false;
            e->hopOut = hopOut;
        }
        e->at = now;
    }

    /** @brief Loops detected since start (saturates). */
    uint32_t events() const { return _events; }

    /** @brief Sender, group address and millis() of the last detected loop; false when there was none. */
    bool last(uint16_t &src, uint16_t &dst, uint32_t &at) const
    {
        src = _lastSrc;
        dst = _lastDst;
        at = _lastAt;
        return _events != 0;
    }

    /** @brief Telegrams dropped because their sender was blocked (saturates). */
    uint32_t dropped() const { return _dropped; }

    /** @brief Senders blocked right now; expired blocks are released. */
    uint8_t blockedSenders()
    {
        if (_blockN != 0)
            blocked(0, millis()); // only for the release of expired blocks; the result is not used
        return _blockN;
    }

    /** @brief Whether src is blocked right now. */
    bool isBlocked(uint16_t src) { return _blockN != 0 && blocked(src, millis()); }

  private:
    struct Entry
    {
        uint32_t at;    // millis() of the last routing
        uint16_t src;
        uint16_t dst;
        uint16_t hash;  // of TPCI and APDU
        uint8_t hopOut; // hop count of the first routing within the window
        bool used : 1;
        bool reported : 1;
    };

    struct Block
    {
        uint32_t since;
        uint16_t src;
        bool used;
    };

    static uint16_t hashOf(const uint8_t *p, uint16_t len)
    {
        uint32_t h = 2166136261u ^ len; // FNV-1a, folded to 16 bit
        for (uint16_t i = 0; i < len; i++)
            h = (h ^ p[i]) * 16777619u;
        return (uint16_t)(h ^ (h >> 16));
    }

    /** @brief Place of the telegram in the ring, RING_SIZE when it is not there. */
    uint8_t find(uint16_t src, uint16_t dst, uint16_t hash) const
    {
        for (uint8_t i = 0; i < RING_SIZE; i++)
        {
            const Entry &e = _ring[i];
            if (e.used && e.src == src && e.dst == dst && e.hash == hash)
                return i;
        }
        return RING_SIZE;
    }

    /** @brief Releases the expired blocks and tells whether src holds one of the others. */
    bool blocked(uint16_t src, uint32_t now)
    {
        bool hit = false;
        for (uint8_t i = 0; i < BLOCK_SIZE; i++)
        {
            Block &b = _blocks[i];
            if (!b.used)
                continue;
            if ((uint32_t)(now - b.since) >= BLOCK_MS)
            {
                b.used = false;
                _blockN--;
                continue;
            }
            if (b.src == src)
                hit = true;
        }
        return hit;
    }

    void addBlock(uint16_t src, uint32_t now)
    {
        Block *slot = nullptr;
        for (uint8_t i = 0; i < BLOCK_SIZE && slot == nullptr; i++)
            if (_blocks[i].used && _blocks[i].src == src)
                slot = &_blocks[i];
        for (uint8_t i = 0; i < BLOCK_SIZE && slot == nullptr; i++)
            if (!_blocks[i].used)
                slot = &_blocks[i];
        if (slot == nullptr)
        {
            slot = &_blocks[0]; // all in use: the block that ends first makes room
            for (uint8_t i = 1; i < BLOCK_SIZE; i++)
                if ((uint32_t)(now - _blocks[i].since) > (uint32_t)(now - slot->since))
                    slot = &_blocks[i];
        }
        if (!slot->used)
            _blockN++;
        slot->used = true;
        slot->src = src;
        slot->since = now;
    }

    bool countDrop()
    {
        if (_dropped < 0xFFFFFFFF) _dropped++;
        return true;
    }

    Entry _ring[RING_SIZE] = {};
    Block _blocks[BLOCK_SIZE] = {};
    uint32_t _events = 0;
    uint32_t _dropped = 0;
    uint32_t _lastAt = 0;
    uint16_t _lastSrc = 0;
    uint16_t _lastDst = 0;
    uint8_t _next = 0;
    uint8_t _blockN = 0;
    bool _detect = true; // ETS default: detect and report
    bool _block = false;
};

#endif // OPENKNX_ROUTE_TRACE
