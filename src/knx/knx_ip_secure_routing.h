/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "knx_crypto.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE) && defined(KNX_IP_SECURE_ROUTING) && defined(KNX_CRYPTO_AVAILABLE)
#include "secure_counter_storage.h"

// Longest datagram taken or sent on the routing endpoint (SECURE_WRAPPER with its encapsulated frame).
#ifndef KNX_IP_SECURE_ROUTING_MAX_DATAGRAM
    #define KNX_IP_SECURE_ROUTING_MAX_DATAGRAM 512
#endif

// AES blocks one loop() may spend on a received frame; a longer frame continues in the next passes.
#ifndef KNX_IP_SECURE_ROUTING_BLOCKS_PER_LOOP
    #define KNX_IP_SECURE_ROUTING_BLOCKS_PER_LOOP 16
#endif

/**
 * @brief KNXnet/IP Secure multicast (03_08_09 2.2.2, p.14-24): mc_timer with its persistence (2.2.4.2 p.36), the timer
 *        sync state machine (2.2.2.3.2 p.17-22), SECURE_WRAPPER around routing frames and TIMER_NOTIFY.
 * Transport-free: the data link layer hands in datagrams of the routing endpoint and sends what the callbacks give back.
 * A received frame is processed over several loop() passes, at most KNX_IP_SECURE_ROUTING_BLOCKS_PER_LOOP AES blocks each.
 */
class KnxIpSecureRouting
{
  public:
    struct Callbacks
    {
        void* context;
        /** @brief Datagram to the routing endpoint (multicast group, port 3671); false: not sent. */
        bool (*sendMulticast)(void* context, const uint8_t* data, uint16_t length);
        /** @brief KNX serial number of the device. */
        void (*serialNumber)(void* context, uint8_t serial[6]);
        /** @brief A2: the decrypted routing service frame of an accepted SECURE_WRAPPER. */
        void (*deliver)(void* context, uint8_t* frame, uint16_t length);
        /** @brief Optional: false discards the frame after its first decrypted block (2.2.1.2.2.3 p.9); null: all frames. */
        bool (*interested)(void* context, const uint8_t* head, uint16_t headLength, uint16_t frameLength);
        /** @brief Optional: true holds a due TIMER_NOTIFY to a later loop(); null: never held. */
        bool (*holdNotify)(void* context);
    };

    enum State : uint8_t
    {
        SchedPeriodic = 0,
        SchedUpdate
    };

    /** @brief Frames sent and taken, and discards by reason. */
    struct Counters
    {
        uint32_t rxWrapper;     // SECURE_WRAPPER accepted (A2)
        uint32_t rxNotify;      // TIMER_NOTIFY with a valid MAC
        uint32_t txWrapper;
        uint32_t txNotify;
        uint32_t dropFormat;    // length, header or service
        uint32_t dropSession;   // session identifier not 0 (2.2.1.4.5 p.14)
        uint32_t dropMac;
        uint32_t dropOutdated;  // E08
        uint32_t dropFiltered;  // not of interest after the first block
        uint32_t dropInner;     // encapsulated frame is no routing service frame
        uint32_t dropBusy;      // offered while a frame was in progress
        uint32_t persistFailures; // frame refused: its value is above the stored mc_timer + D; a TIMER_NOTIFY that waits for the store is not counted
    };

    static constexpr uint64_t PersistInterval = 3600000;           // D in ms: a value above persisted + D is persisted first
    static constexpr uint64_t PersistLead = 60000;                 // ms before stored + D the next value is asked to be stored
    static constexpr uint32_t MaxDelayInitialNotify = 10000;       // ms, 2.2.2.3.2.2 p.17
    static constexpr uint32_t MinDelayTimeKeeperPeriodicNotify = 10000;
    static constexpr uint32_t MinDelayTimeKeeperUpdateNotify = 100;
    static constexpr uint16_t DefaultLatencyTolerance = 2000;      // PID 95, 2.3.1.6.3 p.44
    static constexpr uint8_t DefaultSyncLatencyFraction = 0x1A;    // PID 96, 2.3.1.7.3 p.45

    explicit KnxIpSecureRouting(const Callbacks& callbacks);
    ~KnxIpSecureRouting();

    /**
     * @brief PID 91. While running, a different key is event E11 (mc_timer 0, restart), the same key changes nothing;
     *        stopped, a different key than the one given before in this power cycle starts at mc_timer 0.
     *        nullptr: no key; the key is wiped, the unit stops and does not start until a key is given. After a key it
     *        asks the storage for 0 (factory reset), and any key given next is a change.
     */
    void backboneKey(const uint8_t key[16]);
    /** @brief A new routing multicast address while running: event E11 with the persisted mc_timer. */
    void newDomain();
    /** @brief PID 95 in ms. */
    void latencyTolerance(uint16_t ms);
    /** @brief PID 96, PDT_SCALING (255 = 100 %). */
    void syncLatencyFraction(uint8_t fraction);
    /** @brief latencyTolerance x fraction / 255, rounded to the nearest ms. */
    uint16_t syncLatencyTolerance() const;

    /** @brief Storage of mc_timer (SecureCounterStorage::McTimer); set before start(). */
    void counterStorage(const SecureCounterStorage* storage);
    /** @brief Starts the timer synchronization (2.2.2.3.2.8 p.21); false without backbone key, without timer storage or
     *         before it is ready (nothing runs then). A second start in the same power cycle keeps the running mc_timer. */
    bool start(bool powerUp);
    void stop();
    bool running() const { return _running; }

    /** @brief A frame is in progress; the caller keeps further datagrams of the routing endpoint until it is done. */
    bool busy() const;
    /** @brief SECURE_WRAPPER or TIMER_NOTIFY from the routing endpoint; false: busy, the datagram was not taken. */
    bool received(const uint8_t* frame, uint16_t length);
    /** @brief Wraps a routing service frame (session 0, mc_timer, serial number, message tag) and sends it (E09). */
    bool send(const uint8_t* frame, uint16_t length);
    /** @brief Continues a received frame, runs notify_timer (E10). */
    void loop();

    /** @brief Sets the AES block budget of one loop() pass (at least 1). */
    void blocksPerLoop(uint16_t blocks);

    uint64_t mcTimer();
    State state() const;
    bool timeKeeper() const;
    /**
     * @brief A TIMER_NOTIFY or SECURE_WRAPPER within syncLatencyTolerance (E01/E02/E05/E06, 03_08_09 2.2.2.3.2.5 p.19) came in
     *        since the last start, key change or new domain, and no outdated frame has turned the state to SCHED_UPDATE since.
     */
    bool timerSynced() const { return _running && _synced && _state == SchedPeriodic; }
    /** @brief ms until notify_timer expires. */
    uint32_t notifyIn() const;
    const Counters& counters() const;

    /** @brief Source of message tags; default: knxRandom() for TIMER_NOTIFY, a counter for SECURE_WRAPPER. Host cases. */
    using TagSource = bool (*)(uint16_t& tag);
    static void tagSourceOverride(TagSource source);

  private:
    enum Step : uint8_t
    {
        Idle = 0,
        Head,
        Ctr,
        Mac,
        Final
    };

    void restart(bool powerUp, bool zeroTimer);
    /** @brief Asks the storage to lower mc_timer to 0 after a key change. */
    void lowerStored();
    void advance();
    uint64_t nextSendValue();
    bool persistFor(uint64_t value);
    void reach(uint64_t value);
    bool covers(uint64_t value);
    bool tag(uint16_t& value, bool random);
    void schedule(uint32_t minMs, uint32_t maxMs);
    void schedulePeriodic();
    void scheduleUpdate(const uint8_t* serial, const uint8_t* tag);
    bool sendNotify(bool update);
    void notifyExpired();
    void wrapperSent();
    void step();
    uint8_t streamByte(uint16_t k) const;
    void finish();
    void evaluate(bool notify, uint64_t value);

    Callbacks _cb;
    KnxCrypto::Aes128 _aes;
    uint8_t _key[16];
    bool _hasKey = true;       // false after backboneKey(nullptr)
    bool _keySet = false;      // a key was given in this power cycle
    bool _zeroOnStart = false; // the key changed while stopped: mc_timer 0 at the next start

    bool _running = false;
    State _state = SchedPeriodic;
    bool _keeper = false;
    bool _synced = false; // see timerSynced()
    uint16_t _latency = DefaultLatencyTolerance;
    uint8_t _fraction = DefaultSyncLatencyFraction;
    uint16_t _budget = KNX_IP_SECURE_ROUTING_BLOCKS_PER_LOOP;

    uint64_t _mc = 0;        // mc_timer at _mcAt
    uint32_t _mcAt = 0;      // millis() of _mc
    const SecureCounterStorage* _storage = nullptr;
    SecureCounterReservation _reservation{nullptr, SecureCounterStorage::McTimer, PersistInterval, PersistLead};
    uint64_t _lastSent = 0;
    bool _sentThisRun = false;
    bool _mcValid = false;   // _mc holds a value of this power cycle
    bool _lowering = false;      // after a key change: 0 asked for, the old key's value still stored
    uint64_t _loweredFrom = 0;   // that old value
    uint64_t _lowerRequested = 0; // last value asked for since the key change
    bool _lowerUrgent = false;    // that value was asked for urgent
    uint16_t _wrapperTag = 0;

    uint32_t _notifyAt = 0;  // millis() when notify_timer expires
    uint8_t _updateSerial[6];
    uint8_t _updateTag[2];

    // received frame in progress, decrypted in place
    uint8_t _rx[KNX_IP_SECURE_ROUTING_MAX_DATAGRAM];
    uint16_t _rxLength = 0;
    bool _rxNotify = false;
    uint64_t _rxMcAtIntake = 0;
    Step _step = Idle;
    uint16_t _blockIndex = 0;
    uint8_t _y[16];

    uint8_t _tx[KNX_IP_SECURE_ROUTING_MAX_DATAGRAM];
    Counters _counters = {};
};
#endif
