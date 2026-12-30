/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stdint.h>
// only builds with KNX Secure keep counters; the others get no code from here
#if defined(KNX_IP_SECURE) || defined(USE_DATASECURE)

#ifdef USE_DATASECURE
/**
 * @brief State of KNX Data Secure that knx keeps in RAM and hands to the store: the Last Valid SeqNr per IA and the
 *        Security Failures Log (03_05_01 6.3.8 p.335, 6.3.9.2 p.337: saved at power-down, restored at power-up).
 */
struct SecureStateSource
{
    /** @brief Largest state write() gives (format octet, 15 octets of log, 32 entries of IA and SeqNr). */
    static constexpr uint16_t MaxSize = 1 + 15 + 32 * 8;

    void* context;
    /** @brief The state into out (MaxSize octets); the length written. */
    uint16_t (*write)(void* context, uint8_t* out);
    /** @brief A stored state back: never lowers a Last Valid SeqNr or a failure counter, keeps a latest failure it has. */
    void (*read)(void* context, const uint8_t* in, uint16_t length);
    /** @brief PID_SECURITY_REPORT to keep with the state (03_05_01 6.3.11.4 p.344-345). null: not kept. */
    uint8_t (*writeReport)(void* context);
    /** @brief A stored PID_SECURITY_REPORT back; not taken when it changed in this start. */
    void (*readReport)(void* context, uint8_t value);
};
#endif

/**
 * @brief Non-volatile counters of KNX Secure, kept by the application (03_08_09 2.2.4.2 p.36; 03_03_07 5.3.1 p.156).
 * @details stored() reports what is in non-volatile memory now (after a start: the value read there); request() asks to
 *          keep a value and returns at once, the application writes it later. knx needs nothing else of the store.
 */
struct SecureCounterStorage
{
    enum Counter : uint8_t
    {
        McTimer = 0,              // 03_08_09 2.2.4.2 p.36
        SequenceNumberSending,    // 03_03_07 5.3.1 p.154-156
        SequenceNumberToolAccess, // 03_03_07 5.3.1 p.156
#ifdef USE_DATASECURE
        ReinitBase,               // value of the last re-initialisation (03_03_07 5.3.1 p.157 NOTE 33; 03_05_01 6.2 p.325)
        SendingFloor,             // first SNS above those sent under the FDSK (03_03_07 5.1.3.2 p.147; 03_05_01 6.1.4 p.324)
#endif
        Count
    };

#ifdef USE_DATASECURE
    /** @brief When stateChanged() asks the store to save the state. */
    enum StateSave : uint8_t
    {
        StateLater = 0,   // Last Valid SeqNr: at most every 60 min of the store
        StateNow = 1,     // lowered or PID 57 changed: at once
        StateSoon = 2,    // a security failure: soon, within the failure quota of the store
        StateCleared = 3, // Clear of a log that held failures: at once; the store renews its failure quota
        StateQuota = 4    // Clear of an empty log: nothing to save; the store renews its failure quota
    };
#endif

    void* context;
    /** @brief false until the store has read its non-volatile memory: no value may be started or used. null: always. */
    bool (*ready)(void* context);
    /**
     * @brief Value in non-volatile memory; false: none (empty, other format, damaged). Never above what the memory holds,
     *        also while a write is under way: a lower value counts from its write on, a higher one once it is complete.
     */
    bool (*stored)(void* context, uint8_t counter, uint64_t& value);
    /** @brief Asks to keep value (48 bits); the last request wins, also a lower one. */
    void (*request)(void* context, uint8_t counter, uint64_t value);
    /** @brief As request(), for the value of a controlled restart: the next start takes it as it is. null: not kept. */
    void (*requestExact)(void* context, uint8_t counter, uint64_t value);
    /** @brief The stored value came from requestExact(). null: never. */
    bool (*exact)(void* context, uint8_t counter);
#ifdef USE_DATASECURE
    /** @brief knx hands its state (nullptr: none); the store pulls it with every save. null: the state is not kept. */
    void (*stateSource)(void* context, const SecureStateSource* source);
    /** @brief The state changed; when: a StateSave; reset: by Master Reset (02h, 06h, 07h). null: not kept. */
    void (*stateChanged)(void* context, uint8_t when, bool reset);
#endif
    /** @brief As request(), for a value nothing may use before it is stored (above stored + interval). null: request(). */
    void (*requestUrgent)(void* context, uint8_t counter, uint64_t value);
};

/**
 * @brief Reservation rule of 03_08_09 2.2.4.2 p.36 for one counter: a value above stored + interval is used only after
 *        it was stored; after a start the counter goes on at stored + interval + 1.
 * @details Above stored + interval - lead, reached() asks to store the value, so the write is done before the edge.
 *          One reservation per counter; covered() asks the storage each time, so a lower value stored counts at once.
 */
class SecureCounterReservation
{
  public:
    /** @param lead below interval; how far ahead of the edge the store is asked. */
    SecureCounterReservation(const SecureCounterStorage* storage, uint8_t counter, uint64_t interval, uint64_t lead);

    /**
     * @brief First value after a start: stored + interval + 1, or ex-factory + interval + 1 when nothing is stored (asIs:
     *        ex-factory itself), or an exact stored value as it is; asks to store it. false: no storage or not ready yet.
     */
    bool start(uint64_t factory, uint64_t& first, bool asIs = false);
    /** @brief value may be used: it is at most stored + interval, or below an exact stored value, and it fits 48 bits. */
    bool covered(uint64_t value);
    /** @brief The counter reached value (to be sent, or received): asks to store it once it is within lead of the edge. */
    void reached(uint64_t value);
    /** @brief Asks to store value as the exact first value of the next start; the values below it count as used. */
    void storeExact(uint64_t value);
    /** @brief After storeExact(value + 1) and its save: if the record does not hold it, asks a reservation of value instead. */
    void exactSaved(uint64_t value);
    /** @brief The stored value is exact (as of the last covered() or reached()). */
    bool exactStored() const { return _hasStored && _exact; }

  private:
    bool refresh();
    /** @brief Asks to store value; urgent when it cannot be used before (03_08_09 2.2.4.2 p.36: "immediately"). */
    void ask(uint64_t value, bool urgent);

    const SecureCounterStorage* _storage;
    uint8_t _counter;
    uint64_t _interval;
    uint64_t _lead;
    uint64_t _stored = 0;
    bool _hasStored = false;
    bool _exact = false;
    uint64_t _requested = 0;
    bool _hasRequested = false;
};
#endif
