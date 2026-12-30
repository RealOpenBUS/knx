/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "knx_crypto.h"
// sessions run only over TCP (03_08_09 2.2.3.3 p.26): without KNX_TCP only an explicit KNX_IP_SECURE_SESSIONS builds the unit
#if defined(USE_IP) && defined(KNX_IP_SECURE) && (defined(KNX_TCP) || defined(KNX_IP_SECURE_SESSIONS)) && defined(KNX_CRYPTO_AVAILABLE)

// Longest encapsulated KNXnet/IP frame a session takes or sends; the buffers live on the stack. Longer frames are
// discarded. CCM itself allows 4080 octets (2.2.1.3.2 Note p.11).
#ifndef KNX_IP_SECURE_MAX_FRAME
    #define KNX_IP_SECURE_MAX_FRAME 512
#endif

// Key agreements (two X25519 operations each) as a token bucket: KNX_IP_SECURE_ECDH_BURST back to back, then one per
// KNX_IP_SECURE_ECDH_REFILL_MS. A SESSION_REQUEST without a token is discarded unanswered, as when too busy
// (03_08_09 2.2.3.7.6 p.32); 0 takes every request. Not derived from a measured X25519 time yet (none on the targets).
#ifndef KNX_IP_SECURE_ECDH_REFILL_MS
    #define KNX_IP_SECURE_ECDH_REFILL_MS 500
#endif
// Longest run of session setups without a restart of the device in 08_TSSK: 8 in 2.7.28 (p.304-306), plus 1 through the
// session fallback of PropSetup_NonSecure; 2.7.14 restarts it in between (PropAccess_DevMgmt restart = true, 4.1 p.360-361).
#ifndef KNX_IP_SECURE_ECDH_SEQUENCE
    #define KNX_IP_SECURE_ECDH_SEQUENCE 9
#endif

#ifndef KNX_IP_SECURE_SESSIONS
    #ifdef KNX_TCP_CONNECTIONS
        #define KNX_IP_SECURE_SESSIONS KNX_TCP_CONNECTIONS
    #else
        #error "KNX_IP_SECURE_SESSIONS: set it, or KNX_TCP_CONNECTIONS (secure sessions only run over TCP)"
    #endif
#endif

// A run of n setups passes at any spacing if n tokens are there when it starts (held sessions take none). The table term
// covers 2.2.10 (p.95-96), which opens all sessions twice in a row: 2N <= N + 9 for up to 9 sessions; 2 + 9 = 11 here.
#ifndef KNX_IP_SECURE_ECDH_BURST
    #define KNX_IP_SECURE_ECDH_BURST (KNX_IP_SECURE_SESSIONS + KNX_IP_SECURE_ECDH_SEQUENCE)
#endif
#if KNX_IP_SECURE_ECDH_BURST < 1 || KNX_IP_SECURE_ECDH_BURST > 255
    #error "KNX_IP_SECURE_ECDH_BURST out of 1..255"
#endif

/**
 * @brief Server side of KNXnet/IP Secure unicast sessions (03_08_09 2.2.3, p.25-35): X25519 handshake, session key,
 *        state machine of 2.2.3.5.2 (p.27-29) with timeoutAuthentication 10 s and timeoutSession 60 s.
 * The class is transport-free: the TCP layer hands in frames with its connection number and sends what the callbacks
 * give back. Access control on the wrapped services (2.2.1.4) is left to the receiver of deliver().
 */
class KnxIpSecureSessions
{
  public:
    struct Callbacks
    {
        void* context;
        /** @brief Octets to the TCP connection a session belongs to; false: nothing left the device. */
        bool (*sendTcp)(void* context, uint8_t tcpConnection, const uint8_t* data, uint16_t length);
        /** @brief Device Authentication Code (PID 92, 03_08_09 2.3.1.3 p.38); false: none. */
        bool (*deviceAuthenticationCode)(void* context, uint8_t key[16]);
        /** @brief Password hash of a User ID (PID 93, 2.3.1.4 p.39); false: none assigned. */
        bool (*passwordHash)(void* context, uint8_t userId, uint8_t key[16]);
        /** @brief KNX serial number of the device (security information of every wrapper). */
        void (*serialNumber)(void* context, uint8_t serial[6]);
        /** @brief A valid wrapped frame of an authenticated session (E05): the decrypted KNXnet/IP frame. */
        void (*deliver)(void* context, uint16_t sessionId, uint8_t userId, uint8_t tcpConnection, uint8_t* frame, uint16_t length);
        /** @brief A3, A5, A6: close all secure connections contained in the session. */
        void (*closeConnections)(void* context, uint16_t sessionId);
        /** @brief E06/A5: the session on tcpConnection ended by its timer (03_08_02 Core 8.4.3.3 p.45); may be null. */
        void (*timedOut)(void* context, uint16_t sessionId, uint8_t tcpConnection);
    };

    enum State : uint8_t
    {
        Idle = 0,
        Unauthenticated,
        Authenticated
    };

    static constexpr uint32_t TimeoutAuthentication = 10000; // ms, 2.2.3.5.2.1.1 p.27
    static constexpr uint32_t TimeoutSession = 60000;        // ms

    explicit KnxIpSecureSessions(const Callbacks& callbacks);
    ~KnxIpSecureSessions();

    /** @brief A KNXnet/IP frame from a client on tcpConnection; overTcp false for UDP. SESSION_REQUEST and SECURE_WRAPPER
     *         are taken, both only over TCP (2.2.3.3 p.26, 2.2.3.6.4 p.30). */
    void received(uint8_t tcpConnection, bool overTcp, uint8_t* frame, uint16_t length);
    /** @brief Wraps a frame for the client of an authenticated session; false if there is no such session. */
    bool send(uint16_t sessionId, const uint8_t* frame, uint16_t length);
    /** @brief The TCP connection is gone: its sessions end without a status (2.4.2 p.49). */
    void tcpConnectionClosed(uint8_t tcpConnection);
    /** @brief session_timer (E06). */
    void loop();

    State state(uint16_t sessionId) const;
    /** @brief A session is open on tcpConnection, authenticated or not (03_08_02 Core 8.4.3.3 p.46 "active"). */
    bool active(uint8_t tcpConnection) const;
#ifdef KNX_TCP
    /** @brief Sessions open on tcpConnection, authenticated or not, for diagnostics. */
    uint8_t sessionsOn(uint8_t tcpConnection) const;
#endif
    uint8_t openSessions() const;

    /** @brief Source of the server's ECDH private value; default: knxRandom(). Host cases set a fixed one. */
    using PrivateKeySource = bool (*)(uint8_t privateKey[32]);
    static void privateKeySourceOverride(PrivateKeySource source);

  private:
    struct Session
    {
        uint16_t id;
        uint8_t tcpConnection;
        State state;
        uint8_t userId;
        uint8_t key[16];
        uint8_t xorXY[32];
        uint64_t sendSequence;
        uint64_t lastReceived;
        bool received;
        uint32_t deadline;
    };

    Session* find(uint16_t sessionId);
    const Session* find(uint16_t sessionId) const;
    uint16_t nextId();
    void sessionRequest(uint8_t tcpConnection, bool overTcp, uint8_t* frame, uint16_t length);
    void secureWrapper(uint8_t tcpConnection, uint8_t* frame, uint16_t length);
    void authenticate(Session& s, uint8_t* inner, uint16_t length);
    void unauthenticated(Session& s); // A6
    void sendStatus(Session& s, uint8_t status);
    bool wrapAndSend(Session& s, const uint8_t* frame, uint16_t length);
    void release(Session& s, bool closeConnections);

    Callbacks _cb;
    Session _sessions[KNX_IP_SECURE_SESSIONS];
    uint16_t _lastId = 0;
    uint8_t _ecdhTokens = KNX_IP_SECURE_ECDH_BURST; // key agreements available now
    uint32_t _ecdhRefillMs = 0;                    // millis() the next token is counted from
    bool takeEcdhToken();
};
#endif
