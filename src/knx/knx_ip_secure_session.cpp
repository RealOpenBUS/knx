#include "knx_ip_secure_session.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE) && (defined(KNX_TCP) || defined(KNX_IP_SECURE_SESSIONS)) && defined(KNX_CRYPTO_AVAILABLE)

#include <string.h>

#include "bits.h"
#include "knx_ccm.h"
#include "knx_ip_frame.h"
#include "knx_ip_secure_wrapper.h"
#include "knx_ip_session_authenticate.h"
#include "knx_ip_session_request.h"
#include "knx_ip_session_response.h"
#include "knx_ip_session_status.h"
#include "knx_random.h"

namespace
{
    KnxIpSecureSessions::PrivateKeySource _privateKeyOverride = nullptr;

    bool privateKey(const KnxIpSecureSessions::Callbacks& cb, uint8_t key[32])
    {
        if (_privateKeyOverride != nullptr)
            return _privateKeyOverride(key);
        // A new key pair for every session (2.2.3.1.1 p.25, 2.2.3.6.3 p.29); DRBG seeded on first use, as in the S-AL
        if (!KnxRandom::instantiated())
        {
            uint8_t serial[6] = {0};
            if (cb.serialNumber)
                cb.serialNumber(cb.context, serial);
            if (!KnxRandom::instantiate(serial, sizeof(serial)))
                return false;
        }
        return knxRandom(key, 32);
    }

    bool expired(uint32_t now, uint32_t deadline)
    {
        return (int32_t)(now - deadline) >= 0;
    }

    // CCM with an empty payload, B0 = 0..0 | Q 0000h, Ctr0 = 0..0 | FFh | 00h (Figures 16/17 p.31, 19/20 p.34)
    void handshakeBlocks(uint8_t b0[16], uint8_t ctr0[16])
    {
        memset(b0, 0, 16);
        memset(ctr0, 0, 16);
        ctr0[14] = 0xFF;
    }
}

void KnxIpSecureSessions::privateKeySourceOverride(PrivateKeySource source)
{
    _privateKeyOverride = source;
}

KnxIpSecureSessions::KnxIpSecureSessions(const Callbacks& callbacks) : _cb(callbacks)
{
    memset(_sessions, 0, sizeof(_sessions));
}

KnxIpSecureSessions::~KnxIpSecureSessions()
{
    KnxCrypto::secureZero(_sessions, sizeof(_sessions));
}

KnxIpSecureSessions::Session* KnxIpSecureSessions::find(uint16_t sessionId)
{
    if (sessionId == 0)
        return nullptr;
    for (auto& s : _sessions)
        if (s.state != Idle && s.id == sessionId)
            return &s;
    return nullptr;
}

const KnxIpSecureSessions::Session* KnxIpSecureSessions::find(uint16_t sessionId) const
{
    return const_cast<KnxIpSecureSessions*>(this)->find(sessionId);
}

KnxIpSecureSessions::State KnxIpSecureSessions::state(uint16_t sessionId) const
{
    const Session* s = find(sessionId);
    return s ? s->state : Idle;
}

bool KnxIpSecureSessions::active(uint8_t tcpConnection) const
{
    for (auto& s : _sessions)
        if (s.state != Idle && s.tcpConnection == tcpConnection)
            return true;
    return false;
}

#ifdef KNX_TCP
uint8_t KnxIpSecureSessions::sessionsOn(uint8_t tcpConnection) const
{
    uint8_t n = 0;
    for (auto& s : _sessions)
        if (s.state != Idle && s.tcpConnection == tcpConnection)
            n++;
    return n;
}

#endif
uint8_t KnxIpSecureSessions::openSessions() const
{
    uint8_t n = 0;
    for (auto& s : _sessions)
        if (s.state != Idle)
            n++;
    return n;
}

uint16_t KnxIpSecureSessions::nextId()
{
    // unique among the open sessions, never 0000h (reserved for multicast, 2.2.3.7.2 p.30)
    for (uint32_t tries = 0; tries < 0x10000; tries++)
    {
        _lastId = (uint16_t)(_lastId + 1);
        if (_lastId != 0 && find(_lastId) == nullptr)
            return _lastId;
    }
    return 0;
}

void KnxIpSecureSessions::received(uint8_t tcpConnection, bool overTcp, uint8_t* frame, uint16_t length)
{
    if (length < LEN_KNXIP_HEADER || frame[0] != LEN_KNXIP_HEADER || frame[1] != KnxIp1_0 || getWord(frame + 4) != length)
        return; // general KNXnet/IP error handling (2.4.1 p.47): ignored
    switch (getWord(frame + 2))
    {
        case SessionRequest:
            sessionRequest(tcpConnection, overTcp, frame, length);
            break;
        case SecureWrapper:
            // unicast sessions must use TCP and must not use UDP (2.2.3.3 p.26)
            if (overTcp)
                secureWrapper(tcpConnection, frame, length);
            break;
        default:
            // SESSION_AUTHENTICATE and SESSION_STATUS are only taken wrapped (2.2.3.8.2 p.33, 2.2.3.9.2 p.35)
            break;
    }
}

void KnxIpSecureSessions::sessionRequest(uint8_t tcpConnection, bool overTcp, uint8_t* frame, uint16_t length)
{
    // 2.2.3.6.4 p.30: only over TCP with a TCP route-back HPAI, exactly 46 octets; otherwise discarded
    if (!overTcp || length != KnxIpSessionRequest::Length)
        return;
    KnxIpSessionRequest request(frame, length);
    IpHostProtocolAddressInformation& hpai = request.hpaiCtrl();
    if (hpai.length() != LEN_IPHPAI || hpai.code() != IPV4_TCP || hpai.ipAddress() != 0 || hpai.ipPortNumber() != 0)
        return;

    // 2.2.3.7.6 p.32: no free session or no key pair -> discarded, no SESSION_RESPONSE
    Session* s = nullptr;
    for (auto& candidate : _sessions)
        if (candidate.state == Idle)
        {
            s = &candidate;
            break;
        }
    uint8_t dac[16];
    if (s == nullptr || _cb.deviceAuthenticationCode == nullptr || !_cb.deviceAuthenticationCode(_cb.context, dac))
        return;
    // too busy: no token left; bounds the time X25519 takes from loop()
    if (!takeEcdhToken())
    {
        KnxCrypto::secureZero(dac, sizeof(dac));
        return;
    }
    const uint16_t id = nextId();
    uint8_t priv[32], pub[32], shared[32];
    if (id == 0 || !privateKey(_cb, priv) || !KnxCrypto::x25519Public(pub, priv) ||
        !KnxCrypto::x25519(shared, priv, request.clientPublicValue()))
    {
        KnxCrypto::secureZero(priv, sizeof(priv));
        KnxCrypto::secureZero(dac, sizeof(dac));
        return;
    }
    KnxCrypto::secureZero(priv, sizeof(priv));

    // session key = first 16 octets of SHA-256(shared secret) (2.2.3.1.2 p.25)
    uint8_t digest[32];
    KnxCrypto::sha256(shared, sizeof(shared), digest);
    KnxCrypto::secureZero(shared, sizeof(shared));
    memset(s, 0, sizeof(*s));
    memcpy(s->key, digest, 16);
    KnxCrypto::secureZero(digest, sizeof(digest));
    for (uint8_t i = 0; i < 32; i++)
        s->xorXY[i] = request.clientPublicValue()[i] ^ pub[i];

    // A0: SESSION_RESPONSE with MAC by the Device Authentication Code over header | ID | X^Y (2.2.3.7.4 p.31)
    KnxIpSessionResponse response;
    response.sessionId(id);
    memcpy(response.serverPublicValue(), pub, 32);
    uint8_t a[40];
    memcpy(a, response.data(), 8);
    memcpy(a + 8, s->xorXY, 32);
    uint8_t b0[16], ctr0[16];
    handshakeBlocks(b0, ctr0);
    KnxCrypto::Aes128 aes;
    aes.setKey(dac);
    KnxCrypto::secureZero(dac, sizeof(dac));
    if (!KnxCrypto::ccmEncrypt(aes, b0, ctr0, a, sizeof(a), nullptr, 0, nullptr, response.mac()))
    {
        KnxCrypto::secureZero(s, sizeof(*s));
        return;
    }
    s->id = id;
    s->tcpConnection = tcpConnection;
    s->state = Unauthenticated;
    s->deadline = millis() + TimeoutAuthentication;
    _cb.sendTcp(_cb.context, tcpConnection, response.data(), response.totalLength());
}

bool KnxIpSecureSessions::takeEcdhToken()
{
#if KNX_IP_SECURE_ECDH_REFILL_MS > 0
    const uint32_t now = millis();
    if (_ecdhTokens >= KNX_IP_SECURE_ECDH_BURST)
        _ecdhRefillMs = now; // a full bucket earns nothing
    else
    {
        const uint32_t earned = (uint32_t)(now - _ecdhRefillMs) / KNX_IP_SECURE_ECDH_REFILL_MS;
        if (earned >= (uint32_t)(KNX_IP_SECURE_ECDH_BURST - _ecdhTokens))
        {
            _ecdhTokens = KNX_IP_SECURE_ECDH_BURST;
            _ecdhRefillMs = now;
        }
        else if (earned != 0)
        {
            _ecdhTokens = (uint8_t)(_ecdhTokens + earned);
            _ecdhRefillMs += earned * KNX_IP_SECURE_ECDH_REFILL_MS;
        }
    }
    if (_ecdhTokens == 0)
        return false;
    _ecdhTokens--;
#endif
    return true;
}

void KnxIpSecureSessions::unauthenticated(Session& s)
{
    sendStatus(s, StatusUnauthenticated);
    release(s, true);
}

void KnxIpSecureSessions::secureWrapper(uint8_t tcpConnection, uint8_t* frame, uint16_t length)
{
    // 2.2.1.3.3 p.12: length, existing session, sequence (before the MAC is fine), MAC
    if (length < KnxIpSecureWrapper::MinLength)
        return;
    Session* s = find(KnxIpSecureWrapper::sessionId(frame));
    // a session is used only through the TCP connection it was set up in (03_08_02 Core 8.4.3.5 p.46)
    if (s == nullptr || s->tcpConnection != tcpConnection)
        return;
    const uint64_t seq = KnxIpSecureWrapper::sequence(frame);
    if (s->received && seq <= s->lastReceived)
        return;
    const uint16_t n = length - KnxIpSecureWrapper::Overhead;
    uint8_t inner[KNX_IP_SECURE_MAX_FRAME];
    if (n > sizeof(inner))
        return;
    KnxCrypto::Aes128 aes;
    aes.setKey(s->key);
    if (!KnxIpSecureWrapper::decode(aes, frame, length, inner))
        return; // invalid wrappers are ignored (2.2.3.5.2.3 p.28)
    s->lastReceived = seq;
    s->received = true;
    // a valid wrapper of an authenticated session restarts its timer (2.4.1 p.48: "after the last valid frame")
    if (s->state == Authenticated)
        s->deadline = millis() + TimeoutSession;

    // the encapsulated frame: a KNXnet/IP frame of its own; malformed ones are ignored (2.4.1 p.47)
    if (n < LEN_KNXIP_HEADER || inner[0] != LEN_KNXIP_HEADER || inner[1] != KnxIp1_0 || getWord(inner + 4) != n)
        return;
    const uint16_t service = getWord(inner + 2);
    if (service == SecureWrapper || service == SessionRequest)
    {
        // sessions are not nested (2.2.3.5.1 p.27); before authentication any wrapper but an authenticate is A6 (2.4.1 p.47)
        if (s->state == Unauthenticated)
            unauthenticated(*s);
        return;
    }

    if (service == SessionAuthenticate)
    {
        authenticate(*s, inner, n);
        return;
    }
    if (service == SessionStatus)
    {
        // wrong length or reserved octet: ignored (general error handling, 2.4.1 p.47)
        if (n != KnxIpSessionStatus::Length || inner[7] != 0x00)
            return;
        KnxIpSessionStatus status(inner, n);
        if (status.status() == StatusClose) // E03 -> A3 in both states
        {
            if (_cb.closeConnections)
                _cb.closeConnections(_cb.context, s->id);
            sendStatus(*s, StatusClose);
            release(*s, false);
        }
        else if (status.status() == StatusKeepalive) // E04
        {
            if (s->state == Unauthenticated)
                unauthenticated(*s); // A6
            // AUTHENTICATED: A4, the timer was restarted above
        }
        else if (s->state == Unauthenticated)
            unauthenticated(*s); // another status before authentication (2.4.1 p.47)
        return; // other status values in AUTHENTICATED: no event; the timer was restarted above
    }

    // E05
    if (s->state == Unauthenticated)
    {
        unauthenticated(*s); // A6
        return;
    }
    // A4: the timer was restarted above
    if (_cb.deliver)
        _cb.deliver(_cb.context, s->id, s->userId, s->tcpConnection, inner, n);
}

void KnxIpSecureSessions::authenticate(Session& s, uint8_t* inner, uint16_t length)
{
    // 2.2.3.8.5 p.34: 24 octets, reserved 00h; otherwise the frame is discarded
    if (length != KnxIpSessionAuthenticate::Length)
        return;
    KnxIpSessionAuthenticate auth(inner, length);
    if (auth.reserved() != 0x00)
        return;

    bool valid = false;
    const uint8_t user = auth.userId();
    uint8_t hash[16];
    // 2.4.1 p.47: reserved User ID (80h-FFh) or 02h-7Fh without hash -> authentication failure; 00h reserved (p.33)
    if (user >= 0x01 && user <= 0x7F && _cb.passwordHash != nullptr && _cb.passwordHash(_cb.context, user, hash))
    {
        // MAC over header | 00h | User ID | X^Y with the password hash (2.2.3.8.4 p.33-34)
        uint8_t a[40];
        memcpy(a, inner, 8);
        memcpy(a + 8, s.xorXY, 32);
        uint8_t b0[16], ctr0[16];
        handshakeBlocks(b0, ctr0);
        KnxCrypto::Aes128 aes;
        aes.setKey(hash);
        valid = KnxCrypto::ccmDecrypt(aes, b0, ctr0, a, sizeof(a), nullptr, 0, nullptr, auth.mac());
    }
    KnxCrypto::secureZero(hash, sizeof(hash));

    if (valid && s.state == Unauthenticated) // E01 -> A1
    {
        s.userId = user;
        s.state = Authenticated;
        sendStatus(s, StatusAuthenticationSuccess);
        s.deadline = millis() + TimeoutSession;
        return;
    }
    // E02 in both states, E01 in AUTHENTICATED (a second authenticate) -> A2; contained connections close (2.4.2 p.49)
    sendStatus(s, StatusAuthenticationFailed);
    release(s, true);
}

void KnxIpSecureSessions::sendStatus(Session& s, uint8_t status)
{
    KnxIpSessionStatus frame;
    frame.status(status);
    wrapAndSend(s, frame.data(), frame.totalLength());
}

bool KnxIpSecureSessions::send(uint16_t sessionId, const uint8_t* frame, uint16_t length)
{
    Session* s = find(sessionId);
    if (s == nullptr || s->state != Authenticated)
        return false;
    return wrapAndSend(*s, frame, length);
}

bool KnxIpSecureSessions::wrapAndSend(Session& session, const uint8_t* frame, uint16_t length)
{
    Session* s = &session;
    if (length > KNX_IP_SECURE_MAX_FRAME)
        return false;
    uint8_t serial[6] = {0};
    if (_cb.serialNumber)
        _cb.serialNumber(_cb.context, serial);
    uint8_t out[KNX_IP_SECURE_MAX_FRAME + KnxIpSecureWrapper::Overhead];
    KnxCrypto::Aes128 aes;
    aes.setKey(s->key);
    // sequence starts at 0 per session and counts every frame sent (2.2.3.3 p.26); unicast tag 0000h
    if (!KnxIpSecureWrapper::encode(aes, s->id, s->sendSequence, serial, 0x0000, frame, length, out))
        return false;
    s->sendSequence++;
    return _cb.sendTcp(_cb.context, s->tcpConnection, out, length + KnxIpSecureWrapper::Overhead);
}

void KnxIpSecureSessions::release(Session& s, bool closeConnections)
{
    if (closeConnections && _cb.closeConnections)
        _cb.closeConnections(_cb.context, s.id);
    KnxCrypto::secureZero(&s, sizeof(s)); // state Idle, key gone
}

void KnxIpSecureSessions::tcpConnectionClosed(uint8_t tcpConnection)
{
    for (auto& s : _sessions)
        if (s.state != Idle && s.tcpConnection == tcpConnection)
            release(s, true);
}

void KnxIpSecureSessions::loop()
{
    const uint32_t now = millis();
    for (auto& s : _sessions)
        if (s.state != Idle && expired(now, s.deadline)) // E06 -> A5 in both states
        {
            sendStatus(s, StatusTimeout);
            const uint16_t id = s.id;
            const uint8_t tcp = s.tcpConnection;
            release(s, true);
            if (_cb.timedOut)
                _cb.timedOut(_cb.context, id, tcp);
        }
}
#endif
