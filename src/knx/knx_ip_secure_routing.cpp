/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_secure_routing.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE) && defined(KNX_IP_SECURE_ROUTING) && defined(KNX_CRYPTO_AVAILABLE)

#include <string.h>

#include "bits.h"
#include "knx_ccm.h"
#include "knx_ip_frame.h"
#include "knx_ip_secure_wrapper.h"
#include "knx_random.h"

namespace
{
    constexpr uint16_t kNotifyLength = 36;                 // 2.2.2.4.4 p.24
    constexpr uint8_t kWrapperInfo = 8;                    // offset of timer | serial | tag in SECURE_WRAPPER
    constexpr uint8_t kNotifyInfo = 6;                     // in TIMER_NOTIFY
    constexpr uint8_t kWrapperPayload = 22;
    constexpr uint8_t kRoutingFamily = 0x05;               // high octet of the routing service types

    KnxIpSecureRouting::TagSource _tagOverride = nullptr;

    uint64_t read48(const uint8_t* p)
    {
        return sixBytesToUInt64(const_cast<uint8_t*>(p));
    }

    // uniformly distributed in [lo, hi] (2.2.2.3.2.6 NOTE 1 p.20); hi without random numbers
    uint32_t randomBetween(uint32_t lo, uint32_t hi)
    {
        uint8_t r[4];
        if (hi <= lo || !knxRandom(r, sizeof(r)))
            return hi;
        const uint32_t v = (uint32_t)r[0] << 24 | (uint32_t)r[1] << 16 | (uint32_t)r[2] << 8 | r[3];
        return lo + (uint32_t)(((uint64_t)v * (uint64_t)(hi - lo + 1)) >> 32);
    }
}

KnxIpSecureRouting::KnxIpSecureRouting(const Callbacks& callbacks) : _cb(callbacks)
{
    memset(_key, 0, sizeof(_key)); // ex-factory backbone key (2.3.1.2.3 p.37)
    _aes.setKey(_key);
}

KnxIpSecureRouting::~KnxIpSecureRouting()
{
    KnxCrypto::secureZero(_key, sizeof(_key));
    KnxCrypto::secureZero(_rx, sizeof(_rx));
    KnxCrypto::secureZero(_tx, sizeof(_tx));
}

void KnxIpSecureRouting::tagSourceOverride(TagSource source)
{
    _tagOverride = source;
}

void KnxIpSecureRouting::backboneKey(const uint8_t key[16])
{
    if (key == nullptr)
    {
        // the key went to zero (factory reset, 2.3.1.2.3 p.37): the stored mc_timer follows it down (2.2.2.2.2 p.15)
        if (_hasKey && _keySet)
            lowerStored();
        KnxCrypto::secureZero(_key, sizeof(_key));
        _aes.setKey(_key);
        _hasKey = false;
        stop();
        return;
    }
    _hasKey = true;
    const bool first = !_keySet; // the key of the start, no change
    _keySet = true;
    if (memcmp(key, _key, sizeof(_key)) == 0)
        return; // same key: no change (2.2.2.3.2.3 p.18)
    memcpy(_key, key, sizeof(_key));
    _aes.setKey(_key);
    if (_running)
        restart(false, true); // E11 -> A7, mc_timer reset to 0 (2.2.2.2.2 p.15)
    else if (!first)
    {
        _zeroOnStart = true;
        lowerStored(); // asked down now, durable at the storage's next save: narrows the window in which a power loss starts above the old key's value (p.15, p.21)
    }
}

void KnxIpSecureRouting::newDomain()
{
    if (!_running || _storage == nullptr)
        return;
    // E11 -> A7 with the persisted value + worst case (p.21), never lower than the running value (p.15); after a key change
    // in this power cycle the stored value may still be the old key's, and mc_timer is above every value sent under the new one
    uint64_t stored = 0;
    if (!_lowering && _storage->stored(_storage->context, SecureCounterStorage::McTimer, stored) && mcTimer() < stored + PersistInterval + 1)
    {
        _mc = stored + PersistInterval + 1;
        _mcAt = millis();
    }
    restart(false, false);
}

void KnxIpSecureRouting::latencyTolerance(uint16_t ms)
{
    _latency = ms;
}

void KnxIpSecureRouting::syncLatencyFraction(uint8_t fraction)
{
    _fraction = fraction;
}

uint16_t KnxIpSecureRouting::syncLatencyTolerance() const
{
    return (uint16_t)(((uint32_t)_latency * _fraction + 127) / 255);
}

void KnxIpSecureRouting::counterStorage(const SecureCounterStorage* storage)
{
    _storage = storage;
    _reservation = SecureCounterReservation(storage, SecureCounterStorage::McTimer, PersistInterval, PersistLead);
    if (storage == nullptr)
        stop(); // nothing may run without storage (2.2.4.2 p.36)
}

bool KnxIpSecureRouting::start(bool powerUp)
{
    _running = false;
    _step = Idle;
    if (!_hasKey)
        return false; // no backbone key: nothing is sent or taken, not even under the ex-factory key
    if (_storage == nullptr || _storage->stored == nullptr || _storage->request == nullptr)
        return false; // without storage a restart could reuse timer values (2.2.4.2 p.36)
    if (_storage->ready != nullptr && !_storage->ready(_storage->context))
        return false; // the stored value is not read yet: a start at 0 could reuse timer values (2.2.4.2 p.36)
    if (_zeroOnStart)
    {
        // the key changed while stopped: mc_timer 0 under the new key, the stored value asked down (2.2.2.2.2 p.15)
        _zeroOnStart = false;
        _mcValid = true;
        _running = true;
        restart(powerUp, true);
        return true;
    }
    if (_mcValid)
        advance(); // restart without a power loss: the running value is above every value sent or taken, never lower (p.15)
    else
    {
        // persisted value + worst case: values up to stored + D may have left before the power loss (p.21, p.36)
        uint64_t stored = 0;
        const bool present = _storage->stored(_storage->context, SecureCounterStorage::McTimer, stored);
        _mc = present ? stored + PersistInterval + 1 : 0;
        _mcAt = millis();
        _sentThisRun = false;
        _lowering = false;
        _mcValid = true;
    }
    reach(_mc); // the start value is stored before the first frame can leave with it
    _running = true;
    restart(powerUp, false);
    return true;
}

void KnxIpSecureRouting::stop()
{
    _running = false;
    _step = Idle;
}

// A7 (2.2.2.3.2.8 p.21): SCHED_PERIODIC, notify_timer random at power-up, else 0
void KnxIpSecureRouting::restart(bool powerUp, bool zeroTimer)
{
    if (zeroTimer)
    {
        _mc = 0;
        _mcAt = millis();
        _sentThisRun = false;
        lowerStored();
    }
    _step = Idle;
    _state = SchedPeriodic;
    _keeper = false;
    _synced = false;
    uint16_t t = 0;
    tag(t, true);
    _wrapperTag = t;
    _notifyAt = millis() + (powerUp ? randomBetween(0, MaxDelayInitialNotify) : 0);
}

// the stored value follows the new key down, so a restart starts below the old key's time (p.15; TSSK 2.1.23)
void KnxIpSecureRouting::lowerStored()
{
    _reservation = SecureCounterReservation(_storage, SecureCounterStorage::McTimer, PersistInterval, PersistLead);
    uint64_t stored = 0;
    if (_storage != nullptr && _storage->stored(_storage->context, SecureCounterStorage::McTimer, stored))
    {
        _lowering = true;
        _loweredFrom = stored;
        _lowerRequested = 0;
        _lowerUrgent = false;
        _storage->request(_storage->context, SecureCounterStorage::McTimer, 0);
    }
}

void KnxIpSecureRouting::advance()
{
    const uint32_t now = millis();
    _mc += (uint32_t)(now - _mcAt);
    _mcAt = now;
}

uint64_t KnxIpSecureRouting::mcTimer()
{
    advance();
    return _mc;
}

KnxIpSecureRouting::State KnxIpSecureRouting::state() const
{
    return _state;
}

bool KnxIpSecureRouting::timeKeeper() const
{
    return _keeper;
}

uint32_t KnxIpSecureRouting::notifyIn() const
{
    const int32_t left = (int32_t)(_notifyAt - millis());
    return left > 0 ? (uint32_t)left : 0;
}

const KnxIpSecureRouting::Counters& KnxIpSecureRouting::counters() const
{
    return _counters;
}

void KnxIpSecureRouting::blocksPerLoop(uint16_t blocks)
{
    _budget = blocks > 0 ? blocks : 1;
}

// Timer value of the next frame: never one already sent, so (timer, serial, tag) and thus Ctr_i never repeat.
uint64_t KnxIpSecureRouting::nextSendValue()
{
    advance();
    if (_sentThisRun && _mc <= _lastSent)
        _mc = _lastSent + 1;
    return _mc;
}

// The counter reached value: asked to be stored PersistLead before the edge. While the stored value is lowered after a key
// change, 0 or any value asked for since may become the durable one, so 0 + D bounds what may leave until another one is stored.
void KnxIpSecureRouting::reach(uint64_t value)
{
    if (_lowering)
    {
        uint64_t stored = 0;
        // only a stored value up to the last one asked for ends it: that request has replaced 0, a late old-key value is above it
        if (!_storage->stored(_storage->context, SecureCounterStorage::McTimer, stored) || stored == _loweredFrom || stored > _lowerRequested)
        {
            // above D nothing leaves before it is stored (covers()): urgent, also for a value asked for below D before
            if (value > _lowerRequested + PersistInterval - PersistLead || (value > PersistInterval && !_lowerUrgent))
            {
                _lowerRequested = value == _loweredFrom ? value + 1 : value; // a write must differ from the old value
                _lowerUrgent = _lowerRequested > PersistInterval;
                (_lowerUrgent && _storage->requestUrgent != nullptr ? _storage->requestUrgent : _storage->request)(
                    _storage->context, SecureCounterStorage::McTimer, _lowerRequested);
            }
            return;
        }
        _lowering = false; // a value asked for since the key change is stored
        _reservation = SecureCounterReservation(_storage, SecureCounterStorage::McTimer, PersistInterval, PersistLead);
    }
    _reservation.reached(value);
}

bool KnxIpSecureRouting::covers(uint64_t value)
{
    return _lowering ? value <= PersistInterval : _reservation.covered(value);
}

// 2.2.4.2 p.36: a value above stored T + D leaves only once it is stored; the store is asked PersistLead before that edge.
bool KnxIpSecureRouting::persistFor(uint64_t value)
{
    reach(value);
    if (covers(value))
        return true;
    _counters.persistFailures++;
    return false;
}

bool KnxIpSecureRouting::tag(uint16_t& value, bool random)
{
    if (_tagOverride != nullptr)
        return _tagOverride(value);
    if (!random)
    {
        value = _wrapperTag++;
        return true;
    }
    uint8_t r[2];
    if (!knxRandom(r, sizeof(r)))
        return false;
    value = (uint16_t)(r[0] << 8 | r[1]);
    return true;
}

void KnxIpSecureRouting::schedule(uint32_t minMs, uint32_t maxMs)
{
    _notifyAt = millis() + randomBetween(minMs, maxMs);
}

// A3 with the delays of 2.2.2.3.2.2 p.18 for the current role (A8/A9)
void KnxIpSecureRouting::schedulePeriodic()
{
    const uint32_t s = syncLatencyTolerance();
    const uint32_t keeperMax = MinDelayTimeKeeperPeriodicNotify + 3 * s;
    if (_keeper)
        schedule(MinDelayTimeKeeperPeriodicNotify, keeperMax);
    else
        schedule(keeperMax + s, keeperMax + 11 * s);
}

// A4: remember serial and tag of the outdated frame, update delay for the current role
void KnxIpSecureRouting::scheduleUpdate(const uint8_t* serial, const uint8_t* tagOctets)
{
    memcpy(_updateSerial, serial, 6);
    memcpy(_updateTag, tagOctets, 2);
    const uint32_t s = syncLatencyTolerance();
    const uint32_t keeperMax = MinDelayTimeKeeperUpdateNotify + s;
    if (_keeper)
        schedule(MinDelayTimeKeeperUpdateNotify, keeperMax);
    else
        schedule(keeperMax + s, keeperMax + 11 * s);
}

// A5 (own serial, random tag) or A6 (serial and tag remembered in A4); TIMER_NOTIFY per 2.2.2.4 p.22-24
bool KnxIpSecureRouting::sendNotify(bool update)
{
    uint8_t f[kNotifyLength];
    f[0] = LEN_KNXIP_HEADER;
    f[1] = KnxIp1_0;
    pushWord(TimerNotify, f + 2);
    pushWord(kNotifyLength, f + 4);
    if (update)
    {
        memcpy(f + 12, _updateSerial, 6);
        memcpy(f + 18, _updateTag, 2);
    }
    else
    {
        uint16_t t;
        if (!tag(t, true))
            return false; // no random tag, no notify (p.23)
        _cb.serialNumber(_cb.context, f + 12);
        pushWord(t, f + 18);
    }
    const uint64_t value = nextSendValue();
    if (!persistFor(value))
        return false;
    sixBytesFromUInt64(value, f + 6);
    uint8_t b0[16], ctr0[16];
    memcpy(b0, f + kNotifyInfo, 14);
    b0[14] = 0;
    b0[15] = 0;
    memcpy(ctr0, f + kNotifyInfo, 14);
    ctr0[14] = 0xFF;
    ctr0[15] = 0x00;
    if (!KnxCrypto::ccmEncrypt(_aes, b0, ctr0, f, 6, nullptr, 0, nullptr, f + 20))
        return false;
    if (!_cb.sendMulticast(_cb.context, f, kNotifyLength))
        return false;
    _lastSent = value;
    _sentThisRun = true;
    _counters.txNotify++;
    return true;
}

// E10 (2.2.2.3.2.7 p.21): SCHED_PERIODIC A5 + A8 + A3; SCHED_UPDATE A6 + A8 + A3 >> SCHED_PERIODIC.
// A8 only when the TIMER_NOTIFY left: a device that sent nothing does not keep the time.
void KnxIpSecureRouting::notifyExpired()
{
    // 2.2.4.2 p.36: a value above stored + D waits for the store; E10 stays due and runs in the first pass after it is stored
    const uint64_t value = nextSendValue();
    reach(value);
    if (!covers(value))
        return;
    if (sendNotify(_state == SchedUpdate))
        _keeper = true;
    _state = SchedPeriodic;
    schedulePeriodic();
}

// E09: SCHED_PERIODIC A3, SCHED_UPDATE A0
void KnxIpSecureRouting::wrapperSent()
{
    if (_state == SchedPeriodic)
        schedulePeriodic();
}

bool KnxIpSecureRouting::send(const uint8_t* frame, uint16_t length)
{
    if (!_running || length < LEN_KNXIP_HEADER || length > sizeof(_tx) - KnxIpSecureWrapper::Overhead)
        return false;
    uint16_t t;
    if (!tag(t, false))
        return false;
    const uint64_t value = nextSendValue();
    if (!persistFor(value))
        return false;
    uint8_t serial[6];
    _cb.serialNumber(_cb.context, serial);
    if (!KnxIpSecureWrapper::encode(_aes, 0, value, serial, t, frame, length, _tx))
        return false;
    if (!_cb.sendMulticast(_cb.context, _tx, length + KnxIpSecureWrapper::Overhead))
        return false;
    _lastSent = value;
    _sentThisRun = true;
    _counters.txWrapper++;
    wrapperSent();
    return true;
}

bool KnxIpSecureRouting::busy() const
{
    return _step != Idle;
}

bool KnxIpSecureRouting::received(const uint8_t* frame, uint16_t length)
{
    if (!_running)
        return true;
    if (busy())
    {
        _counters.dropBusy++;
        return false;
    }
    if (length < LEN_KNXIP_HEADER || frame[0] != LEN_KNXIP_HEADER || frame[1] != KnxIp1_0 || getWord(frame + 4) != length)
    {
        _counters.dropFormat++;
        return true;
    }
    const uint16_t service = getWord(frame + 2);
    if (service == TimerNotify)
    {
        if (length != kNotifyLength)
        {
            _counters.dropFormat++;
            return true;
        }
        _rxNotify = true;
        _step = Mac;
    }
    else if (service == SecureWrapper)
    {
        if (length < KnxIpSecureWrapper::MinLength || length > sizeof(_rx))
        {
            _counters.dropFormat++;
            return true;
        }
        if (getWord(frame + 6) != 0)
        {
            _counters.dropSession++; // routing endpoint: multicast session only (2.2.1.4.5 p.14)
            return true;
        }
        _rxNotify = false;
        _step = Head;
    }
    else
    {
        _counters.dropFormat++;
        return true;
    }
    memcpy(_rx, frame, length);
    _rxLength = length;
    _rxMcAtIntake = mcTimer();
    _blockIndex = 0;
    return true;
}

// Octet k of PAD16(len(A) | A | P) of the CBC-MAC (Annex A of 03_03_07, as referenced on p.11 and p.23)
uint8_t KnxIpSecureRouting::streamByte(uint16_t k) const
{
    const uint16_t a = _rxNotify ? 6 : 8;
    const uint16_t q = _rxNotify ? 0 : _rxLength - KnxIpSecureWrapper::Overhead;
    if (k < 2)
        return k == 0 ? (uint8_t)(a >> 8) : (uint8_t)a;
    k -= 2;
    if (k < a)
        return _rx[k];
    k -= a;
    return k < q ? _rx[kWrapperPayload + k] : 0;
}

// One AES block of the received frame: CTR (Ctr1 first), CBC-MAC (B0, stream blocks), S0 and the comparison.
void KnxIpSecureRouting::step()
{
    const uint8_t* info = _rx + (_rxNotify ? kNotifyInfo : kWrapperInfo);
    const uint16_t q = _rxNotify ? 0 : _rxLength - KnxIpSecureWrapper::Overhead;
    uint8_t blk[16];
    switch (_step)
    {
        case Head:
        case Ctr:
        {
            const uint16_t off = _blockIndex * 16;
            memcpy(blk, info, 14);
            blk[14] = 0xFF;
            blk[15] = (uint8_t)(_blockIndex + 1);
            _aes.encryptBlock(blk, blk);
            for (uint16_t j = 0; j < 16 && off + j < q; j++)
                _rx[kWrapperPayload + off + j] ^= blk[j];
            _blockIndex++;
            if (_step == Head && _cb.interested != nullptr &&
                !_cb.interested(_cb.context, _rx + kWrapperPayload, q < 16 ? q : 16, q))
            {
                _counters.dropFiltered++; // 2.2.1.2.2.3 p.9: discarded after the first block
                _step = Idle;
                return;
            }
            if (_blockIndex * 16 >= q)
            {
                _step = Mac;
                _blockIndex = 0;
            }
            else
                _step = Ctr;
            return;
        }
        case Mac:
        {
            if (_blockIndex == 0)
            {
                memcpy(blk, info, 14);
                blk[14] = (uint8_t)(q >> 8);
                blk[15] = (uint8_t)q;
            }
            else
            {
                const uint16_t base = (_blockIndex - 1) * 16;
                for (uint8_t j = 0; j < 16; j++)
                    blk[j] = streamByte(base + j) ^ _y[j];
            }
            _aes.encryptBlock(blk, _y);
            _blockIndex++;
            const uint16_t streamBlocks = (uint16_t)((2 + (_rxNotify ? 6 : 8) + q + 15) / 16);
            if (_blockIndex > streamBlocks)
                _step = Final;
            return;
        }
        case Final:
        {
            memcpy(blk, info, 14);
            blk[14] = 0xFF;
            blk[15] = 0x00;
            _aes.encryptBlock(blk, blk);
            const uint8_t* mac = _rx + (_rxNotify ? 20 : kWrapperPayload + q);
            uint8_t diff = 0;
            for (uint8_t j = 0; j < 16; j++)
                diff |= (uint8_t)(blk[j] ^ _y[j] ^ mac[j]);
            KnxCrypto::secureZero(_y, sizeof(_y));
            if (diff != 0)
            {
                _counters.dropMac++;
                _step = Idle;
                return;
            }
            finish();
            return;
        }
        default:
            return;
    }
}

// MAC verified: timer events (2.2.2.3.2.5 p.19), then A2; busy() stays true until deliver() returned, so _rx is not reused
void KnxIpSecureRouting::finish()
{
    evaluate(_rxNotify, read48(_rx + (_rxNotify ? kNotifyInfo : kWrapperInfo)));
    _step = Idle;
}

void KnxIpSecureRouting::evaluate(bool notify, uint64_t rv)
{
    const uint64_t mc = _rxMcAtIntake; // mc_timer at reception
    const uint8_t* info = _rx + (notify ? kNotifyInfo : kWrapperInfo);
    const uint32_t sync = syncLatencyTolerance();
    // E01/E05 rv > mc; E02/E06 rv > mc - sync; E03/E07 rv > mc - latency; E04/E08 the rest
    const uint8_t band = rv > mc ? 1 : rv + sync > mc ? 2 : rv + _latency > mc ? 3 : 4;
    bool accept = false;
    if (notify)
    {
        _counters.rxNotify++;
        if (band <= 2)
        {
            if (band == 1)
            {
                advance();
                if (rv > _mc)
                    _mc = rv; // A1, never below the running value
            }
            _keeper = false; // A9
            _synced = true;
            _state = SchedPeriodic;
            schedulePeriodic(); // A3
        }
        else if (band == 4 && _state == SchedPeriodic)
        {
            _state = SchedUpdate;
            _synced = false;
            scheduleUpdate(info + 6, info + 12); // A4
        }
    }
    else
    {
        if (band == 1)
        {
            advance();
            if (rv > _mc)
                _mc = rv; // A1
        }
        if (band <= 3)
        {
            accept = true; // A2
            if (band <= 2)
                _synced = true;
            if (band <= 2 && _state == SchedPeriodic)
                schedulePeriodic(); // A3
        }
        else
        {
            _counters.dropOutdated++;
            if (_state == SchedPeriodic)
            {
                _state = SchedUpdate;
                _synced = false;
                scheduleUpdate(info + 6, info + 12); // A4
            }
        }
    }

    // 2.2.4.2 p.36: a received value above T + D is persisted at once (with A1 it is mc_timer now)
    reach(mcTimer());

    if (!accept)
        return;
    // the encapsulated frame: a routing service frame with its own header; never a nested SECURE_WRAPPER (p.9)
    uint8_t* inner = _rx + kWrapperPayload;
    const uint16_t n = _rxLength - KnxIpSecureWrapper::Overhead;
    if (inner[0] != LEN_KNXIP_HEADER || inner[1] != KnxIp1_0 || inner[2] != kRoutingFamily || getWord(inner + 4) != n)
    {
        _counters.dropInner++;
        return;
    }
    _counters.rxWrapper++;
    _cb.deliver(_cb.context, inner, n);
}

void KnxIpSecureRouting::loop()
{
    if (!_running)
        return;
    reach(mcTimer()); // the next value is asked for PersistLead ahead, also while nothing is sent
    for (uint16_t spent = 0; spent < _budget && busy(); spent++)
        step();
    // E10 waits for a frame received before it, so the events keep their order
    if (!busy() && (int32_t)(millis() - _notifyAt) >= 0 && (_cb.holdNotify == nullptr || !_cb.holdNotify(_cb.context)))
        notifyExpired();
}
#endif
