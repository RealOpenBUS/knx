/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "security_proxy.h"
#ifdef KNX_SECURITY_PROXY

#include <new>
#include <string.h>
#include "bits.h"
#include "apdu.h"
#include "npdu.h"
#include "device_object.h"
#include "memory.h"
#include "router_object.h"
#include "secure_application_layer.h"

static constexpr uint8_t kSecPrim = 0x80; // Sec@Prim (AN192 Figure 25 p.43)
static constexpr uint8_t kSecSec = 0x40;  // Sec@Sec
static constexpr uint8_t kAuth = 0x01;    // Security Flags: auth
static constexpr uint8_t kConfAuth = 0x03; // conf and auth
static constexpr uint8_t kSecureOverhead = 13; // APCI octet, SCF, SeqNr 6, TPCI octet of the plain APDU, MAC 4 (03_03_07 Figure 103/104 p.147/149)

/** @brief PID_SECURITY_PROXY_GRP_KEY_TABLE: PDT_GENERIC_19[], access levels 2/2 (AN192 2.3.1.5 p.42); kept by SecurityProxy. */
class ProxyGroupKeyTableProperty : public Property
{
  public:
    explicit ProxyGroupKeyTableProperty(SecurityProxy& sp)
        : Property(PID_SECURITY_PROXY_GRP_KEY_TABLE, true, PDT_GENERIC_19, KNX_SECURITY_PROXY_GRP_KEYS, ReadLv2 | WriteLv2), _sp(sp)
    {}
    uint8_t read(uint16_t start, uint8_t count, uint8_t* data) const override { return _sp.readTable(start, count, data); }
    uint8_t write(uint16_t start, uint8_t count, const uint8_t* data) override { return _sp.writeTable(start, count, data); }

  private:
    SecurityProxy& _sp;
};

SecurityProxy::SecurityProxy(Memory& memory, DeviceObject& deviceObject, RouterObject& primary, SecureApplicationLayer& sal)
    : _memory(memory), _deviceObject(deviceObject), _router(primary), _sal(sal)
{}

Property* SecurityProxy::createGroupKeyTableProperty()
{
    return new ProxyGroupKeyTableProperty(*this);
}

uint8_t SecurityProxy::readTable(uint16_t start, uint8_t count, uint8_t* data) const
{
    if (start == 0)
    {
        pushWord(_count, data);
        return 1;
    }
    if (count == 0 || start > _count || count > _count - start + 1)
        return 0;
    memcpy(data, _table[start - 1], count * kEntrySize);
    return count;
}

uint8_t SecurityProxy::writeTable(uint16_t start, uint8_t count, const uint8_t* data)
{
    if (count == 0 || start > KNX_SECURITY_PROXY_GRP_KEYS || start + count > KNX_SECURITY_PROXY_GRP_KEYS + 1)
        return 0;
    if (start == 0)
    {
        // element 0 = 0000h empties the table (default "no elements", AN192 2.3.1.5.4 p.43)
        if (count != 1 || data[0] != 0 || data[1] != 0)
            return 0;
        clear();
        _memory.scheduleSave();
        return 1;
    }
    // Elements behind the count are zero (clear(), restore()): a gap reads as GA 0000h, which no group frame carries.
    memcpy(_table[start - 1], data, count * kEntrySize);
    if (start + count - 1 > _count)
        _count = start + count - 1;
    _memory.scheduleSave();
    return count;
}

const uint8_t* SecurityProxy::entry(uint16_t groupAddress) const
{
    for (uint16_t i = 0; i < _count; i++)
        if (((uint16_t)(_table[i][0] << 8) | _table[i][1]) == groupAddress)
            return _table[i];
    return nullptr;
}

void SecurityProxy::clear()
{
    wipeOctets(&_table[0][0], sizeof(_table));
    _count = 0;
}

void SecurityProxy::wipeFrame()
{
    wipeOctets(_frameStore, sizeof(_frameStore));
    _frame = nullptr;
}

bool SecurityProxy::active() const
{
    return _count != 0 && _router.loadState() == LS_LOADED;
}

uint8_t SecurityProxy::sides() const
{
    uint8_t s = 0;
    for (uint16_t i = 0; i < _count; i++)
    {
        if (_table[i][0] == 0 && _table[i][1] == 0)
            continue; // a gap (writeTable())
        const uint8_t sec = _table[i][kEntrySize - 1] & (kSecPrim | kSecSec);
        s |= sec == kSecPrim ? 0x01 : sec == kSecSec ? 0x02 : 0x04;
    }
    return s;
}

SecurityProxy::Verdict SecurityProxy::block(Drop why, bool fromPrimary)
{
    count(_dropped[why][fromPrimary ? 1 : 0]);
    return Verdict::Block;
}

SecurityProxy::Verdict SecurityProxy::group(bool fromPrimary, NPDU& npdu, uint16_t source, uint16_t destination, bool lte)
{
    APDU& apdu = npdu.frame().apdu();
    uint8_t* tpdu = apdu.data() - 1; // TPCI octet
    const uint8_t octets = apdu.length();
    const bool secured = octets >= 1 && apdu.type() == SecureService;
    // S-A_Sync_Req or S-A_Sync_Res (SCF service 2 or 3) is not forwarded on a GA (AN192 2.2.2.3 p.12) nor on a TSAP (2.2.2.4 p.15)
    const bool sync = secured && octets >= 2 && ((apdu.data()[1] & 0x07) == 0x02 || (apdu.data()[1] & 0x07) == 0x03);
    const uint8_t eff = npdu.frame().extendedFrameFormat();
    const uint8_t* e;
    // T_Data_Tag_Group and LTE-HEE: the Proxy Zone Key Table decides whether the coupler is Security Proxy (AN192 2.3.2.2.6 p.48)
    if (lte || (tpdu[0] & 0xFC) != 0)
    {
#ifdef KNX_LTE_ROUTING
        if (sync && _zoneKeys != nullptr && _zoneKeys->active())
            return block(DropSync, fromPrimary);
        // TSAP = EFF + zone address (2.2.2.4 p.14-15)
        e = _zoneKeys != nullptr ? _zoneKeys->entry(eff, destination) : nullptr;
        // only T_Data_Tag_Group (TPCI 000001b) is translated: another TPCI to a TSAP of the table is blocked, not passed plain
        if (e != nullptr && (tpdu[0] & 0xFC) != 0x04)
            return block(DropSetting, fromPrimary);
        if (e == nullptr)
#endif
            return Verdict::Unchanged;
    }
    else
    {
        // An empty table or a primary Router Object not Loaded: the coupler does not act as Security Proxy (AN192 p.46)
        if (!active())
            return Verdict::Unchanged;
        if (sync)
            return block(DropSync, fromPrimary);
        e = entry(destination);
        if (e == nullptr)
            return Verdict::Unchanged; // Table 8 cases 2 and 5 p.45
    }
    const uint8_t settings = e[kEntrySize - 1];
    const bool rxSecure = (settings & (fromPrimary ? kSecPrim : kSecSec)) != 0;
    const bool txSecure = (settings & (fromPrimary ? kSecSec : kSecPrim)) != 0;
    // Rule p.44: identical settings on both sides are a configuration mistake. Table 8 cases 3.2 and 4.1 p.45.
    if (rxSecure == txSecure || rxSecure != secured)
        return block(DropSetting, fromPrimary);
    // auth or conf and auth; 00b and 10b secure nothing (EXAMPLE 5 p.46)
    const uint8_t flags = settings & 0x03;
    if (flags != kAuth && flags != kConfAuth)
        return block(DropSetting, fromPrimary);
    if (!secured)
    {
        // Table 8 case 3.1: secured with the proxy's IA and its own SeqNr (AN192 p.13)
        if (octets + kSecureOverhead > MAX_APDU_OCTET_COUNT)
            return block(DropSeal, fromPrimary);
        _frame = new (_frameStore) CemiFrame(octets + kSecureOverhead);
        if (!_sal.proxySealGroup(destination, tpdu, (uint8_t)(octets + 1), e + 2, flags == kConfAuth ? DataSecurity::AuthConf : DataSecurity::Auth,
                                 _frame->apdu().data() - 1, eff))
        {
            wipeFrame();
            return block(DropSeal, fromPrimary);
        }
        _source = _deviceObject.individualAddress();
    }
    else
    {
        // The reception validation of the S-AL applies (AN192 p.12): its length check first, which counts a frame too short to be
        // secure; after it the frame holds an SCF and more than kSecureOverhead octets.
        if (!_sal.proxyLengthValid(apdu))
            return block(DropAuth, fromPrimary);
        // Table 8 case 4.2: the SAI has to match the Security Flags (AN192 p.12)
        if (((apdu.data()[1] >> 4) & 0x07) != (flags == kConfAuth ? 1 : 0))
            return block(DropSetting, fromPrimary);
        _frame = new (_frameStore) CemiFrame(octets - kSecureOverhead);
        uint8_t* out = _frame->apdu().data() - 1;
        if (!_sal.proxyOpenGroup(apdu, e + 2, out))
        {
            wipeFrame(); // A+C: the plaintext is written before the MAC is checked
            return block(DropAuth, fromPrimary);
        }
        out[0] = (uint8_t)((out[0] & 0x03) | (tpdu[0] & 0xFC)); // the TPCI of the frame back: T_Data_Group, T_Data_Tag_Group
        _source = source;
    }
    _frame->npdu().hopCount(npdu.hopCount());
#ifdef KNX_LTE_ROUTING
    _frame->extendedFrameFormat(eff); // an LTE-HEE frame keeps its EFF (03_02_02 2.2.5.1 p.28)
#endif
    count(_translated[fromPrimary ? 1 : 0]);
    return Verdict::Translated;
}

void SecurityProxy::sent()
{
    wipeFrame();
}

void SecurityProxy::masterReset(EraseCode eraseCode)
{
    // KNX default by 02h and 07h, a local reset erases the image; 01h, 05h, 06h and a power cycle keep it (AN192 p.46)
    if (eraseCode == EraseCode::FactoryReset || eraseCode == EraseCode::FactoryResetWithoutIA)
        clear();
}

uint8_t* SecurityProxy::save(uint8_t* buffer)
{
    buffer = pushWord(_count, buffer);
    return pushByteArray(&_table[0][0], sizeof(_table), buffer);
}

const uint8_t* SecurityProxy::restore(const uint8_t* buffer)
{
    uint16_t count = 0;
    buffer = popWord(count, buffer);
    if (count > KNX_SECURITY_PROXY_GRP_KEYS)
    {
        // out of step: the table stays empty
        clear();
        return buffer + sizeof(_table);
    }
    buffer = popByteArray(&_table[0][0], sizeof(_table), buffer);
    _count = count;
    wipeOctets(&_table[count][0], (KNX_SECURITY_PROXY_GRP_KEYS - count) * kEntrySize); // behind the count all zero (writeTable())
    return buffer;
}

#ifdef KNX_LTE_ROUTING
/** @brief PID_SECURITY_PROXY_ZONE_KEY_TABLE: PDT_GENERIC_20[], access levels 2/2 (AN192 2.3.2.2 p.47); kept by ProxyZoneKeyTable. */
class ProxyZoneKeyTableProperty : public Property
{
  public:
    explicit ProxyZoneKeyTableProperty(ProxyZoneKeyTable& t)
        : Property(PID_SECURITY_PROXY_ZONE_KEY_TABLE, true, PDT_GENERIC_20, KNX_SECURITY_PROXY_ZONE_KEYS, ReadLv2 | WriteLv2), _t(t)
    {}
    uint8_t read(uint16_t start, uint8_t count, uint8_t* data) const override { return _t.readTable(start, count, data); }
    uint8_t write(uint16_t start, uint8_t count, const uint8_t* data) override { return _t.writeTable(start, count, data); }

  private:
    ProxyZoneKeyTable& _t;
};

ProxyZoneKeyTable::ProxyZoneKeyTable(Memory& memory, RouterObject& primary) : _memory(memory), _router(primary) {}

Property* ProxyZoneKeyTable::createProperty()
{
    return new ProxyZoneKeyTableProperty(*this);
}

bool ProxyZoneKeyTable::active() const
{
    return _count != 0 && _router.loadState() == LS_LOADED;
}

uint8_t ProxyZoneKeyTable::readTable(uint16_t start, uint8_t count, uint8_t* data) const
{
    if (start == 0)
    {
        pushWord(_count, data);
        return 1;
    }
    if (count == 0 || start > _count || count > _count - start + 1)
        return 0;
    memcpy(data, _table[start - 1], count * kEntrySize);
    return count;
}

uint8_t ProxyZoneKeyTable::writeTable(uint16_t start, uint8_t count, const uint8_t* data)
{
    if (count == 0 || start > KNX_SECURITY_PROXY_ZONE_KEYS || start + count > KNX_SECURITY_PROXY_ZONE_KEYS + 1)
        return 0;
    if (start == 0)
    {
        // element 0 = 0000h empties the table (default "no elements", AN192 2.3.2.2.4 p.48)
        if (count != 1 || data[0] != 0 || data[1] != 0)
            return 0;
        clear();
        _memory.scheduleSave();
        return 1;
    }
    memcpy(_table[start - 1], data, count * kEntrySize);
    if (start + count - 1 > _count)
        _count = start + count - 1;
    _memory.scheduleSave();
    return count;
}

const uint8_t* ProxyZoneKeyTable::entry(uint8_t eff, uint16_t zoneAddress) const
{
    if (!active())
        return nullptr;
    for (uint16_t i = 0; i < _count; i++)
        if ((_table[i][0] & 0x0F) == eff && ((uint16_t)(_table[i][1] << 8) | _table[i][2]) == zoneAddress)
            return _table[i] + 1;
    return nullptr;
}

void ProxyZoneKeyTable::clear()
{
    wipeOctets(&_table[0][0], sizeof(_table));
    _count = 0;
}

void ProxyZoneKeyTable::masterReset(EraseCode eraseCode)
{
    // KNX default by 02h and 07h, a local reset erases the image; 01h, 05h, 06h and a power cycle keep it (AN192 2.3.2.2.6 p.48)
    if (eraseCode == EraseCode::FactoryReset || eraseCode == EraseCode::FactoryResetWithoutIA)
        clear();
}

uint8_t* ProxyZoneKeyTable::save(uint8_t* buffer)
{
    buffer = pushWord(_count, buffer);
    return pushByteArray(&_table[0][0], sizeof(_table), buffer);
}

const uint8_t* ProxyZoneKeyTable::restore(const uint8_t* buffer)
{
    uint16_t count = 0;
    buffer = popWord(count, buffer);
    if (count > KNX_SECURITY_PROXY_ZONE_KEYS)
    {
        clear(); // out of step: the table stays empty
        return buffer + sizeof(_table);
    }
    buffer = popByteArray(&_table[0][0], sizeof(_table), buffer);
    _count = count;
    wipeOctets(&_table[0][0] + count * kEntrySize, (KNX_SECURITY_PROXY_ZONE_KEYS - count) * kEntrySize); // behind the count all zero
    return buffer;
}
#endif

#endif
