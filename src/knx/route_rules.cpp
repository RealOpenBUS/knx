/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "route_rules.h"
#ifdef KNX_IS_ROUTER

#include <stdio.h>
#include <string.h>

#include "apdu.h"
#include "bits.h"
#include "interface_object.h"
#include "npdu.h"
#include "property.h"
#include "tpdu.h"

static const char* const kDirNames[] = {"", "tp", "ip", "both"};
static const char* const kSvcNames[] = {"all", "w", "r", "resp", "mgmt"};

uint16_t RouteRules::mask(bool group, uint8_t wild)
{
    switch (wild)
    {
        case 0:
            return 0xFFFF;
        case 1:
            return 0xFF00;
        case 2:
            return group ? 0xF800 : 0xF000; // main group 5 bits, area 4 bits
        default:
            return 0x0000;
    }
}

bool RouteRules::valid(const Rule& rule)
{
    return rule.dir >= DirToTp && rule.dir <= DirBoth && rule.svc < SvcCount && rule.srcWild <= 3 && rule.dstWild <= 3;
}

void RouteRules::prepare(Rule& rule)
{
    rule.srcMask = mask(false, rule.srcWild);
    rule.dstMask = mask(rule.dstGroup, rule.dstWild);
    rule.src &= rule.srcMask;
    rule.dst &= rule.dstMask;
}

bool RouteRules::decode(const uint8_t* raw, Rule& rule)
{
    Rule r;
    r.allow = (raw[0] & 0x80) != 0;
    r.dir = (raw[0] >> 5) & 0x03;
    r.svc = (raw[0] >> 2) & 0x07;
    r.dstGroup = (raw[0] & 0x02) != 0;
    r.dstAny = (raw[0] & 0x01) != 0;
    r.srcWild = raw[1] >> 6;
    r.dstWild = (raw[1] >> 4) & 0x03;
    r.src = getWord(raw + 2);
    r.dst = getWord(raw + 4);
    // as for a temporary rule: every source, every destination and every service together is no rule
    if (!valid(r) || (r.srcWild == 3 && (r.dstAny || r.dstWild == 3) && r.svc == SvcAll))
        return false;
    prepare(r);
    rule = r;
    return true;
}

void RouteRules::encode(const Rule& rule, uint8_t* raw)
{
    raw[0] = (uint8_t)((rule.allow ? 0x80 : 0x00) | (rule.dir & 0x03) << 5 | (rule.svc & 0x07) << 2 | (rule.dstGroup ? 0x02 : 0x00) |
                       (rule.dstAny ? 0x01 : 0x00));
    raw[1] = (uint8_t)((rule.srcWild & 0x03) << 6 | (rule.dstWild & 0x03) << 4);
    pushWord(rule.src, raw + 2);
    pushWord(rule.dst, raw + 4);
}

uint8_t RouteRules::serviceOf(NPDU& npdu)
{
    TPDU& tpdu = npdu.tpdu();
    // Individual, broadcast and control telegrams are not DataGroup, nor is a group telegram without an APCI
    // octet (InvalidTpdu), so the APCI below is read only where the frame carries one.
    if (tpdu.type() != DataGroup)
        return SvcMgmt;
    switch (tpdu.apdu().type())
    {
        case GroupValueWrite:
            return SvcWrite;
        case GroupValueRead:
            return SvcRead;
        case GroupValueResponse:
            return SvcResponse;
        default:
            return SvcMgmt;
    }
}

RouteRules::Verdict RouteRules::check(bool toIp, bool group, uint16_t src, uint16_t dst, NPDU& npdu, uint16_t& ruleId)
{
    const uint8_t dirBit = toIp ? DirToIp : DirToTp;
    const uint8_t total = (uint8_t)(_etsCount + _tempCount);
    const bool broadcast = group && dst == 0;
    uint8_t svc = 0xFF; // decoded once, and only when a rule names a service

    for (uint8_t i = 0; i < total; i++)
    {
        Rule& r = i < _etsCount ? _ets[i] : _temp[i - _etsCount];
        if (!(r.dir & dirBit) || ((src ^ r.src) & r.srcMask) != 0)
            continue;
        // a broadcast is not part of the group range 0/x/x
        if (!r.dstAny && (r.dstGroup != group || ((dst ^ r.dst) & r.dstMask) != 0 || (broadcast && r.dstMask != 0xFFFF)))
            continue;
        if (r.svc != SvcAll)
        {
            if (svc == 0xFF)
                svc = serviceOf(npdu);
            if (svc != r.svc)
                continue;
        }
        if (r.hits != 0xFFFFFFFF)
            r.hits++;
        ruleId = r.id;
        return r.allow ? Allow : Deny;
    }
    return NoMatch;
}

void RouteRules::loop(uint32_t now)
{
    for (uint8_t i = 0; i < _tempCount;)
    {
        if ((int32_t)(now - _temp[i].expiresAt) >= 0)
            removeTemporary(_temp[i].id);
        else
            i++;
    }

    if (!_polled || now - _lastPoll >= kPollMs)
    {
        _polled = true;
        _lastPoll = now;
        reload();
    }
}

void RouteRules::reload()
{
    uint16_t count = 0;
    const uint8_t* data = nullptr;
    if (_source != nullptr)
    {
        _source->readPropertyLength(PID_CUSTOM_ROUTE_RULES, count);
        data = _source->propertyData(PID_CUSTOM_ROUTE_RULES);
    }
    if (data == nullptr || count > kEtsRules)
        count = 0;

    const size_t len = (size_t)count * kRuleSize;
    if (count == _rawCount && (len == 0 || memcmp(_raw, data, len) == 0))
        return;

    if (len != 0)
        memcpy(_raw, data, len);
    _rawCount = count;
    _etsCount = 0;
    for (uint8_t i = 0; i < count; i++)
    {
        Rule r;
        if (!decode(_raw + i * kRuleSize, r))
            continue; // unused or invalid element
        r.id = (uint16_t)(i + 1);
        _ets[_etsCount++] = r;
    }
}

RouteRules::RuleError RouteRules::addTemporary(const Rule& rule, uint32_t seconds, uint32_t now, uint16_t& id)
{
    id = 0;
    Rule r = rule;
    if (!valid(r))
        return r.dir < DirToTp || r.dir > DirBoth ? RuleDir : r.svc >= SvcCount ? RuleService : r.srcWild > 3 ? RuleSource : RuleTarget;
    if (r.srcWild == 3 && (r.dstAny || r.dstWild == 3) && r.svc == SvcAll)
        return RuleAll;
    if (seconds == 0 || seconds > _tempMaxSeconds)
        return RuleDuration;
    if (_tempCount >= kTempRules)
        return RuleFull;
    prepare(r);

    // A deleted rule's id is not given again soon, so a stale page cannot delete its successor.
    for (bool taken = true; taken;)
    {
        id = _nextTempId;
        _nextTempId = (_nextTempId == kLastTempId) ? kFirstTempId : (uint16_t)(_nextTempId + 1);
        taken = false;
        for (uint8_t i = 0; i < _tempCount; i++)
            taken = taken || _temp[i].id == id;
    }

    r.id = id;
    r.hits = 0;
    r.expiresAt = now + seconds * 1000;
    _temp[_tempCount++] = r;
    return RuleOk;
}

bool RouteRules::removeTemporary(uint16_t id)
{
    for (uint8_t i = 0; i < _tempCount; i++)
    {
        if (_temp[i].id != id)
            continue;
        for (uint8_t k = i; k + 1 < _tempCount; k++)
            _temp[k] = _temp[k + 1];
        _tempCount--;
        return true;
    }
    return false;
}

const RouteRules::Rule* RouteRules::at(uint8_t i) const
{
    if (i < _etsCount)
        return &_ets[i];
    if (i < _etsCount + _tempCount)
        return &_temp[i - _etsCount];
    return nullptr;
}

bool RouteRules::parseAddress(const char* text, bool& group, uint16_t& address, uint8_t& wild)
{
    if (text == nullptr)
        return false;
    if (text[0] == '*' && text[1] == '\0')
    {
        group = false;
        address = 0;
        wild = 3;
        return true;
    }

    unsigned part[3] = {0, 0, 0};
    uint8_t parts = 0;
    uint8_t stars = 0;
    char sep = 0;
    const char* p = text;
    for (;;)
    {
        if (parts == 3)
            return false;
        if (*p == '*')
        {
            p++;
            stars++;
        }
        else
        {
            if (stars != 0 || *p < '0' || *p > '9')
                return false; // a number after "*", or no number at all
            if (*p == '0' && p[1] >= '0' && p[1] <= '9')
                return false; // leading zero
            unsigned v = 0;
            for (uint8_t digits = 0; *p >= '0' && *p <= '9'; p++)
            {
                if (++digits > 3)
                    return false;
                v = v * 10 + (unsigned)(*p - '0');
            }
            part[parts] = v;
        }
        parts++;
        if (*p == '\0')
            break;
        if ((*p != '/' && *p != '.') || (sep != 0 && *p != sep))
            return false;
        sep = *p++;
    }
    if (parts != 3)
        return false;

    const bool g = (sep == '/');
    const unsigned max[3] = {g ? 31u : 15u, g ? 7u : 15u, 255u};
    for (uint8_t i = 0; i < 3; i++)
        if (part[i] > max[i])
            return false;

    group = g;
    address = (uint16_t)(g ? (part[0] << 11 | part[1] << 8 | part[2]) : (part[0] << 12 | part[1] << 8 | part[2]));
    wild = stars;
    return true;
}

void RouteRules::formatAddress(char* out, bool group, uint16_t address, uint8_t wild)
{
    const unsigned part[3] = {group ? (unsigned)(address >> 11) & 0x1F : (unsigned)(address >> 12) & 0x0F,
                              group ? (unsigned)(address >> 8) & 0x07 : (unsigned)(address >> 8) & 0x0F, (unsigned)address & 0xFF};
    if (wild > 3)
        wild = 3;
    size_t n = 0;
    for (uint8_t i = 0; i < 3; i++)
    {
        if (i != 0)
            out[n++] = group ? '/' : '.';
        if (i >= 3 - wild)
            out[n++] = '*';
        else
            n += (size_t)snprintf(out + n, kAddressText - n, "%u", part[i]);
    }
    out[n] = '\0';
}

const char* RouteRules::dirName(uint8_t dir) { return dir <= DirBoth ? kDirNames[dir] : ""; }

const char* RouteRules::svcName(uint8_t svc) { return svc < SvcCount ? kSvcNames[svc] : ""; }

static int indexOf(const char* const* names, uint8_t n, const char* text)
{
    for (uint8_t i = 0; i < n; i++)
        if (names[i][0] != '\0' && strcmp(names[i], text) == 0)
            return i;
    return -1;
}

RouteRules::RuleError RouteRules::parseRule(const char* act, const char* dir, const char* src, const char* dst, const char* svc, Rule& rule)
{
    Rule r;
    if (act == nullptr || (strcmp(act, "deny") != 0 && strcmp(act, "allow") != 0))
        return RuleAction;
    r.allow = act[0] == 'a';
    const int d = (dir == nullptr || *dir == '\0') ? (int)DirBoth : indexOf(kDirNames, 4, dir);
    if (d < 0)
        return RuleDir;
    r.dir = (uint8_t)d;
    bool srcGroup = false;
    if (!parseAddress(src == nullptr || *src == '\0' ? "*" : src, srcGroup, r.src, r.srcWild) || srcGroup)
        return RuleSource;
    r.dstAny = dst == nullptr || *dst == '\0' || (dst[0] == '*' && dst[1] == '\0');
    if (!r.dstAny && !parseAddress(dst, r.dstGroup, r.dst, r.dstWild))
        return RuleTarget;
    const int s = (svc == nullptr || *svc == '\0') ? (int)SvcAll : indexOf(kSvcNames, SvcCount, svc);
    if (s < 0)
        return RuleService;
    r.svc = (uint8_t)s;
    if (r.srcWild == 3 && (r.dstAny || r.dstWild == 3) && r.svc == SvcAll)
        return RuleAll;
    rule = r;
    return RuleOk;
}

#endif // KNX_IS_ROUTER
