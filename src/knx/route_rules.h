/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

// Extra routing rules of the IP router, checked before the filter table: the rules of the ETS project in
// PID_CUSTOM_ROUTE_RULES first, then the temporary rules set from the web page or the console. The first
// matching rule decides. Only a router (KNX_IS_ROUTER) has them; elsewhere this header defines nothing.

#include "config.h"
#ifdef KNX_IS_ROUTER

    #include <stddef.h>
    #include <stdint.h>

class InterfaceObject;
class NPDU;

class RouteRules
{
  public:
    static constexpr uint8_t kEtsRules = 16;   // elements of PID_CUSTOM_ROUTE_RULES
    static constexpr uint8_t kTempRules = 8;   // temporary rules, RAM only
    static constexpr uint8_t kRuleSize = 6;    // octets of one element
    static constexpr uint16_t kFirstTempId = kEtsRules + 1;
    static constexpr uint16_t kLastTempId = 255; // ids stay one octet, as the route trace stores them
    static constexpr uint32_t kPollMs = 1000;  // PID_CUSTOM_ROUTE_RULES is compared with the rules in use this often
    static constexpr size_t kAddressText = 10; // "31/7/255" or "15.15.255" plus the terminator
    static constexpr uint32_t kLongestSeconds = 2000000; // millis() deadlines stay below 2^31 ms

    /** @brief Direction bits: 0 marks an unused element. */
    enum Dir : uint8_t
    {
        DirUnused = 0,
        DirToTp = 1, // IP -> line
        DirToIp = 2, // line -> IP
        DirBoth = 3
    };

    /** @brief Service class of a telegram; SvcAll in a rule matches every class. */
    enum Svc : uint8_t
    {
        SvcAll = 0,
        SvcWrite = 1,    // A_GroupValue_Write
        SvcRead = 2,     // A_GroupValue_Read
        SvcResponse = 3, // A_GroupValue_Response
        SvcMgmt = 4,     // every other telegram: individual, broadcast, other group services, no APCI
        SvcCount = 5
    };

    enum Verdict : uint8_t
    {
        NoMatch = 0,
        Deny = 1,
        Allow = 2
    };

    /** @brief Why a temporary rule was refused. */
    enum RuleError : uint8_t
    {
        RuleOk = 0,
        RuleAction,   // action not deny/allow
        RuleDir,      // direction not ip/tp/both
        RuleSource,   // source not an individual address pattern
        RuleTarget,   // destination not a pattern
        RuleService,  // service not all/w/r/resp/mgmt
        RuleAll,      // source and destination both "*", every service
        RuleDuration, // no duration or above tempMaxSeconds()
        RuleFull,     // all kTempRules in use
        RuleUnknown   // no temporary rule with this id
    };

    /**
     * @brief One rule. Element of PID_CUSTOM_ROUTE_RULES, 6 octets:
     * octet 0: bit 7 allow, bits 6-5 direction, bits 4-2 service, bit 1 destination is a group address, bit 0 any
     * destination (group, individual, broadcast; the other destination fields are then ignored);
     * octet 1: bits 7-6 trailing source parts that are "*", bits 5-4 the same for the destination;
     * octets 2-3 source individual address, octets 4-5 destination address, high octet first. Reserved bits are 0.
     * A broadcast (group address 0) is not part of a group range: besides "any" only 0/0/0 itself matches it.
     */
    struct Rule
    {
        uint16_t id = 0;        // 1..16 element of PID_CUSTOM_ROUTE_RULES, from kFirstTempId a temporary rule
        uint16_t src = 0;       // source pattern, parts under "*" are 0
        uint16_t srcMask = 0;
        uint16_t dst = 0;       // destination pattern, parts under "*" are 0
        uint16_t dstMask = 0;
        uint8_t dir = DirUnused;
        uint8_t svc = SvcAll;
        uint8_t srcWild = 0;    // 0..3 trailing parts "*"
        uint8_t dstWild = 0;
        bool allow = false;
        bool dstGroup = false;
        bool dstAny = false;    // every destination: "*" on the page and the console
        uint32_t hits = 0;
        uint32_t expiresAt = 0; // millis() the rule ends; temporary rules only
    };

    /** @brief Reads the ETS rules from PID_CUSTOM_ROUTE_RULES of this object. */
    void source(InterfaceObject& ipParameters) { _source = &ipParameters; }

    /** @brief true while at least one rule is in use; the routing path asks nothing else while there is none. */
    bool active() const { return (_etsCount | _tempCount) != 0; }

    /**
     * @brief First matching rule for a telegram that would be routed.
     * @param toIp the telegram would go to IP (false: to the line). @param npdu read only when a rule names a service.
     * @param ruleId id of the matching rule, untouched on NoMatch.
     */
    Verdict check(bool toIp, bool group, uint16_t src, uint16_t dst, NPDU& npdu, uint16_t& ruleId);

    /** @brief Ends expired temporary rules and takes a changed PID_CUSTOM_ROUTE_RULES; main loop, never blocks. */
    void loop(uint32_t now);

    /** @brief Takes PID_CUSTOM_ROUTE_RULES now; the hit counts of the ETS rules start again when it changed. */
    void reload();

    /**
     * @brief Adds a temporary rule after the others; id receives its number (kFirstTempId..kLastTempId, then again from
     *        kFirstTempId, skipping ids in use), 0 when refused.
     * @return RuleOk, or why it was refused: invalid fields, source and destination both "*" with every service, seconds 0 or above
     *         tempMaxSeconds(), all kTempRules in use.
     */
    RuleError addTemporary(const Rule& rule, uint32_t seconds, uint32_t now, uint16_t& id);

    /** @brief Ends a temporary rule; false for an ETS rule or an unknown id. */
    bool removeTemporary(uint16_t id);

    /** @brief Longest duration of a temporary rule, at most kLongestSeconds. */
    uint32_t tempMaxSeconds() const { return _tempMaxSeconds; }
    void tempMaxSeconds(uint32_t seconds) { _tempMaxSeconds = seconds < kLongestSeconds ? seconds : kLongestSeconds; }

    /** @brief Rules in use, ETS rules first, in the order they are checked. */
    uint8_t count() const { return (uint8_t)(_etsCount + _tempCount); }
    uint8_t etsCount() const { return _etsCount; }
    /** @brief i-th rule in check order, null when out of range. */
    const Rule* at(uint8_t i) const;

    /** @brief Decodes one element; false for an unused or invalid one and for source and destination both "*" with every service. */
    static bool decode(const uint8_t* raw, Rule& rule);
    /** @brief Encodes the fields of a rule into one element. */
    static void encode(const Rule& rule, uint8_t* raw);
    /** @brief Mask of the parts that are compared: wild 0..3 trailing parts are "*". */
    static uint16_t mask(bool group, uint8_t wild);

    /**
     * @brief Parses "x/y/z" (group, 31/7/255) or "x.y.z" (individual, 15.15.255); each part a number without
     *        leading zero or "*", "*" only from some part to the end. A lone "*" is the individual "*.*.*".
     */
    static bool parseAddress(const char* text, bool& group, uint16_t& address, uint8_t& wild);
    /** @brief Text of a pattern as parseAddress() reads it; out holds kAddressText octets. */
    static void formatAddress(char* out, bool group, uint16_t address, uint8_t wild);

    /**
     * @brief Fields of a rule from text, as the web page and the console send them: act deny|allow, dir ip|tp|both,
     *        src and dst patterns, svc all|w|r|resp|mgmt. A null or empty dir, src, dst or svc is both, "*", any, all;
     *        dst "*" is any destination, "x/y/z" and "x.y.z" patterns keep their address type.
     */
    static RuleError parseRule(const char* act, const char* dir, const char* src, const char* dst, const char* svc, Rule& rule);
    /** @brief Text of a direction ("tp", "ip", "both") and of a service class ("all" .. "mgmt"); "" when invalid. */
    static const char* dirName(uint8_t dir);
    static const char* svcName(uint8_t svc);

    /** @brief Service class of a telegram; the APCI is read only from a group data telegram that carries one. */
    static uint8_t serviceOf(NPDU& npdu);

  private:
    static bool valid(const Rule& rule);
    static void prepare(Rule& rule);

    InterfaceObject* _source = nullptr;
    Rule _ets[kEtsRules];
    Rule _temp[kTempRules];
    uint8_t _raw[kEtsRules * kRuleSize] = {}; // PID_CUSTOM_ROUTE_RULES as last taken
    uint16_t _rawCount = 0;
    uint8_t _etsCount = 0;
    uint8_t _tempCount = 0;
    uint16_t _nextTempId = kFirstTempId;
    uint32_t _tempMaxSeconds = 7200;
    uint32_t _lastPoll = 0;
    bool _polled = false;
};

#endif // KNX_IS_ROUTER
