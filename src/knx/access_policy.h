/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "config.h"

#ifdef KNX_ACCESS_POLICY

#include <stdint.h>
#include "knx_types.h"

/**
 * @brief Access Policy of a service or a property (03_04_01 6.2.6 p.41-44, AN193): one 10-bit mask with Security Mode
 *        off and one with Security Mode on. Each mask holds a (W,R) pair per client, from bit 9 down: plain
 *        (Unlisted), Role A+C, Role A, Tool Key A+C, Tool Key A (notation of 03_04_01 Table 3 p.33).
 */
struct AccessPolicy
{
    uint16_t off;
    uint16_t on;
};

namespace Policy
{
    constexpr AccessPolicy Open{0x3FF, 0x3FF};
    constexpr AccessPolicy Default{0x3FF, 0x0CC};   // most properties and all memory areas (AN193 2.2.4.6)
    constexpr AccessPolicy ToolOnSec{0x3FF, 0x00C}; // with Security Mode on: Tool Key A+C only
    constexpr AccessPolicy ToolOnly{0x00C, 0x00C};  // always Tool Key A+C only
    constexpr AccessPolicy ToolWrite{0x008, 0x008}; // written with Tool Key A+C only, never read
    constexpr AccessPolicy SecCtrl{0x15F, 0x04C};   // read by all with Security Mode off, written by the Tool only
    constexpr AccessPolicy OperationMode{0x3FF, 0x00C}; // AN193 v04 p.11 and the EITT template; 03_05_01 4.4.1 p.86 says 15F
    constexpr AccessPolicy Info{0x3FF, 0x1FF};      // read by all also with Security Mode on
    constexpr AccessPolicy Log{0x1FF, 0x0CC};
    constexpr AccessPolicy Never{0x3FF, 0x000};     // with Security Mode on: nobody
} // namespace Policy

enum class AccessType : uint8_t
{
    Read,
    Write
};

/**
 * @brief Whether the client of a service may read or write under this policy. The client follows from the
 *        SecurityControl of the received service: no data security = plain, toolAccess = Tool Key, else Role when
 *        the sender has at least one of R0..R15 and plain when it has none; R0..R15 share one column (03_04_01 6.2.6.4 p.44).
 */
bool isPermitted(const AccessPolicy& policy, bool securityModeEnabled, const SecurityControl& secCtrl, AccessType type);

/** @brief Access Policy of A_Restart per restart type and erase code (03_04_01 Table 8 p.43); the erase code as received. */
AccessPolicy restartPolicy(RestartType restartType, uint8_t eraseCode);

#endif
