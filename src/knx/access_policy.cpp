/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "access_policy.h"

#ifdef KNX_ACCESS_POLICY

bool isPermitted(const AccessPolicy& policy, bool securityModeEnabled, const SecurityControl& secCtrl, AccessType type)
{
    const uint16_t mask = securityModeEnabled ? policy.on : policy.off;

    uint8_t column;
    if (secCtrl.dataSecurity == DataSecurity::None)
        column = 0; // plain, Unlisted
    else if (secCtrl.toolAccess)
        column = (secCtrl.dataSecurity == DataSecurity::AuthConf) ? 3 : 4;
    else if (secCtrl.roles == 0)
        column = 0; // secured without a Role: the plain column, no more and no less (03_04_01 6.2.6.1 p.41, 6.2.6.3.7 p.44)
    else
        column = (secCtrl.dataSecurity == DataSecurity::AuthConf) ? 1 : 2;

    const uint8_t bit = (uint8_t)((type == AccessType::Write ? 9 : 8) - 2 * column);
    return ((mask >> bit) & 0x01) == 0x01;
}

AccessPolicy restartPolicy(RestartType restartType, uint8_t eraseCode)
{
    if (restartType == RestartType::BasicRestart)
        return Policy::Default;

    switch (eraseCode)
    {
        case EraseCode::ConfirmedRestart:
            return Policy::Default;
        case EraseCode::ResetIA:
            return Policy::Never;
        case EraseCode::FactoryReset:
        case EraseCode::ResetAP: // not in Table 8; as the other resets of configuration data
        case EraseCode::ResetParam:
        case EraseCode::ResetLinks:
        case EraseCode::FactoryResetWithoutIA:
        case 0x08:
            return Policy::ToolOnSec;
        default:
            // Table 8 gives a reserved erase code no policy: it is refused with 02h after this check (TSSJ 3.7.2.9 p.83)
            return Policy::Open;
    }
}

#endif
