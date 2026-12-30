/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_session_status.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)

KnxIpSessionStatus::KnxIpSessionStatus(uint8_t* data, uint16_t length) : KnxIpFrame(data, length)
{
}

KnxIpSessionStatus::KnxIpSessionStatus() : KnxIpFrame(Length)
{
    serviceTypeIdentifier(SessionStatus);
    _data[LEN_KNXIP_HEADER + 1] = 0x00; // reserved
}

uint8_t KnxIpSessionStatus::status()
{
    return _data[LEN_KNXIP_HEADER];
}

void KnxIpSessionStatus::status(uint8_t status)
{
    _data[LEN_KNXIP_HEADER] = status;
}
#endif
