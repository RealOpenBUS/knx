/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_session_authenticate.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)

KnxIpSessionAuthenticate::KnxIpSessionAuthenticate(uint8_t* data, uint16_t length) : KnxIpFrame(data, length)
{
}

uint8_t KnxIpSessionAuthenticate::reserved()
{
    return _data[LEN_KNXIP_HEADER];
}

uint8_t KnxIpSessionAuthenticate::userId()
{
    return _data[LEN_KNXIP_HEADER + 1];
}

const uint8_t* KnxIpSessionAuthenticate::mac()
{
    return _data + LEN_KNXIP_HEADER + 2;
}
#endif
