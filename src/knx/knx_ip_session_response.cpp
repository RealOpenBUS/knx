/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_session_response.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)
#include "bits.h"

KnxIpSessionResponse::KnxIpSessionResponse() : KnxIpFrame(Length)
{
    serviceTypeIdentifier(SessionResponse);
}

uint16_t KnxIpSessionResponse::sessionId()
{
    return getWord(_data + LEN_KNXIP_HEADER);
}

void KnxIpSessionResponse::sessionId(uint16_t id)
{
    pushWord(id, _data + LEN_KNXIP_HEADER);
}

uint8_t* KnxIpSessionResponse::serverPublicValue()
{
    return _data + LEN_KNXIP_HEADER + 2;
}

uint8_t* KnxIpSessionResponse::mac()
{
    return _data + LEN_KNXIP_HEADER + 2 + 32;
}
#endif
