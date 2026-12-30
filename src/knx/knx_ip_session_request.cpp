/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_session_request.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)

KnxIpSessionRequest::KnxIpSessionRequest(uint8_t* data, uint16_t length)
    : KnxIpFrame(data, length), _hpaiCtrl(data + LEN_KNXIP_HEADER)
{
}

IpHostProtocolAddressInformation& KnxIpSessionRequest::hpaiCtrl()
{
    return _hpaiCtrl;
}

const uint8_t* KnxIpSessionRequest::clientPublicValue()
{
    return _data + LEN_KNXIP_HEADER + LEN_IPHPAI;
}
#endif
