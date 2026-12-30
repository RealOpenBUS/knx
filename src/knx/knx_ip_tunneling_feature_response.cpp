/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_tunneling_feature_response.h"

#ifdef USE_IP
KnxIpTunnelingFeatureResponse::KnxIpTunnelingFeatureResponse(uint8_t valueLen)
    : KnxIpFrame(LEN_TUNNEL_FEATURE_HEAD + valueLen), _ch(_data + LEN_KNXIP_HEADER)
{
    serviceTypeIdentifier(TunnelingFeatureResponse);
    _ch.length(LEN_CH);
}

KnxIpCH& KnxIpTunnelingFeatureResponse::connectionHeader()
{
    return _ch;
}

void KnxIpTunnelingFeatureResponse::featureId(uint8_t id)
{
    _data[LEN_KNXIP_HEADER + LEN_CH] = id;
}

void KnxIpTunnelingFeatureResponse::returnCode(uint8_t code)
{
    _data[LEN_KNXIP_HEADER + LEN_CH + 1] = code;
}

uint8_t* KnxIpTunnelingFeatureResponse::value()
{
    return _data + LEN_TUNNEL_FEATURE_HEAD;
}
#endif
