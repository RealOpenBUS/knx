/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_tunneling_feature_info.h"

#ifdef USE_IP
KnxIpTunnelingFeatureInfo::KnxIpTunnelingFeatureInfo(uint8_t valueLen)
    : KnxIpFrame(LEN_TUNNEL_FEATURE_HEAD + valueLen)
{
    serviceTypeIdentifier(TunnelingFeatureInfo);
    _data[LEN_KNXIP_HEADER] = LEN_CH; // channel id, sequence counter and reserved octets stay 0 until sent
}

void KnxIpTunnelingFeatureInfo::featureId(uint8_t id)
{
    _data[LEN_KNXIP_HEADER + LEN_CH] = id;
}

uint8_t* KnxIpTunnelingFeatureInfo::value()
{
    return _data + LEN_TUNNEL_FEATURE_HEAD;
}
#endif
