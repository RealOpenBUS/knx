/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "knx_ip_tunneling_feature.h"

#ifdef USE_IP
KnxIpTunnelingFeature::KnxIpTunnelingFeature(uint8_t* data, uint16_t length)
    : KnxIpFrame(data, length), _ch(_data + LEN_KNXIP_HEADER)
{
}

KnxIpCH& KnxIpTunnelingFeature::connectionHeader()
{
    return _ch;
}

uint8_t KnxIpTunnelingFeature::featureId() const
{
    return _data[LEN_KNXIP_HEADER + LEN_CH];
}

const uint8_t* KnxIpTunnelingFeature::value() const
{
    return _data + LEN_TUNNEL_FEATURE_HEAD;
}

uint16_t KnxIpTunnelingFeature::valueLength() const
{
    return _dataLength > LEN_TUNNEL_FEATURE_HEAD ? _dataLength - LEN_TUNNEL_FEATURE_HEAD : 0;
}
#endif
