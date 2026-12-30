/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "knx_ip_tunneling_feature.h"
#ifdef USE_IP

/**
 * @brief TUNNELLING_FEATURE_INFO (0425h, 03_08_04 5.4.11 p.33): feature id, reserved, value.
 * The channel id and the sequence counter are set by the sender.
 */
class KnxIpTunnelingFeatureInfo : public KnxIpFrame
{
  public:
    explicit KnxIpTunnelingFeatureInfo(uint8_t valueLen);
    void featureId(uint8_t id);
    uint8_t* value();
};
#endif
