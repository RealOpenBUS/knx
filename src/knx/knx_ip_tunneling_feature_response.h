/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "knx_ip_tunneling_feature.h"
#ifdef USE_IP

/**
 * @brief TUNNELLING_FEATURE_RESPONSE (0423h, 03_08_04 5.4.9 p.32): feature id, return code, value.
 * The channel id and the sequence counter are set by the sender.
 */
class KnxIpTunnelingFeatureResponse : public KnxIpFrame
{
  public:
    explicit KnxIpTunnelingFeatureResponse(uint8_t valueLen);
    KnxIpCH& connectionHeader();
    void featureId(uint8_t id);
    void returnCode(uint8_t code);
    uint8_t* value();

  private:
    KnxIpCH _ch;
};
#endif
