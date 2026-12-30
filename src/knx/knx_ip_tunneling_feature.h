/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "knx_ip_frame.h"
#include "knx_ip_ch.h"
#ifdef USE_IP

/** @brief Octets in front of the feature value: header, connection header, feature id, reserved or return code (03_08_04 5.4.8-5.4.11 p.32-33). */
#define LEN_TUNNEL_FEATURE_HEAD (LEN_KNXIP_HEADER + LEN_CH + 2)

/**
 * @brief View on a received TUNNELLING_FEATURE_GET or _SET (03_08_04 5.4.8/5.4.10 p.32-33).
 * The caller checked length >= LEN_TUNNEL_FEATURE_HEAD; length is the datagram length.
 */
class KnxIpTunnelingFeature : public KnxIpFrame
{
  public:
    KnxIpTunnelingFeature(uint8_t* data, uint16_t length);
    KnxIpCH& connectionHeader();
    uint8_t featureId() const;
    const uint8_t* value() const;
    /** @brief Octets after the reserved octet; 0 for a GET. */
    uint16_t valueLength() const;

  private:
    KnxIpCH _ch;
};
#endif
