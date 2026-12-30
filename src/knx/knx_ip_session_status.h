/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "knx_ip_frame.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)

/** @brief Status codes of SESSION_STATUS (03_08_09 2.2.3.9.2 p.35). */
enum KnxIpSessionStatusCode : uint8_t
{
    StatusAuthenticationSuccess = 0x00,
    StatusAuthenticationFailed = 0x01,
    StatusUnauthenticated = 0x02,
    StatusTimeout = 0x03,
    StatusKeepalive = 0x04,
    StatusClose = 0x05
};

/** @brief SESSION_STATUS (03_08_09 2.2.3.9, Figure 21 p.35): status, reserved. */
class KnxIpSessionStatus : public KnxIpFrame
{
  public:
    static const uint16_t Length = 8;
    KnxIpSessionStatus(uint8_t* data, uint16_t length);
    KnxIpSessionStatus();
    uint8_t status();
    void status(uint8_t status);
};
#endif
