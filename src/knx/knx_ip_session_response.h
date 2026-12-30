/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "knx_ip_frame.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)

/** @brief SESSION_RESPONSE (03_08_09 2.2.3.7, Figure 15 p.30): session ID, server ECDH value Y, 16-octet MAC. */
class KnxIpSessionResponse : public KnxIpFrame
{
  public:
    static const uint16_t Length = 56; // 2.2.3.7.5 p.32
    KnxIpSessionResponse();
    uint16_t sessionId();
    void sessionId(uint16_t id);
    uint8_t* serverPublicValue(); // 32 octets
    uint8_t* mac();               // 16 octets
};
#endif
