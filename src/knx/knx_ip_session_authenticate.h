#pragma once

#include "knx_ip_frame.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)

/** @brief SESSION_AUTHENTICATE (03_08_09 2.2.3.8, Figure 18 p.32): reserved 00h, User ID, 16-octet MAC. */
class KnxIpSessionAuthenticate : public KnxIpFrame
{
  public:
    static const uint16_t Length = 24; // 2.2.3.8.5 p.34
    KnxIpSessionAuthenticate(uint8_t* data, uint16_t length);
    uint8_t reserved();
    uint8_t userId();
    const uint8_t* mac(); // 16 octets
};
#endif
