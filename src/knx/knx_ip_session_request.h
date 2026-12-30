/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "knx_ip_frame.h"
#include "ip_host_protocol_address_information.h"
#if defined(USE_IP) && defined(KNX_IP_SECURE)

/** @brief SESSION_REQUEST (03_08_09 2.2.3.6, Figure 14 p.29): HPAI of the control endpoint, client ECDH value X. */
class KnxIpSessionRequest : public KnxIpFrame
{
  public:
    static const uint16_t Length = 46; // 2.2.3.6.4 p.30: fixed, with the 8-octet HPAI
    KnxIpSessionRequest(uint8_t* data, uint16_t length);
    IpHostProtocolAddressInformation& hpaiCtrl();
    const uint8_t* clientPublicValue(); // 32 octets
  private:
    IpHostProtocolAddressInformation _hpaiCtrl;
};
#endif
