/**
 * @copyright   Copyright (c) 2019-2024, Ing-Dom, Thomas Kunze
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "service_families.h"
#if KNX_SERVICE_FAMILY_CORE >= 2
#include "knx_ip_frame.h"
#include "ip_host_protocol_address_information.h"
#ifdef USE_IP
#define REQUESTED_DIBS_MAX 9
class KnxIpSearchRequestExtended : public KnxIpFrame
{
  public:
    KnxIpSearchRequestExtended(uint8_t* data, uint16_t length);
    IpHostProtocolAddressInformation& hpai();
    bool requestedDIB(uint8_t code);
    /** @brief false for a request the device must not answer: bad HPAI length, a cut SRP, an unknown SRP with M set. */
    bool valid = true;
    bool srpByProgMode = false;
    bool srpByMacAddr = false;
    bool srpByService = false;
    bool srpRequestDIBs = false;
    uint8_t *srpMacAddr = nullptr;
    const uint8_t* srpBegin = nullptr; // first SRP; the SRPs end at the end of the datagram
    uint16_t srpLength = 0;
  private:
    IpHostProtocolAddressInformation _hpai;
    bool requestedDIBs[REQUESTED_DIBS_MAX] = {}; //for now only 1 to 8
};
#endif
#endif