/**
 * @copyright   Copyright (c) 2024, Ing-Dom
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "knx_ip_search_request_extended.h"
#include "bits.h"
#include "service_families.h"
#if KNX_SERVICE_FAMILY_CORE >= 2
#ifdef USE_IP
KnxIpSearchRequestExtended::KnxIpSearchRequestExtended(uint8_t* data, uint16_t length)
    : KnxIpFrame(data, length), _hpai(data + LEN_KNXIP_HEADER)
{
    // 03_08_02 8.6.2 p.48: the HPAI structure length is 8; TSSK 2.6.10 expects any other value to be ignored
    if (data[LEN_KNXIP_HEADER] != LEN_IPHPAI)
    {
        valid = false;
        return;
    }

    if(length == LEN_KNXIP_HEADER + LEN_IPHPAI) return; //we dont have SRPs

    int currentPos = LEN_KNXIP_HEADER + LEN_IPHPAI;
    srpBegin = data + currentPos;
    srpLength = length - currentPos;
    while(currentPos < length)
    {
        // Guard the SRP block (03_08_02 Core §7.6.3.3): the structure-length octet must be >= 2 and the whole
        // block must fit the datagram -- a 0 length would loop forever (remote loop()-DoS) and an over-long one
        // reads past the frame. Also mask the mandatory (M) bit 7 of the type so conformant M-SRPs still match.
        // a cut or empty SRP makes the whole request erroneous (TSSK 2.6.10): not answered
        if (data[currentPos] < 2 || currentPos + data[currentPos] > length)
        {
            valid = false;
            break;
        }
        switch(data[currentPos + 1] & 0x7F)
        {
            case 0x01:
                srpByProgMode = true;
                break;

            case 0x02:
                // 03_08_02 7.6.3.3.4 Figure 29 p.35: 8 octets; a shorter one would read the MAC past the datagram,
                // so it stays without an address and the request is not answered
                srpByMacAddr = true;
                srpMacAddr = (data[currentPos] == 8) ? data + currentPos + 2 : nullptr;
                break;

            case 0x03:
                // 03_08_02 7.6.3.3.1 p.34: every SRP decides on its own; the handler walks srpBegin for each one
                srpByService = true;
                break;

            case 0x04:
                srpRequestDIBs = true;
                for(int i = 0; i < data[currentPos]-2; i++)
                {
                    if(data[currentPos+i+2] == 0) continue;
                    // >= : valid indices are 0..MAX-1; an unknown DIB code is skipped without a log line, since the
                    // octets come from the network and one print per element grew the log buffer without bound
                    if(data[currentPos+i+2] >= REQUESTED_DIBS_MAX)
                        continue;
                    requestedDIBs[data[currentPos+i+2]] = true;
                }
                break;

            default:
                // 03_08_02 7.6.3.3.1 p.34 and Table 6: an unsupported SRP with the M bit set means no response,
                // without it the SRP is ignored
                if (data[currentPos + 1] & 0x80)
                    valid = false;
                break;
        }
        currentPos += data[currentPos];
    };
}

IpHostProtocolAddressInformation& KnxIpSearchRequestExtended::hpai()
{
    return _hpai;
}

bool KnxIpSearchRequestExtended::requestedDIB(uint8_t code)
{
    if(code >= REQUESTED_DIBS_MAX) return false; // >= : valid indices are 0..MAX-1 (matches the write-path guard)
    return requestedDIBs[code];
}
#endif
#endif