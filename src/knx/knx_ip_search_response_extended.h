/**
 * @copyright   Copyright (c) 2019-2024, Ing-Dom, Thomas Kunze
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "service_families.h"
#if KNX_SERVICE_FAMILY_CORE >= 2

#include "knx_ip_frame.h"
#include "cemi_frame.h"   // MAX_APDU_OCTET_COUNT, used as the default below
#include "ip_host_protocol_address_information.h"
#include "knx_ip_device_information_dib.h"
#include "knx_ip_extended_device_information_dib.h"
#include "knx_ip_supported_service_dib.h"
#include "knx_ip_config_dib.h"
#include "knx_ip_knx_addresses_dib.h"
#include "knx_ip_tunneling_info_dib.h"
#include "ip_parameter_object.h"
#include "knx_ip_tunnel_connection.h"
#ifdef USE_IP

class KnxIpSearchResponseExtended : public KnxIpFrame
{
  public:
    KnxIpSearchResponseExtended(IpParameterObject& parameters, DeviceObject& deviceObj, int dibLength);
    IpHostProtocolAddressInformation& controlEndpoint();
    void setDeviceInfo(IpParameterObject& parameters, DeviceObject& deviceObject);
    /** @param remoteConf lists Remote Diagnosis and Configuration among the service families. */
    void setSupportedServices(bool remoteConf = false);
    void setIpConfig(IpParameterObject& parameters);
    void setIpCurrentConfig(IpParameterObject& parameters);
    void setKnxAddresses(IpParameterObject& parameters, DeviceObject& deviceObject);
    //setManuData
    #ifdef KNX_TUNNELING
    /** @brief Tunnelling Information DIB (03_08_02 7.5.4.8 p.28-30) from IpTunnelServer::tunnellingSlots(). */
    void setTunnelingInfo(const uint16_t ia[], const uint16_t status[], uint8_t n, uint16_t busApduLength = MAX_APDU_OCTET_COUNT);
#endif
    /** @brief Extended Device Information DIB (03_08_02 7.5.4.9 p.30-31); mediumStatus as PID_MEDIUM_STATUS, bit 0 = TP1 not usable. */
    void setExtendedDeviceInfo(uint16_t localApduLength, uint8_t mediumStatus);
#ifdef KNX_IP_SECURE
    /** @brief Secured Service Families DIB 06h (03_08_09 2.6.2.2 Figure 33 p.54): (family, required version) pairs. */
    void setSecuredServices(const uint8_t families[][2], uint8_t count);
#endif
    uint8_t *DIBs();
  private:
    IpHostProtocolAddressInformation _controlEndpoint;
    int currentPos = 0;
};

#endif
#endif