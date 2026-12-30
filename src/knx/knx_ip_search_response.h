/**
 * @copyright   Copyright (c) 2019-2024, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "knx_ip_frame.h"
#include "ip_host_protocol_address_information.h"
#include "knx_ip_device_information_dib.h"
#include "knx_ip_supported_service_dib.h"
#include "ip_parameter_object.h"
#include "service_families.h"
#ifdef USE_IP

class KnxIpSearchResponse : public KnxIpFrame
{
  public:
    /** @param remoteConf lists Remote Diagnosis and Configuration among the service families. */
    KnxIpSearchResponse(IpParameterObject& parameters, DeviceObject& deviceObj, bool remoteConf = false);
    IpHostProtocolAddressInformation& controlEndpoint();
    KnxIpDeviceInformationDIB& deviceInfo();
    KnxIpSupportedServiceDIB& supportedServices();
  private:
    IpHostProtocolAddressInformation _controlEndpoint;
    KnxIpDeviceInformationDIB _deviceInfo;
    KnxIpSupportedServiceDIB _supportedServices;
};

#endif