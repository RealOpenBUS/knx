/**
 * @copyright   Copyright (c) 2019-2025, Ing-Dom, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "knx_ip_search_response_extended.h"
#include "service_families.h"
#if KNX_SERVICE_FAMILY_CORE >= 2
#ifdef USE_IP

KnxIpSearchResponseExtended::KnxIpSearchResponseExtended(IpParameterObject& parameters, DeviceObject& deviceObject, int dibLength)
    : KnxIpFrame(LEN_KNXIP_HEADER + LEN_IPHPAI + dibLength),
      _controlEndpoint(_data + LEN_KNXIP_HEADER)
{
    serviceTypeIdentifier(SearchResponseExt);

    _controlEndpoint.length(LEN_IPHPAI);
    _controlEndpoint.code(IPV4_UDP);
    _controlEndpoint.ipAddress(parameters.propertyValue<uint32_t>(PID_CURRENT_IP_ADDRESS));
    _controlEndpoint.ipPortNumber(KNXIP_MULTICAST_PORT);

    currentPos = LEN_KNXIP_HEADER + LEN_IPHPAI;
}

void KnxIpSearchResponseExtended::setDeviceInfo(IpParameterObject& parameters, DeviceObject& deviceObject)
{
    //setDeviceInfo");
    KnxIpDeviceInformationDIB _deviceInfo(_data + currentPos);
    _deviceInfo.length(LEN_DEVICE_INFORMATION_DIB);
    _deviceInfo.code(DEVICE_INFO);
#if MASK_VERSION == 0x57B0
    _deviceInfo.medium(0x20); //MediumType is IP (for IP-Only Devices)
#else
    _deviceInfo.medium(0x02); //MediumType is TP
#endif
    _deviceInfo.status(deviceObject.progMode());
    _deviceInfo.individualAddress(parameters.propertyValue<uint16_t>(PID_KNX_INDIVIDUAL_ADDRESS));
    _deviceInfo.projectInstallationIdentifier(parameters.propertyValue<uint16_t>(PID_PROJECT_INSTALLATION_ID));
    _deviceInfo.serialNumber(deviceObject.propertyData(PID_SERIAL_NUMBER));
#ifdef KNX_IS_ROUTER
    _deviceInfo.routingMulticastAddress(parameters.propertyValue<uint32_t>(PID_ROUTING_MULTICAST_ADDRESS));
#else
    _deviceInfo.routingMulticastAddress(0); // 03_08_02 Core §7.5.4.2: non-routing devices SHALL advertise 0.0.0.0
#endif

    uint8_t mac_address[LEN_MAC_ADDRESS] = {0};
    Property* prop = parameters.property(PID_MAC_ADDRESS);
    prop->read(mac_address);
    _deviceInfo.macAddress(mac_address);
    
    uint8_t friendlyName[LEN_FRIENDLY_NAME] = {0};
    prop = parameters.property(PID_FRIENDLY_NAME);
    prop->read(1, LEN_FRIENDLY_NAME, friendlyName);
    _deviceInfo.friendlyName(friendlyName);

    currentPos += LEN_DEVICE_INFORMATION_DIB;
}

void KnxIpSearchResponseExtended::setSupportedServices(bool remoteConf)
{
    //println("setSupportedServices");
    KnxIpSupportedServiceDIB _supportedServices(_data + currentPos);
    _supportedServices.length(lenSuppSvcDib(LEN_SUPP_SVC_DIB_EXT, remoteConf));
    _supportedServices.code(SUPP_SVC_FAMILIES);
    _supportedServices.serviceVersion(Core, KNX_SERVICE_FAMILY_CORE);
#ifdef KNX_TUNNELING
    _supportedServices.serviceVersion(DeviceManagement, KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT);
    _supportedServices.serviceVersion(Tunnelling, KNX_SERVICE_FAMILY_TUNNELING);
#endif
#if KNX_SERVICE_FAMILY_COUNT_ROUTING
    _supportedServices.serviceVersion(Routing, KNX_SERVICE_FAMILY_ROUTING);
#endif
#ifdef KNX_IP_SECURE
    _supportedServices.serviceVersion(Security, KNX_SERVICE_FAMILY_SECURITY);
#endif
    if (remoteConf)
        _supportedServices.serviceVersion(RemoteConfigDiag, KNX_SERVICE_FAMILY_REMOTE_CONF);
    currentPos += lenSuppSvcDib(LEN_SUPP_SVC_DIB_EXT, remoteConf);
}

#ifdef KNX_IP_SECURE
void KnxIpSearchResponseExtended::setSecuredServices(const uint8_t families[][2], uint8_t count)
{
    _data[currentPos] = (uint8_t)(2 + 2 * count);
    _data[currentPos + 1] = SECURED_SERVICE_FAMILIES;
    for (uint8_t i = 0; i < count; i++)
    {
        _data[currentPos + 2 + 2 * i] = families[i][0];
        _data[currentPos + 3 + 2 * i] = families[i][1];
    }
    currentPos += 2 + 2 * count;
}
#endif

void KnxIpSearchResponseExtended::setIpConfig(IpParameterObject& parameters)
{
    //println("setIpConfig");
    KnxIpConfigDIB _ipConfig(_data + currentPos);
    _ipConfig.length(LEN_IP_CONFIG_DIB);
    _ipConfig.code(IP_CONFIG);
    _ipConfig.address(parameters.propertyValue<uint32_t>(PID_IP_ADDRESS));
    _ipConfig.subnet(parameters.propertyValue<uint32_t>(PID_SUBNET_MASK));
    _ipConfig.gateway(parameters.propertyValue<uint32_t>(PID_DEFAULT_GATEWAY));
    _ipConfig.info1(parameters.propertyValue<uint8_t>(PID_IP_CAPABILITIES));
    _ipConfig.info2(parameters.propertyValue<uint8_t>(PID_IP_ASSIGNMENT_METHOD));

    currentPos += LEN_IP_CONFIG_DIB;
}

void KnxIpSearchResponseExtended::setIpCurrentConfig(IpParameterObject& parameters)
{
    //println("setIpCurrentConfig");
    KnxIpConfigDIB _ipCurConfig(_data + currentPos, true);
    _ipCurConfig.length(LEN_IP_CURRENT_CONFIG_DIB);
    _ipCurConfig.code(IP_CUR_CONFIG);
    _ipCurConfig.address(parameters.propertyValue<uint32_t>(PID_CURRENT_IP_ADDRESS));
    _ipCurConfig.subnet(parameters.propertyValue<uint32_t>(PID_CURRENT_SUBNET_MASK));
    _ipCurConfig.gateway(parameters.propertyValue<uint32_t>(PID_CURRENT_DEFAULT_GATEWAY));
    _ipCurConfig.dhcp(0);
    _ipCurConfig.info1(parameters.propertyValue<uint8_t>(PID_CURRENT_IP_ASSIGNMENT_METHOD));
    _ipCurConfig.info2(0x00); //Reserved

    currentPos += LEN_IP_CURRENT_CONFIG_DIB;
}

void KnxIpSearchResponseExtended::setKnxAddresses(IpParameterObject& parameters, DeviceObject& deviceObject)
{
    //println("setKnxAddresses");
    KnxIpKnxAddressesDIB _knxAddresses(_data + currentPos);
    _knxAddresses.length(4); //minimum
    _knxAddresses.code(KNX_ADDRESSES);
    _knxAddresses.individualAddress(deviceObject.individualAddress());

    uint16_t length = 0;
    parameters.readPropertyLength(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, length);

    const uint8_t *addresses = parameters.propertyData(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES);

    for(int i = 0; i < length; i++)
    {
        uint16_t additional = 0;
        popWord(additional, addresses + i*2);
        _knxAddresses.additional(additional);
    }

    currentPos += _knxAddresses.length();
}

#ifdef KNX_TUNNELING
void KnxIpSearchResponseExtended::setTunnelingInfo(const uint16_t ia[], const uint16_t status[], uint8_t n, uint16_t busApduLength)
{
    KnxIpTunnelingInfoDIB _tunnelInfo(_data + currentPos);
    _tunnelInfo.length(4); //minlength
    _tunnelInfo.code(TUNNELING_INFO);
    // 03_08_02 7.5.4.8 p.29: shall equal PID_MAX_INTERFACE_APDU_LENGTH.
    _tunnelInfo.apduLength(busApduLength);

    // slots from IpTunnelServer::tunnellingSlots(), the source the diagnostics read as well
    for (uint8_t k = 0; k < n; k++)
        _tunnelInfo.tunnelingSlot(ia[k], status[k]);

    currentPos += _tunnelInfo.length();
}
#endif

void KnxIpSearchResponseExtended::setExtendedDeviceInfo(uint16_t localApduLength, uint8_t mediumStatus)
{
    //println("setExtendedDeviceInfo");
    KnxIpExtendedDeviceInformationDIB _extended(_data + currentPos);
    _extended.length(LEN_EXTENDED_DEVICE_INFORMATION_DIB);
    _extended.code(EXTENDED_DEVICE_INFO);
    _extended.status(mediumStatus); // p.31: identical to PID_MEDIUM_STATUS, the TP1 connection state
    // 03_08_02 7.5.4.9 p.31: shall be identical to PID_MAX_LOCAL_APDU_LENGTH.
    _extended.localMaxApdu(localApduLength);
    _extended.deviceDescriptor(MASK_VERSION);

    currentPos += LEN_EXTENDED_DEVICE_INFORMATION_DIB;
}

IpHostProtocolAddressInformation& KnxIpSearchResponseExtended::controlEndpoint()
{
    return _controlEndpoint;
}


uint8_t *KnxIpSearchResponseExtended::DIBs()
{
    return _data + LEN_KNXIP_HEADER + LEN_IPHPAI;
}
#endif
#endif