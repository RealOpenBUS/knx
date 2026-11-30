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

void KnxIpSearchResponseExtended::setSupportedServices()
{
    //println("setSupportedServices");
    KnxIpSupportedServiceDIB _supportedServices(_data + currentPos);
    _supportedServices.length(LEN_SUPP_SVC_DIB_EXT);
    _supportedServices.code(SUPP_SVC_FAMILIES);
    _supportedServices.serviceVersion(Core, KNX_SERVICE_FAMILY_CORE);
#ifdef KNX_TUNNELING
    _supportedServices.serviceVersion(DeviceManagement, KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT);
    _supportedServices.serviceVersion(Tunnelling, KNX_SERVICE_FAMILY_TUNNELING);
#endif
#if KNX_SERVICE_FAMILY_COUNT_ROUTING
    _supportedServices.serviceVersion(Routing, KNX_SERVICE_FAMILY_ROUTING);
#endif
    currentPos += LEN_SUPP_SVC_DIB_EXT;
}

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
void KnxIpSearchResponseExtended::setTunnelingInfo(IpParameterObject& parameters, DeviceObject& deviceObject, const KnxIpTunnelConnection tunnels[], uint16_t busApduLength)
{
    KnxIpTunnelingInfoDIB _tunnelInfo(_data + currentPos);
    _tunnelInfo.length(4); //minlength
    _tunnelInfo.code(TUNNELING_INFO);
    // 03_08_02 7.5.4.8 p.29: shall equal PID_MAX_INTERFACE_APDU_LENGTH.
    _tunnelInfo.apduLength(busApduLength);

    // the same addresses PID 79 lists and the connect path hands out
    uint16_t slots[KNX_TUNNELING];
    const uint8_t n = parameters.tunnellingAddresses(slots, nullptr);
    bool claimed[KNX_TUNNELING] = {};

    for (uint8_t k = 0; k < n; k++)
    {
        // Figure 22 p.29: bit 0 Free, bit 1 Authorised (1 outside a secure session, p.30), bit 2 Usable, 15..3 = 1.
        // An open tunnel holds the first slot with its address (Free = 0, Usable = 1); another slot with that
        // address stays free but is not usable, the one binding criterion for Usable = 0. A held slot reports the
        // IA currently assigned to it (p.29), which feature 06h may have moved off the table.
        bool held = false;
        bool inUse = false;
        uint16_t address = slots[k];

        for (uint8_t t = 0; t < KNX_TUNNELING; t++)
        {
#if KNX_SERVICE_FAMILY_TUNNELING >= 2
            const uint16_t slotIa = tunnels[t].SlotIa;
#else
            const uint16_t slotIa = tunnels[t].IndividualAddress;
#endif
            if (tunnels[t].ChannelId == 0)
                continue;

            // Usable follows the live IA, as the connect path checks it; the held slot follows the connect
            if (tunnels[t].IndividualAddress == slots[k])
                inUse = true;

            if (slotIa == slots[k] && !claimed[t] && !held)
            {
                claimed[t] = true;
                held = true;
                address = tunnels[t].IndividualAddress;
            }
        }

        uint16_t status = 0xFFF8 | 0x0002;

        if (held)
            status |= 0x0004;
        else
            status |= 0x0001 | (inUse ? 0 : 0x0004);

        _tunnelInfo.tunnelingSlot(address, status);
    }

    currentPos += _tunnelInfo.length();
}
#endif

void KnxIpSearchResponseExtended::setExtendedDeviceInfo(uint16_t localApduLength)
{
    //println("setExtendedDeviceInfo");
    KnxIpExtendedDeviceInformationDIB _extended(_data + currentPos);
    _extended.length(LEN_EXTENDED_DEVICE_INFORMATION_DIB);
    _extended.code(EXTENDED_DEVICE_INFO);
    _extended.status(0x00); // interim: 0x01 permanently advertised TP1 as COMMUNICATION_IMPOSSIBLE; emit healthy until wired to live PID_MEDIUM_STATUS (dormant, Core v1)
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