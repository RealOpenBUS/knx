/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "config.h"
#ifdef USE_IP

#include "ip_data_link_layer.h"
#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1

#include "bits.h"
#include "knx_ip_frame.h"
#include "knx_ip_config_dib.h"
#include "knx_ip_knx_addresses_dib.h"
#include "ip_host_protocol_address_information.h"

#include <string.h>

// KNXnet/IP Remote Diagnosis and Configuration, 03_08_07 v01.02.02. A request that is malformed or does not
// select this device is ignored without an answer (08_TSSH 7.1.2-7.2.4, 7.4.1-7.4.4, 7.5.1-7.5.3, 7.5.6-7.5.7).

namespace
{
constexpr uint8_t kHeader = 6;
constexpr uint8_t kSelPrgMode = 0x01; // 4.6.1 p.9
constexpr uint8_t kSelMac = 0x02;     // 4.6.2 p.9
constexpr uint8_t kResetRestart = 0x01;     // 4.7 p.10
constexpr uint8_t kResetMasterReset = 0x02;
constexpr uint8_t kMaxAnswer = kHeader + 8 + LEN_IP_CONFIG_DIB + LEN_IP_CURRENT_CONFIG_DIB + 4 + 2 * KNX_TUNNELING;
constexpr uint32_t kRemoteSaveGapMs = 5000; // at most one flash write per 5 s for remote configurations

bool unicastAddress(uint32_t a)
{
    return (a >> 24) != 0 && (a >> 24) != 127 && (a >> 24) < 224;
}

/** @brief A static address that works as a host, by the rules of the local entry in OFM-Network
 *         (Network::Module::staticIpValid, staticIpUsable, hostOfNet): unicast host address, contiguous mask with at
 *         least 2 hosts and 255 as first octet, a gateway 0 (none) or a host of that net other than the address.
 * @note A copy of those rules in OFM-Network/src/OpenKNX/Network/Module.cpp, which knx cannot call: change both together. */
bool staticIpValid(uint32_t ip, uint32_t mask, uint32_t gateway)
{
    const uint32_t host = ~mask;
    if (mask == 0 || (host & (host + 1)) != 0 || host < 3 || (mask >> 24) != 0xFF)
        return false;
    if (!unicastAddress(ip) || (ip & host) == 0 || (ip & host) == host)
        return false;
    return gateway == 0 || (gateway != ip && unicastAddress(gateway) && (gateway & mask) == (ip & mask) && (gateway & host) != 0 &&
                            (gateway & host) != host);
}

/** @brief Length of a well-formed selector at sel (2 or 8 octets, 4.6 p.9), 0 for anything else. */
uint8_t selectorLength(const uint8_t* sel, uint16_t avail)
{
    if (avail < 2)
        return 0;
    if (sel[0] == 2 && sel[1] == kSelPrgMode)
        return 2;
    if (sel[0] == 8 && sel[1] == kSelMac && avail >= 8)
        return 8;
    return 0;
}
} // namespace

bool IpDataLinkLayer::remoteSelectorMatches(const uint8_t* selector)
{
    if (selector[1] == kSelPrgMode)
        return _deviceObject.progMode();

    // PID_MAC_ADDRESS is a CallbackProperty without a data block: read it through the property.
    uint8_t mac[6] = {0};
    uint8_t count = 1;
    _ipParameters.readProperty(PID_MAC_ADDRESS, 1, count, mac);
    return count != 0 && memcmp(mac, selector + 2, 6) == 0;
}

bool IpDataLinkLayer::remoteConfigure(const uint8_t* dibs, uint16_t length, bool apply)
{
    bool written = false;
    for (uint16_t pos = 0; pos < length;)
    {
        const uint8_t dibLen = dibs[pos];
        if (dibLen < 2 || pos + dibLen > length)
            return false;
        const uint8_t* dib = dibs + pos;
        pos += dibLen;
        if (!apply)
            continue;

        if (dib[1] == IP_CONFIG && dibLen == LEN_IP_CONFIG_DIB)
        {
            // PID 55 is a non-empty set of the methods the device offers (03_08_03 2.5.6 p.10): manual always, BootP, DHCP
            // and AutoIP as PID 56 bits 0..2 show them (2.5.7 p.11); any other value: the DIB is ignored
            const uint8_t method = dib[15];
            const uint8_t offered = (uint8_t)(0x01 | ((_ipParameters.propertyValue<uint8_t>(PID_IP_CAPABILITIES) & 0x07) << 1));
            if (method == 0 || (method & ~offered) != 0)
                continue;
            // with manual assignment the address has to work as host: an unusable one would make the device unreachable
            if ((method & 0x01) && !staticIpValid(getInt(dib + 2), getInt(dib + 6), getInt(dib + 10)))
                continue;
            // address, mask, gateway and assignment method; the capabilities (octet 14) are not writable (5.3 p.14)
            uint8_t one = 1;
            _ipParameters.writeProperty(PID_IP_ADDRESS, 1, (uint8_t*)dib + 2, one);
            one = 1;
            _ipParameters.writeProperty(PID_SUBNET_MASK, 1, (uint8_t*)dib + 6, one);
            one = 1;
            _ipParameters.writeProperty(PID_DEFAULT_GATEWAY, 1, (uint8_t*)dib + 10, one);
            one = 1;
            _ipParameters.writeProperty(PID_IP_ASSIGNMENT_METHOD, 1, (uint8_t*)dib + 15, one);
            written = true;
        }
        else if (dib[1] == KNX_ADDRESSES && dibLen >= 4 && dibLen % 2 == 0)
        {
            // 0000h and FFFFh are no address to give a device (03_05_01 3.3 p.20: FFh is the default device address,
            // 00h that of a router): the DIB is ignored
            const uint16_t ia = getWord(dib + 2);
            if (ia == 0x0000 || ia == 0xFFFF)
                continue;
            const uint8_t n = (uint8_t)((dibLen - 4) / 2);
#ifdef KNX_TUNNELING
            // more additional addresses than PID 53 holds: nothing of the DIB is taken, the IA neither
            if (n > KNX_TUNNELING)
                continue;
#endif
            const bool iaChanged = ia != _deviceObject.individualAddress();
            _deviceObject.individualAddress(ia);
#ifdef KNX_TUNNELING
            // the additional addresses when they differ from the list held, or when the list held was filled for the old
            // IA: a filled list follows the IA and would replace them later. Written from element 1 the list is replaced.
            uint16_t held = 0;
            _ipParameters.readPropertyLength(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, held);
            const uint8_t* current = _ipParameters.propertyData(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES);
            if (n > 0 &&
                (n != held || current == nullptr || memcmp(current, dib + 4, 2 * n) != 0 || (iaChanged && _ipParameters.tunnelAddressesFilled())))
            {
                uint8_t count = n;
                _ipParameters.writeProperty(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, 1, (uint8_t*)dib + 4, count);
            }
#endif
            written = true;
        }
        // IP_CUR_CONFIG, the families and every other DIB are read-only or unknown here: left as they are (2.4 p.5)
    }
    if (written)
        remoteSave();
    return true;
}

void IpDataLinkLayer::remoteSave()
{
    if (!_remoteSaved || millis() - _remoteSavedAt >= kRemoteSaveGapMs)
        remoteSaveNow();
    else
        _remoteSaveDue = true;
}

void IpDataLinkLayer::remoteSaveNow()
{
    _remoteSaveDue = false;
    _bau.remoteConfigurationWritten();
    _remoteSaved = true;
    _remoteSavedAt = millis();
}

void IpDataLinkLayer::remoteSaveLoop()
{
    if (_remoteSaveDue && millis() - _remoteSavedAt >= kRemoteSaveGapMs)
        remoteSaveNow();
}

void IpDataLinkLayer::handleRemote(uint16_t code, const uint8_t* buffer, uint16_t len, uint32_t remoteAddr, uint16_t remotePort)
{
    if (code == RemoteResetRequest)
    {
        // selector, RESET_COMMAND, reserved (4.4.4 Figure 4 p.8)
        const uint8_t selLen = selectorLength(buffer + kHeader, (uint16_t)(len - kHeader));
        if (selLen == 0 || len != kHeader + selLen + 2)
            return;
        const uint8_t command = buffer[kHeader + selLen];
        if (command != kResetRestart && command != kResetMasterReset)
            return;
        if (remoteSelectorMatches(buffer + kHeader))
            _bau.remoteResetIndication(command); // no acknowledgement (2.5 p.5)
        return;
    }

    // discovery endpoint HPAI, then the selector (4.4.1 Figure 1 p.6, 4.4.3 Figure 3 p.8)
    if (len < kHeader + LEN_IPHPAI || buffer[kHeader] != LEN_IPHPAI || buffer[kHeader + 1] != IPV4_UDP)
        return;
    const uint16_t selAt = kHeader + LEN_IPHPAI;
    const uint8_t selLen = selectorLength(buffer + selAt, (uint16_t)(len - selAt));
    if (selLen == 0)
        return;
    const uint16_t dibAt = selAt + selLen;
    if (code == RemoteDiagnosticRequest ? len != dibAt : len < dibAt)
        return;
    // the DIB list has to be well-formed before anything is written
    if (code == RemoteBasicConfigurationRequest && !remoteConfigure(buffer + dibAt, (uint16_t)(len - dibAt), false))
        return;

    // 03_08_02 8.6.2.2 p.49: 0.0.0.0:0 is route back to the sender; a zero address or port alone is invalid, ignored
    const uint32_t hpaiAddr = getInt(buffer + kHeader + 2);
    const uint16_t hpaiPort = getWord(buffer + kHeader + 6);
    if ((hpaiAddr == 0) != (hpaiPort == 0))
        return;

    if (!remoteSelectorMatches(buffer + selAt))
        return;
    if (code == RemoteBasicConfigurationRequest)
        remoteConfigure(buffer + dibAt, (uint16_t)(len - dibAt), true);

    // REMOTE_DIAGNOSTIC_RESPONSE: the selector of the request, then IP_CONFIG, IP_CUR_CONFIG, KNX_ADDRESSES
    // (2.3 p.5, Table 1 p.7, example 5.2 p.12-13), with the values after a configuration
    uint8_t answer[kMaxAnswer] = {0};
    uint16_t pos = kHeader;
    memcpy(answer + pos, buffer + selAt, selLen);
    pos += selLen;

    KnxIpConfigDIB ipConfig(answer + pos);
    ipConfig.length(LEN_IP_CONFIG_DIB);
    ipConfig.code(IP_CONFIG);
    ipConfig.address(_ipParameters.propertyValue<uint32_t>(PID_IP_ADDRESS));
    ipConfig.subnet(_ipParameters.propertyValue<uint32_t>(PID_SUBNET_MASK));
    ipConfig.gateway(_ipParameters.propertyValue<uint32_t>(PID_DEFAULT_GATEWAY));
    ipConfig.info1(_ipParameters.propertyValue<uint8_t>(PID_IP_CAPABILITIES));
    ipConfig.info2(_ipParameters.propertyValue<uint8_t>(PID_IP_ASSIGNMENT_METHOD));
    pos += LEN_IP_CONFIG_DIB;

    KnxIpConfigDIB current(answer + pos, true);
    current.length(LEN_IP_CURRENT_CONFIG_DIB);
    current.code(IP_CUR_CONFIG);
    current.address(_ipParameters.propertyValue<uint32_t>(PID_CURRENT_IP_ADDRESS));
    current.subnet(_ipParameters.propertyValue<uint32_t>(PID_CURRENT_SUBNET_MASK));
    current.gateway(_ipParameters.propertyValue<uint32_t>(PID_CURRENT_DEFAULT_GATEWAY));
    current.dhcp(0);
    current.info1(_ipParameters.propertyValue<uint8_t>(PID_CURRENT_IP_ASSIGNMENT_METHOD));
    current.info2(0x00);
    pos += LEN_IP_CURRENT_CONFIG_DIB;

    KnxIpKnxAddressesDIB addresses(answer + pos);
    addresses.length(4);
    addresses.code(KNX_ADDRESSES);
    addresses.individualAddress(_deviceObject.individualAddress());
#ifdef KNX_TUNNELING
    uint16_t held = 0;
    _ipParameters.readPropertyLength(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, held);
    const uint8_t* list = _ipParameters.propertyData(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES);
    for (uint16_t i = 0; list != nullptr && i < held && i < KNX_TUNNELING; i++)
        addresses.additional(getWord(list + 2 * i));
#endif
    pos += addresses.length();

    answer[0] = kHeader;
    answer[1] = 0x10;
    pushWord(RemoteDiagnosticResponse, answer + 2);
    pushWord(pos, answer + 4);
    sendControlUniCast(hpaiAddr ? hpaiAddr : remoteAddr, hpaiPort ? hpaiPort : remotePort, answer, pos);
}

#endif // KNX_SERVICE_FAMILY_REMOTE_CONF
#endif // USE_IP
