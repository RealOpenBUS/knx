/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "config.h"
#ifdef KNX_TUNNELING

#include "ip_tunnel_server.h"

#if KNX_SERVICE_FAMILY_TUNNELING >= 2
#include <string.h>
#include "bits.h"
#include "knx_ip_tunneling_feature.h"
#include "knx_ip_tunneling_feature_response.h"
#include "knx_ip_tunneling_feature_info.h"
#include "cemi_server_object.h"
#include "property.h"

// Longest Interface Feature value: two octets (03_08_04 3.6 p.12-17).
static const uint8_t TUNNEL_FEATURE_VALUE_MAX = 2;

#ifndef KNX_TUNNEL_RESEND
static inline void bumpTo(uint16_t& v) { if (v != 0xFFFF) v++; }
#endif
static inline void bumpTo(uint32_t& v) { if (v != 0xFFFFFFFFu) v++; }

#ifdef KNX_TUNNEL_RESEND
static_assert(LEN_TUNNEL_FEATURE_HEAD + TUNNEL_FEATURE_VALUE_MAX <= KNX_TUNNEL_RESEND_BUF, "a feature datagram must fit a FIFO slot");
#endif

// Interface Features of 03_08_04 3.6 p.12-17; values as 09_03 3.5.3.3/3.5.3.4 p.31-35
enum : uint8_t
{
    FeatureSupportedEmiType = 0x01,
    FeatureDeviceDescriptorType0 = 0x02,
    FeatureBusConnectionStatus = 0x03,
    FeatureManufacturerCode = 0x04,
    FeatureActiveEmiType = 0x05,
    FeatureInterfaceIndividualAddress = 0x06,
    FeatureMaxApduLength = 0x07,
    FeatureInfoServiceEnable = 0x08,
};

void IpTunnelServer::HandleTunnelingFeature(uint8_t* buffer, uint16_t length, uint32_t src_addr, bool set)
{
    // confirmed like a TUNNELLING_REQUEST (03_08_04 3.1 p.11); unknown channel, foreign sender, repeat or gap -> nullptr
    KnxIpTunnelConnection* tun = acceptTunnelDatagram(buffer, src_addr);
    if (tun == nullptr)
        return;

    bumpTo(tun->StatFromClient); // accepted from the client, as a TUNNELLING_REQUEST
    KnxIpTunnelingFeature req(buffer, length);
    uint8_t value[TUNNEL_FEATURE_VALUE_MAX];
    uint8_t valueLen = 0;
    const uint8_t rc = set ? tunnelFeatureWrite(tun, req.featureId(), req.value(), req.valueLength(), value, valueLen)
                           : tunnelFeatureRead(tun, req.featureId(), value, valueLen);

    // 3.5 p.12: E_ADDRESS_VOID carries no value
    if (rc == AddressVoid || valueLen > TUNNEL_FEATURE_VALUE_MAX)
        valueLen = 0;

    // 3.2/3.3 p.11: the response follows within 3 s of the acknowledge; it is queued at once
    KnxIpTunnelingFeatureResponse res(valueLen);
    res.featureId(req.featureId());
    res.returnCode(rc);
    if (valueLen != 0)
        memcpy(res.value(), value, valueLen);
    sendTunnelDatagram(tun, res.data(), res.totalLength());

    // 3.6.7 p.15: the INFO marks the moment the new IA is effective, to this connection only
    if (set && rc == Success && req.featureId() == FeatureInterfaceIndividualAddress)
        sendTunnelFeatureInfo(tun, req.featureId(), value, valueLen);
}


uint16_t IpTunnelServer::maxInterfaceApduLength() const
{
    uint16_t length = MAX_APDU_OCTET_COUNT;
    if (_cemiServerObject != nullptr)
    {
        Property* prop = _cemiServerObject->property(PID_MAX_INTERFACE_APDU_LENGTH);
        if (prop != nullptr)
            prop->read(length);
    }
    return length;
}

uint8_t IpTunnelServer::tunnelFeatureRead(const KnxIpTunnelConnection* t, uint8_t featureId, uint8_t* value, uint8_t& valueLen)
{
    uint16_t v;
    valueLen = 2;
    switch (featureId)
    {
        case FeatureSupportedEmiType:
            v = 0x0004; // cEMI only (3.6.2 p.12), bit 2 of the B16 (09_03 3.5.3.3.2 p.32)
            break;
        case FeatureDeviceDescriptorType0:
            v = _deviceObject.maskVersion();
            break;
        case FeatureBusConnectionStatus:
            value[0] = busConnected() ? 1 : 0; // DPT_State, 1 = active (09_03 3.5.3.4 p.33)
            valueLen = 1;
            return Success;
        case FeatureManufacturerCode:
            v = _deviceObject.manufacturerId();
            break;
        case FeatureInterfaceIndividualAddress:
            v = t->IndividualAddress; // the IA of this connection, as in its CRD (3.6.7 p.15)
            break;
        case FeatureActiveEmiType:
            value[0] = 0x03; // cEMI, coded as in 09_03 Figure 18 p.23
            valueLen = 1;
            return Success;
        case FeatureMaxApduLength:
            v = maxInterfaceApduLength(); // the value of the Tunnelling Information DIB (Core 7.5.4.8 p.29)
            break;
        case FeatureInfoServiceEnable:
            value[0] = t->FeatureInfoEnable ? 1 : 0; // DPT_Enable, per connection (3.6.9 p.16-17)
            valueLen = 1;
            return Success;
        default:
            valueLen = 0;
            return AddressVoid;
    }
    pushWord(v, value);
    return Success;
}

uint8_t IpTunnelServer::tunnelFeatureWrite(KnxIpTunnelConnection* t, uint8_t featureId, const uint8_t* in, uint16_t inLen, uint8_t* value, uint8_t& valueLen)
{
    if (featureId == FeatureInfoServiceEnable)
    {
        if (inLen != 1)
        {
            tunnelFeatureRead(t, featureId, value, valueLen); // the current value, as for the read-only features
            return DataTypeConflict;
        }
        value[0] = in[0];
        valueLen = 1;
        if (in[0] > 1)
            return DataVoid; // 3.3 p.11: the value from the request is repeated
        t->FeatureInfoEnable = in[0] != 0; // applied before the response is sent (3.3 p.11)
        return Success;
    }

    // 3.6.7 Table 6 p.15: with Security Mode on, 06h is read-only like the features below
    if (featureId == FeatureInterfaceIndividualAddress && !securityModeOn())
    {
        tunnelFeatureRead(t, featureId, value, valueLen); // the current IA
        if (inLen != 2)
            return DataTypeConflict;
        const uint16_t ia = getWord(in);
        pushWord(ia, value); // 3.6.7 p.15: on E_DATA_VOID the value is copied from the request
        if (!tunnelAddressAvailable(t, ia))
            return DataVoid;
        // effective at once: TP acknowledge and source address follow the connection's IA
        t->IndividualAddress = ia;
        return Success;
    }

    // every other feature here is read-only (3.6.2-3.6.8, Tables 1/2/4/5/7): the response carries its current value, which
    // 08_TSSK 2.7.2 (30402) p.266 reads from the FBh response; a wrong length answers FEh (3.3 p.11)
    const uint8_t rc = tunnelFeatureRead(t, featureId, value, valueLen);
    if (rc != Success)
        return rc;
    return inLen != valueLen ? DataTypeConflict : AccessReadOnly;
}

bool IpTunnelServer::tunnelAddressAvailable(const KnxIpTunnelConnection* t, uint16_t ia)
{
    // 3.6.7 p.15: not the host IA, not in PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, not used inside the server (2.2.2 p.6)
    if (ia == 0 || ia == _deviceObject.individualAddress())
        return false;

    uint16_t table[KNX_TUNNELING];
    _ipParameters.tunnelSlotTable(table);
    for (uint8_t i = 0; i < KNX_TUNNELING; i++)
        if (table[i] == ia)
            return false;

    for (int i = 0; i < KNX_TUNNELING; i++)
        if (&tunnels[i] != t && tunnels[i].ChannelId != 0 && tunnels[i].IndividualAddress == ia)
            return false;

    return true;
}

bool IpTunnelServer::busConnected()
{
    return _knxBusState == nullptr || _knxBusState->knxBusOperational();
}

void IpTunnelServer::sendTunnelFeatureInfo(uint8_t featureId, const uint8_t* value, uint8_t valueLen)
{
    for (int i = 0; i < KNX_TUNNELING; i++)
        sendTunnelFeatureInfo(&tunnels[i], featureId, value, valueLen);
}

void IpTunnelServer::sendTunnelFeatureInfo(KnxIpTunnelConnection* t, uint8_t featureId, const uint8_t* value, uint8_t valueLen)
{
    if (t->ChannelId == 0 || !t->FeatureInfoEnable)
        return;

    // to the data endpoint, confirmed and repeated like a TUNNELLING_REQUEST (3.4 p.12, 3.1 p.11)
    KnxIpTunnelingFeatureInfo info(valueLen);
    info.featureId(featureId);
    memcpy(info.value(), value, valueLen);
    sendTunnelDatagram(t, info.data(), info.totalLength());
}

void IpTunnelServer::pollBusConnection()
{
    const bool connected = busConnected();
    if (_busStateKnown && connected == _busConnected)
        return;

    const bool changed = _busStateKnown;
    _busStateKnown = true;
    _busConnected = connected;
    if (changed)
    {
        const uint8_t value = connected ? 1 : 0;
        sendTunnelFeatureInfo(FeatureBusConnectionStatus, &value, 1);
    }
}

void IpTunnelServer::sendTunnelDatagram(KnxIpTunnelConnection* t, uint8_t* datagram, uint16_t length)
{
#ifdef KNX_TUNNEL_RESEND
    // same FIFO, sequence counter, 1 s timer and single repeat as a TUNNELLING_REQUEST (03_08_04 3.1 p.11 -> 2.6.1 p.9)
    enqueueDatagramToTunnel(t, getWord(datagram + 2), datagram + LEN_KNXIP_HEADER + LEN_CH, length - LEN_KNXIP_HEADER - LEN_CH, false);
#else
    datagram[LEN_KNXIP_HEADER] = LEN_CH;
    datagram[LEN_KNXIP_HEADER + 1] = t->ChannelId;
    datagram[LEN_KNXIP_HEADER + 2] = t->SequenceCounter_S++;
    // no FIFO in this build: a failed send is a permanent loss
    if (sendToTunnel(t, false, datagram, length))
        bumpTo(t->StatToClient);
    else
        bumpTo(t->StatTxDrop); // not a KNX telegram: no count in PID 72
#endif
}
#endif // KNX_SERVICE_FAMILY_TUNNELING >= 2
#endif // KNX_TUNNELING
