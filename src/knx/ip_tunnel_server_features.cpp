#include "config.h"
#ifdef KNX_TUNNELING

#include "ip_tunnel_server.h"

#if KNX_SERVICE_FAMILY_TUNNELING >= 2
#include <string.h>
#include "bits.h"
#include "knx_ip_tunneling_feature.h"
#include "knx_ip_tunneling_feature_response.h"

// Longest Interface Feature value: two octets (03_08_04 3.6 p.12-17).
static const uint8_t TUNNEL_FEATURE_VALUE_MAX = 2;

#ifndef KNX_TUNNEL_RESEND
static inline void bumpTo(uint16_t& v) { if (v != 0xFFFF) v++; }
#endif
static inline void bumpTo(uint32_t& v) { if (v != 0xFFFFFFFFu) v++; }

#ifdef KNX_TUNNEL_RESEND
static_assert(LEN_TUNNEL_FEATURE_HEAD + TUNNEL_FEATURE_VALUE_MAX <= KNX_TUNNEL_RESEND_BUF, "a feature datagram must fit a FIFO slot");
#endif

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
}

uint8_t IpTunnelServer::tunnelFeatureRead(const KnxIpTunnelConnection* t, uint8_t featureId, uint8_t* value, uint8_t& valueLen)
{
    (void)t;
    (void)featureId;
    (void)value;
    valueLen = 0;
    return AddressVoid; // no Interface Feature yet
}

uint8_t IpTunnelServer::tunnelFeatureWrite(KnxIpTunnelConnection* t, uint8_t featureId, const uint8_t* in, uint16_t inLen, uint8_t* value, uint8_t& valueLen)
{
    (void)t;
    (void)featureId;
    (void)in;
    (void)inLen;
    (void)value;
    valueLen = 0;
    return AddressVoid; // no Interface Feature yet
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
    if (sendCounted(t->IpAddress, t->PortData, datagram, length))
        bumpTo(t->StatToClient);
    else
        bumpTo(t->StatTxDrop); // not a KNX telegram: no count in PID 72
#endif
}
#endif // KNX_SERVICE_FAMILY_TUNNELING >= 2
#endif // KNX_TUNNELING
