#pragma once

#include "cemi_frame.h"
#include "config.h"
#ifdef USE_IP

#define LEN_KNXIP_HEADER 0x6

enum KnxIpVersion
{
    KnxIp1_0 = 0x10
};

enum KnxIpServiceType
{
    SearchRequest = 0x201,
    SearchResponse = 0x202,
    DescriptionRequest = 0x203,
    DescriptionResponse = 0x204,
    ConnectRequest = 0x205,
    ConnectResponse = 0x206,
    ConnectionStateRequest = 0x207,
    ConnectionStateResponse = 0x208,
    DisconnectRequest = 0x209,
    DisconnectResponse = 0x20A,
    SearchRequestExt = 0x20B,
    SearchResponseExt = 0x20C,
    DeviceConfigurationRequest = 0x310,
    DeviceConfigurationAck = 0x311,
    TunnelingRequest = 0x420,
    TunnelingAck = 0x421,
    TunnelingFeatureGet = 0x422,      // 03_08_04 5.4.8-5.4.11 p.32-33
    TunnelingFeatureResponse = 0x423,
    TunnelingFeatureSet = 0x424,
    TunnelingFeatureInfo = 0x425,
    RoutingIndication = 0x530,
    RoutingLostMessage = 0x531,
    RoutingBusy = 0x532,              // 03_02_06 4.1.4, flow control 03_08_05 2.3.5
    RoutingSystemBroadcast = 0x533,   // 03_02_06 4.1.3
    SecureWrapper = 0x950,            // 03_08_09 2.2.1.3 p.10
    SessionRequest = 0x951,           // 03_08_09 2.2.3.6 p.29
    SessionResponse = 0x952,          // 03_08_09 2.2.3.7 p.30
    SessionAuthenticate = 0x953,      // 03_08_09 2.2.3.8 p.32
    SessionStatus = 0x954,            // 03_08_09 2.2.3.9 p.35
    TimerNotify = 0x955,              // 03_08_09 2.2.2.4 p.22
};

/** @brief Services a router takes from the system setup group when it routes on another group (03_02_06 4.3.5.2, 03_08_02). */
inline bool knxIpSetupGroupService(uint16_t code)
{
    return code == RoutingSystemBroadcast || code == SearchRequest || code == SearchRequestExt;
}

class KnxIpFrame
{
  public:
    KnxIpFrame(uint8_t* data, uint16_t length);
    KnxIpFrame(uint16_t totalLength);
    virtual ~KnxIpFrame();
    uint8_t headerLength() const;
    void headerLength(uint8_t length);
    KnxIpVersion protocolVersion() const;
    void protocolVersion(KnxIpVersion version);
    uint16_t serviceTypeIdentifier() const;
    void serviceTypeIdentifier(uint16_t identifier);
    uint16_t totalLength() const;
    void totalLength(uint16_t length);
    uint8_t* data();

  protected:
    bool _freeData = false;
    uint8_t* _data = 0;
    uint16_t _dataLength;
};
#endif
