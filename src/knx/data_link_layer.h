/**
 * @copyright   Copyright (c) 2018-2025, Ing-Dom, Thomas Kunze, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"

#include <stdint.h>
#include "device_object.h"
#include "knx_types.h"
#include "network_layer_entity.h"
#include "cemi_server.h"
#include "bau.h"
#include "ip_tunnel_server.h"

class Platform;
#ifdef KNX_SEGMENT_COUPLER
class NetworkLayerCoupler;
#endif

typedef void (*ActivityCallback)(uint8_t info);

class DataLinkLayerCallbacks
{
protected:
    ActivityCallback _activityCallback = nullptr;
public:
    virtual ~DataLinkLayerCallbacks() = default;
    virtual void activity(uint8_t info);
    virtual void setActivityCallback(ActivityCallback activityCallback);
};

class DataLinkLayer
{
  public:
    DataLinkLayer(DeviceObject& devObj, NetworkLayerEntity& netLayerEntity,
                  Platform& platform, BusAccessUnit& busAccessUnit
#ifdef KNX_TUNNELING
                  ,IpTunnelServer& ipTunnelServer
#endif
                );

#ifdef USE_CEMI_SERVER
    // from tunnel
    void cemiServer(CemiServer& cemiServer);
    void dataRequestFromTunnel(CemiFrame& frame);
    // (Four virtuals -- dataRequestToTunnel/dataConfirmationToTunnel/dataIndicationToTunnel/isTunnelAddress
    //  -- used to sit here under `#ifdef KNX_TUNNELING_`, a trailing-underscore typo that matched nothing.
    //  Declaration and definition were both under it, so they never compiled; nothing called or overrode
    //  them. Removed rather than "corrected": enabling them would add four vtable slots to every
    //  DataLinkLayer for default bodies that only print. CemiServer has its own same-named methods -- those
    //  are live and unrelated.)
#endif

    // from network layer; false when the frame was refused before it reached the medium
    bool dataRequest(AckType ack, AddressType addrType, uint16_t destinationAddr, uint16_t sourceAddr, FrameFormat format,
                     Priority priority, NPDU& npdu, bool doNotRepeat);
    bool systemBroadcastRequest(AckType ack, FrameFormat format, Priority priority, NPDU& npdu, uint16_t sourceAddr,  bool doNotRepeat);
    virtual void loop() = 0;
    virtual void enabled(bool value) = 0;
    virtual bool enabled() const = 0;
    virtual DptMedium mediumType() const = 0;
    /** @brief True while a frame sent may still bring its L_Data.con; false: none can come any more, a lost one included. */
    virtual bool confirmPending() { return true; }
    /** @brief True while the frame being indicated arrived as a KNX IP ROUTING_SYSTEM_BROADCAST (0533h). */
    virtual bool indicatingIpSystemBroadcast() const { return false; }
#ifdef KNX_IS_ROUTER
    /** @brief The coupler routes a frame of another sender with the device IA: its con is kept off the device's layers. */
    virtual void foreignSend(bool on) { _tunnelSend = on; }
#endif

  protected:
    void frameReceived(CemiFrame& frame);
    /** @brief tunnel: the con of a frame a tunnel client sent (KNX_IS_INTERFACE, KNX_IS_ROUTER: kept off the device's layers). */
    void dataConReceived(CemiFrame& frame, bool success, bool tunnel = false);
    bool sendTelegram(NPDU& npdu, AckType ack, uint16_t destinationAddr, AddressType addrType, uint16_t sourceAddr, FrameFormat format, Priority priority, SystemBroadcast systemBroadcast, bool doNotRepeat = false);
    virtual bool sendFrame(CemiFrame& frame) = 0;
    /** @brief True to refuse a tunnelled frame with a negative L_Data.con before it is processed or forwarded. */
    virtual bool refusedFromTunnel(CemiFrame& frame) { (void)frame; return false; }
    uint8_t* frameData(CemiFrame& frame);
    DeviceObject& _deviceObject;
    NetworkLayerEntity& _networkLayerEntity;
    Platform& _platform;
    BusAccessUnit& _bau;
#ifdef USE_CEMI_SERVER
    CemiServer* _cemiServer;
#endif
#if defined(KNX_IS_INTERFACE) || defined(KNX_IS_ROUTER)
    bool _tunnelSend = false; // a client frame, or a routed one with the device IA (router), is handed to sendFrame()
#endif
#ifdef KNX_ACTIVITYCALLBACK
    uint8_t _netIndex = 0;
#endif
#ifdef KNX_TUNNELING
    IpTunnelServer& _ipTunnelServer;
  public:
    bool isTunnelingPA(uint16_t pa);
    bool isRoutedPA(uint16_t pa);
#ifdef KNX_SEGMENT_COUPLER
    /** @brief The coupler whose segment this link carries; isRoutedPA() then follows its routing (AN195 2.3.3.2.2.3). */
    void segmentRouting(NetworkLayerCoupler* nl) { _segmentRouting = nl; }
  private:
    NetworkLayerCoupler* _segmentRouting = nullptr;
#endif
#endif
  protected:
    // Single-interface devices (a TP device with an IP tunnel front-end) have their bus link at entity
    // index 0, not 1. Such a BAU opts its bus DLL into forwarding both received bus frames AND its own
    // transmitted responses to the tunnel. The coupler keeps working via the index==1 default, so this
    // flag stays false there (zero behaviour change). Unconditional (not under KNX_TUNNELING) so the
    // USE_CEMI_SERVER transmit path in sendTelegram() can read it too.
    bool _forwardToTunnel = false;
  public:
    void forwardToTunnel(bool value) { _forwardToTunnel = value; }
    /** @brief Told about a telegram that a full queue casts off after it was routed (03_08_05 3.7.3 p.13), before its L_Data.con. */
    using CastOffHook = void (*)(void* context, CemiFrame& frame);
    void castOffHook(CastOffHook hook, void* context) { _castOffHook = hook; _castOffContext = context; }
  protected:
    void castOff(CemiFrame& frame) { if (_castOffHook) _castOffHook(_castOffContext, frame); }
  private:
    CastOffHook _castOffHook = nullptr;
    void* _castOffContext = nullptr;
};
