#include "config.h"
#if MASK_VERSION == 0x091A

#include "bau091A.h"
#include "bits.h"
#ifdef KNX_IP_SECURE_ROUTING
#include "knx_ip_supported_service_dib.h"
#endif
#include <string.h>
#include <stdio.h>

using namespace std;

// PID 70 bit 2 and PID 71 promise both forwarding rules on the queue to TP as well: the router env sets TPUART_TX_ORDER.
#if !defined(TPUART_API_LEVEL) || TPUART_API_LEVEL < 9 || !defined(TPUART_TX_ORDER)
#error "mask 091A needs TPUart API level 9 built with TPUART_TX_ORDER (transmit queue order) for PID_PRIORITY_FIFO_ENABLED"
#endif

// The NVM records (memory.h) beside the fixed tables of mask 091A: the filter table at 0200h-21FFh (03_05_01 5.2.1.2 p.311)
// and the parameter block; KNX_NVM_RECORDS_MAX bounds the records, Memory refuses longer ones.
static constexpr uint32_t kFilterTableAddr = 0x200;
static constexpr uint32_t kFilterTableSize = 0x2000;
static constexpr bool apart(uint32_t a, uint32_t aSize, uint32_t b, uint32_t bSize) { return a + aSize <= b || b + bSize <= a; }
static_assert(apart(KNX_NVM_RECORDS_ADDR, KNX_NVM_RECORDS_MAX, kFilterTableAddr, kFilterTableSize),
              "the NVM records overlap the filter table 0200h-21FFh: move them with KNX_NVM_RECORDS_ADDR");
static_assert(apart(KNX_NVM_RECORDS_ADDR, KNX_NVM_RECORDS_MAX, KNX_091A_APPLICATION_PROGRAM_ADDR, KNX_091A_APPLICATION_PROGRAM_SIZE),
              "the NVM records overlap the application program (KNX_091A_APPLICATION_PROGRAM_ADDR/_SIZE)");
static_assert(apart(KNX_091A_APPLICATION_PROGRAM_ADDR, KNX_091A_APPLICATION_PROGRAM_SIZE, kFilterTableAddr, kFilterTableSize),
              "the application program overlaps the filter table 0200h-21FFh");
#ifdef KNX_NVM_RECORDS_WINDOW
static_assert(apart(KNX_NVM_RECORDS_ADDR, KNX_NVM_RECORDS_WINDOW, kFilterTableAddr, kFilterTableSize) &&
                  apart(KNX_NVM_RECORDS_ADDR, KNX_NVM_RECORDS_WINDOW, KNX_091A_APPLICATION_PROGRAM_ADDR, KNX_091A_APPLICATION_PROGRAM_SIZE),
              "KNX_NVM_RECORDS_WINDOW overlaps the filter table or the application program");
#endif
// The tiers of KNX_NVM_RECORDS_MAX were measured with 16 tunnels and 32 LTE route table entries (a limit of the measurement, not
// of the KNX specification); each one more lengthens the records: measure them again (host case rt-records-fit), raise the tier.
#ifdef KNX_TUNNELING
static_assert(KNX_TUNNELING <= 16, "KNX_NVM_RECORDS_MAX was measured with KNX_TUNNELING 16: measure the records again and raise it");
#endif
#ifdef KNX_LTE_ROUTING
static_assert(KNX_LTE_ROUTETABLE_ENTRIES <= 32, "KNX_NVM_RECORDS_MAX was measured with KNX_LTE_ROUTETABLE_ENTRIES 32: measure the records again and raise it");
#ifdef KNX_SECURITY_PROXY
static_assert(KNX_SECURITY_PROXY_ZONE_KEYS <= 8, "KNX_NVM_RECORDS_MAX was measured with KNX_SECURITY_PROXY_ZONE_KEYS 8: measure the records again and raise it");
#endif
#endif
#if KNX_FLASH_SIZE > 0
static_assert(KNX_NVM_RECORDS_ADDR + KNX_NVM_RECORDS_MAX <= KNX_FLASH_SIZE, "the NVM records end behind KNX_FLASH_SIZE");
#ifdef KNX_NVM_RECORDS_WINDOW
static_assert(KNX_NVM_RECORDS_ADDR + KNX_NVM_RECORDS_WINDOW <= KNX_FLASH_SIZE, "KNX_NVM_RECORDS_WINDOW ends behind KNX_FLASH_SIZE");
#endif
static_assert(KNX_091A_APPLICATION_PROGRAM_ADDR + KNX_091A_APPLICATION_PROGRAM_SIZE <= KNX_FLASH_SIZE,
              "the application program ends behind KNX_FLASH_SIZE");
#endif

/* ToDos
Announce the line status of sec side 03_05_01 4.4.3
implement PID_COUPLER_SERVICES_CONTROL 03_05_01 4.4.7
*/

Bau091A::Bau091A(Platform& platform)
    : BauSystemBCoupler(platform),
      _routerObj(memory(), kFilterTableAddr, kFilterTableSize),  // the Filtertable of 0x091A IP Routers is fixed at 0x200 and 0x2000 long
#ifdef KNX_SEGMENT_COUPLER
      _segmentCoupler(memory()),
#endif
#ifdef KNX_SECURITY_PROXY
      _extendedRouting(memory(), _deviceObj, true, false), // SBC services on KNX IP only (AN192 2.7.2.1 p.52)
      _securityProxy(memory(), _deviceObj, _routerObj, _appLayer),
#endif
      _ipParameters(_deviceObj, platform, &_counters),
#ifdef KNX_LTE_ROUTING
      _lteObj(memory()),
#ifdef KNX_SECURITY_PROXY
      _zoneKeys(memory(), _routerObj),
#endif
#endif
      _dlLayerPrimary(_deviceObj, _ipParameters, _netLayer.getPrimaryInterface(), _platform, *this,
#ifdef KNX_TUNNELING
                      _ipTunnelServer,
#endif
      (DataLinkLayerCallbacks*) this),
      _dlLayerSecondary(_deviceObj, _netLayer.getSecondaryInterface(), platform, *this,
#ifdef KNX_TUNNELING
                      _ipTunnelServer,
#endif
      (ITpUartCallBacks&) *this, (DataLinkLayerCallbacks*) this),
      DataLinkLayerCallbacks()
#ifdef KNX_TUNNELING
      , _cemiServer(*this, _ipTunnelServer)
      , _ipTunnelServer(_deviceObj, _ipParameters, platform, _cemiServer)
#elif defined(USE_CEMI_SERVER) // USE_CEMI_SERVER must be defined if KNX_TUNNELING us used
      , _ipTunnelServer(_deviceObj, _ipParameters, platform, _cemiServer)
#endif
{
    // Before accessing anything of the router object they have to be initialized according to the used medium
    // Coupler model 1.x
    _routerObj.initialize1x(DptMedium::KNX_IP, 254);

    // Mask 091A uses coupler model 1.x: routing and acknowledging read this router object only
    _netLayer.rtObj(_routerObj);
#ifdef KNX_LTE_ROUTING
    _netLayer.lteObj(_lteObj);
#endif

    _routeRules.source(_ipParameters);
    _netLayer.routeRules(&_routeRules);

    // One counter object behind every point that puts a telegram on IP or TP.
    _netLayer.setCounters(&_counters);
#ifdef OPENKNX_ROUTE_TRACE
    // A routed telegram that a full queue casts off later (03_08_05 3.7.3 p.13) is not shown as routed.
    _dlLayerPrimary.castOffHook([](void* net, CemiFrame& f) { ((NetworkLayerCoupler*)net)->routeTrace().castOff(f.sourceAddress(), f.destinationAddress(), true); }, &_netLayer);
    _dlLayerSecondary.castOffHook([](void* net, CemiFrame& f) { ((NetworkLayerCoupler*)net)->routeTrace().castOff(f.sourceAddress(), f.destinationAddress(), false); }, &_netLayer);
#endif
    _dlLayerPrimary.setCounters(&_counters);
#ifdef USE_CEMI_SERVER
    _dlLayerPrimary.cemiServerObject(_cemiServerObject);
#endif
    _dlLayerSecondary.setCounters(&_counters);
#ifdef KNX_TUNNELING
    _ipTunnelServer.setCounters(&_counters);
#endif
#ifdef KNX_SEGMENT_COUPLER
    // AN195 2.8.4.1.3 p.38: PID 59 in instance 1 only; 5, 68 and 69 in instance 2 only; 70 in both.
    Property* const primaryProps[] = {_segmentCoupler.createCouplerTypeProperty(), _segmentCoupler.createSegmentStatusProperty(1)};
    Property* const secondaryProps[] = {_segmentCoupler.createLoadStateProperty(), _segmentCoupler.createDaFilterTableProperty(),
                                        _segmentCoupler.createTempDaFilterControlProperty(), _segmentCoupler.createSegmentStatusProperty(2)};
    _routerObj.appendProperties(primaryProps, sizeof(primaryProps) / sizeof(primaryProps[0]));
    _routerObjSecondary.appendProperties(secondaryProps, sizeof(secondaryProps) / sizeof(secondaryProps[0]));
    _segmentCoupler.statusSource(segmentCommunicationImpossible, this);
    _netLayer.segmentCoupler(_segmentCoupler);
#ifdef KNX_TUNNELING
    _dlLayerSecondary.segmentRouting(&_netLayer);
#endif
#endif
#ifdef KNX_SECURITY_PROXY
    // AN192 2.7.2 p.52: 80, 82, 84 in both instances, 81 and 83 in instance 1 only
    Property* const proxyPrimary[] = {_extendedRouting.createPtpConfigProperty(ExtendedRouting::Side::Primary),
                                      _securityProxy.createGroupKeyTableProperty(),
                                      _extendedRouting.createBcConfigProperty(ExtendedRouting::Side::Primary),
                                      _extendedRouting.createPtpRoutingTempProperty(),
                                      _extendedRouting.createBcRoutingTempProperty(ExtendedRouting::Side::Primary)};
    Property* const proxySecondary[] = {_extendedRouting.createPtpConfigProperty(ExtendedRouting::Side::Secondary),
                                        _extendedRouting.createBcConfigProperty(ExtendedRouting::Side::Secondary),
                                        _extendedRouting.createBcRoutingTempProperty(ExtendedRouting::Side::Secondary)};
    _routerObj.appendProperties(proxyPrimary, sizeof(proxyPrimary) / sizeof(proxyPrimary[0]));
    _routerObjSecondary.appendProperties(proxySecondary, sizeof(proxySecondary) / sizeof(proxySecondary[0]));
    _netLayer.extendedRouting(&_extendedRouting);
    _netLayer.securityProxy(&_securityProxy);
#ifdef KNX_LTE_ROUTING
    Property* const zoneProps[] = {_zoneKeys.createProperty()};
    _lteObj.appendProperties(zoneProps, 1);
    _securityProxy.zoneKeys(&_zoneKeys);
#endif
#endif

    _netLayer.getPrimaryInterface().dataLinkLayer(_dlLayerPrimary);
    _netLayer.getSecondaryInterface().dataLinkLayer(_dlLayerSecondary);
#ifdef KNX_IP_SECURE_ROUTING
    _secureChangeNext = _ipParameters.secureChangeCallback(_secureChangeNextCtx);
    _ipParameters.secureChangeCallback(&Bau091A::secureChanged, this);
#endif

#ifdef USE_CEMI_SERVER
    _cemiServerObject.setMediumTypeAsSupported(DptMedium::KNX_IP);
    _cemiServerObject.setMediumTypeAsSupported(DptMedium::KNX_TP1);
    _cemiServerObject.maxApduLength(_deviceObj.maxApduLength());
    _cemiServer.dataLinkLayerPrimary(_dlLayerPrimary);
    _cemiServer.dataLinkLayer(_dlLayerSecondary); // Secondary I/F is the important one!
#ifdef KNX_CEMI_TRANSPORT_LAYER
    _cemiServerObject.maxApduLength(_deviceObj.maxApduLength());
    // 03_08_03 2.6.1.1 p.18: a device that uses KNXnet/IP Device Management shall implement the cEMI
    // Transport Layer mode. The MODE is required at every version - only the T_Data_* services are
    // version dependent (4.2.5 p.23 marks them X at v1). Without this the layer is never told about an
    // open management connection and a T_Connect off the bus is accepted instead of refused.
    _cemiServer.transportLayer(_transLayer);
#endif
    _dlLayerPrimary.cemiServer(_cemiServer);
    _dlLayerSecondary.cemiServer(_cemiServer);
    _memory.addSaveRestore(&_cemiServerObject);
    uint8_t count = 1;
    uint16_t suppCommModes = 0x0100;
    _cemiServerObject.writeProperty(PID_COMM_MODES_SUPPORTED, 1, (uint8_t*)&suppCommModes, count); // set the properties Bit 0 to 1 meaning "LinkLayer supported"
#endif

#ifdef USE_DATASECURE
    {
        bool (*on)(void*) = [](void* obj) { return static_cast<SecurityInterfaceObject*>(obj)->isSecurityModeEnabled(); };
        (void)on;
#if KNX_SERVICE_FAMILY_REMOTE_CONF >= 1
        _dlLayerPrimary.securityMode(on, &_secIfObj);
#endif
#ifdef KNX_TUNNELING
        _ipTunnelServer.securityMode(on, &_secIfObj);
#endif
    }
#endif
    _memory.addSaveRestore(&_routerObj);

    _memory.addSaveRestore(&_ipParameters);
#ifdef KNX_LTE_ROUTING
    // A new record: the NVM layout word changes; an image of a build without it is taken over once, the object as delivered.
    _memory.addSaveRestore(&_lteObj, false);
#endif
#ifdef KNX_SEGMENT_COUPLER
    // Memory stops the start on a record past MAXSAVE (memory.cpp addSaveRestore): count every plain record of the device,
    // KnxFacade included (knx_facade.h registers itself after the BAU; the host harness has none, so it counts one more).
    static constexpr uint8_t kSaveRecords = 1 /* KnxFacade */ + 1 /* Device Object */
#ifdef USE_DATASECURE
                                            + 1 /* Security Interface Object */
#endif
#ifdef USE_CEMI_SERVER
                                            + 1 /* cEMI Server Object */
#endif
                                            + 1 /* KNXnet/IP Parameter Object */
#ifdef KNX_LTE_ROUTING
                                            + 1 /* LTE Address Routing Table Object */
#endif
#ifdef KNX_SECURITY_PROXY
                                            + 1 /* Extended routing */ + 1 /* Security Proxy Group Key Table */
#ifdef KNX_LTE_ROUTING
                                            + 1 /* Security Proxy Zone Key Table */
#endif
#endif
                                            + 1 /* Segment Coupler */;
    static_assert(kSaveRecords <= MAXSAVE, "more NVM records than MAXSAVE (memory.h)");
    // PID 5 and 68 of instance 2, PID 59 of instance 1: one record; new, so an older image without it is taken over, defaults kept
    _memory.addSaveRestore(&_segmentCoupler, false);
#endif
#ifdef KNX_SECURITY_PROXY
    // New records: the NVM layout word changes; an image of a build without them is taken over once, PID 80/82 at 01h, PID 81 empty.
    _memory.addSaveRestore(&_extendedRouting, false);
    _memory.addSaveRestore(&_securityProxy, false); // PID 81: a record of its own, absent from every older image
#ifdef KNX_LTE_ROUTING
    _memory.addSaveRestore(&_zoneKeys, false); // PID 53: as PID 81
#endif
#endif

#ifdef KNX_TUNNELING
    _ipTunnelServer.setKnxBusState(&_dlLayerSecondary); // CONNECTIONSTATE reports the TP side
#endif
#if defined(OPENKNX_HW_BUSMON) && defined(KNX_TUNNELING)
    // Bridge so a KNX-Busmonitor tunnel can put the TP secondary chip into HW monitor mode.
    _ipTunnelServer.setHwBusMonitorDll(&_dlLayerSecondary);
#endif

    // Set Mask Version in Device Object depending on the BAU
    _deviceObj.maskVersion(0x091A);

    // The interface objects in index order: the position in this table is the object index (the number in
    // the comment, "next" where it depends on the build). PID_IO_LIST and getInterfaceObject(idx) are both built
    // from it, so they cannot differ.
    InterfaceObject* const objects[] = {
        &_deviceObj,         // 0  Device Object
        &_routerObj,         // 1  Router Object, instance 1: primary side (IP)
#ifdef KNX_ROUTER_OBJECT_SECONDARY
        &_routerObjSecondary, // 2  Router Object, instance 2: secondary side (TP); 03_05_01 4.3.22.1: next index
#endif
        &_appProgram,        // next  Application Program
        &_ipParameters,      // next  KNXnet/IP Parameter Object
#ifdef USE_DATASECURE
        &_secIfObj,          // next  Security Interface Object
#endif
#ifdef USE_CEMI_SERVER
        &_cemiServerObject,  // next  cEMI Server Object
#endif
#ifdef KNX_LTE_ROUTING
        &_lteObj,            // last  LTE Address Routing Table Object: appended, the indices before it stay
#endif
    };
    static_assert(sizeof(objects) / sizeof(objects[0]) <= KNX_MAX_INTERFACE_OBJECTS, "PID_IO_LIST is too short");
    interfaceObjects(objects, sizeof(objects) / sizeof(objects[0]));
}

InterfaceObject* Bau091A::getInterfaceObject(ObjectType objectType, uint16_t objectInstance)
{
#ifdef KNX_ROUTER_OBJECT_SECONDARY
    // Router Object instance 2 = secondary side (AN192 2.3.1 p.21 for 091Ah with Security Proxy; AN195 2.8.4.1.3 p.38)
    if (objectType == OT_ROUTER && objectInstance == 2)
        return &_routerObjSecondary;
#endif
    // Every other object has one instance: 1 names it, 0 is reserved and taken as 1 (03_06_03 4.1.7.3.1 p.105)
    if (objectInstance > 1)
        return nullptr;

    switch (objectType)
    {
        case OT_DEVICE:
            return &_deviceObj;
        case OT_ROUTER:
            return &_routerObj;
        case OT_APPLICATION_PROG:
            return &_appProgram;
        case OT_IP_PARAMETER:
            return &_ipParameters;
#ifdef USE_DATASECURE
        case OT_SECURITY:
            return &_secIfObj;
#endif
#ifdef USE_CEMI_SERVER
        case OT_CEMI_SERVER:
            return &_cemiServerObject;
#endif
#ifdef KNX_LTE_ROUTING
        case OT_LTE_ADDR_ROUTING_TABLE:
            return &_lteObj;
#endif
        default:
            return nullptr;
    }
}

void Bau091A::doMasterReset(EraseCode eraseCode, uint8_t channel)
{
    // Common SystemB objects
    BauSystemBCoupler::doMasterReset(eraseCode, channel);

    _ipParameters.masterReset(eraseCode, channel);
    _routerObj.masterReset(eraseCode, channel);
    if (eraseCode == EraseCode::FactoryReset || eraseCode == EraseCode::FactoryResetWithoutIA)
        _routerObj.resetCouplServControl(); // ex-factory state (03_05_02 3.7.1.2 p.82)
#ifdef KNX_LTE_ROUTING
    _lteObj.masterReset(eraseCode, channel);
#endif
#ifdef KNX_SEGMENT_COUPLER
    _segmentCoupler.masterReset(eraseCode);
#endif
#ifdef KNX_SECURITY_PROXY
    _extendedRouting.masterReset(eraseCode);
    _securityProxy.masterReset(eraseCode);
#ifdef KNX_LTE_ROUTING
    _zoneKeys.masterReset(eraseCode);
#endif
#endif
}

bool Bau091A::enabled()
{
    return _dlLayerPrimary.enabled() && _dlLayerSecondary.enabled();
}

void Bau091A::enabled(bool value)
{
    _dlLayerPrimary.enabled(value);
    _dlLayerSecondary.enabled(value);

    // ToDo change frame repitition in the TP layer - but default is ok.
    //_dlLayerSecondary.setFrameRepetition(3,3);
}

// Rebuild the KNXnet/IP endpoint after the IP interface changed, so the device keeps answering
// SEARCH_REQUEST for its whole operational life.
bool Bau091A::networkChanged(bool afterOutage)
{
    return _dlLayerPrimary.networkChanged(afterOutage);
}

void Bau091A::loop()
{
    // First, so the first telegram after the start already meets the ETS rules; ends expired temporary rules.
    _routeRules.loop(millis());
    // The secondary socket follows the IP SBC routing mode, which expires 20 s after the enable (03_05_01 4.5.16.1.1).
    _dlLayerPrimary.enableSystemBroadcast(_routerObj.isIpSbcRoutingEnabled());
#ifdef KNX_IP_SECURE_ROUTING
    if (_srtStartDue || _srtKeyWait)
        loopSecureRouting();
#endif

    _dlLayerPrimary.loop();
#ifdef KNX_TCP
    _dlLayerPrimary.loopTcp(); // KNXnet/IP over TCP (03_08_02 8.4.3)
#endif
    // PID 71 picks the forwarding rule of the queue to TP (03_08_05 3.7.2 p.13); the IP queue reads it itself.
    _dlLayerSecondary.getTPUart().setTxOrder(_ipParameters.priorityFifo() ? TPUart::TxOrder::Priority : TPUart::TxOrder::Fifo);
    _dlLayerSecondary.loop();
    _dlLayerPrimary.loopRoutingBusy(_dlLayerSecondary.transmitQueueSize());
    BauSystemBCoupler::loop();
#ifdef KNX_TUNNELING
    _ipTunnelServer.loop();
#endif
    updateDeviceState();
    _dlLayerPrimary.loopLostMessage(); // after updateDeviceState(): the report carries the current PID 69
    loopSna();
#ifdef KNX_SEGMENT_COUPLER
    _segmentCoupler.loop();
    sendDueCouplerScans();
#endif
#ifdef KNX_SECURITY_PROXY
    _extendedRouting.loop();
#endif
}

// PID_KNXNETIP_DEVICE_STATE (03_08_03 2.5.20): KNX fault = the TP secondary side. Non-blocking: on an edge one
// queued datagram per open device management connection.
void Bau091A::updateDeviceState()
{
    const bool changed = _ipParameters.updateDeviceState(_dlLayerSecondary.getTPUart().busOperational());
    if (!changed)
        return;
#ifdef KNX_TUNNELING
    const uint8_t state = _ipParameters.deviceState();
    _cemiServer.propertyInfoIndication(OT_IP_PARAMETER, 1, PID_KNXNETIP_DEVICE_STATE, &state, 1);
#endif
    // PID_MEDIUM_STATUS (03_05_01 4.5.4 p.91-92): bit 0 = communication on TP impossible, the KNX fault of PID 69; under
    // EN_SUBLINE_STATUS one NM_NetworkParameter_Write_R per change through the other medium interface (IP), broadcast, hop
    // count of the Network Layer.
    uint8_t medium = (_ipParameters.deviceState() & IpParameterObject::DeviceStateKnxFault) ? 0x01 : 0x00;
    uint8_t current = 0;
    Property* prop = _routerObj.property(PID_MEDIUM_STATUS);
    if (prop != nullptr)
        prop->read(current);
    if (prop == nullptr || current == medium)
        return;
    uint8_t one = 1;
    _routerObj.writeProperty(PID_MEDIUM_STATUS, 1, &medium, one);
    if (_routerObj.couplServControl() & RouterObject::kSublineStatus)
        networkParameterWriteOn(0, false, OT_ROUTER, PID_MEDIUM_STATUS, medium);
}

void Bau091A::networkParameterWriteOn(uint8_t side, bool hopCountZero, uint16_t objectType, uint8_t propertyId, uint8_t value)
{
    static const SecurityControl plain = {false, DataSecurity::None};
    _netLayer.broadcastOnlyOn(side, hopCountZero);
    applicationLayer().networkParameterWriteRequest(NetworkLayerParameter, plain, objectType, propertyId, &value, 1);
    _netLayer.broadcastOnlyOn(NetworkLayerCoupler::kBothInterfaces);
}

// SNA read, server side (03_05_03 2.4.3.2 p.23-24): under EN_SNA_READ a router m.n.0 answers on the side of the request only, hop
// count 0, test_result after Table 3; a coupler with a device address (Repeater, Bridge) and 0.0.0 do not answer.
bool Bau091A::snaReadIndication(Priority priority, const SecurityControl& secCtrl, uint16_t objectType, uint8_t propertyId, const uint8_t* testInfo,
                                uint16_t testInfoLength)
{
    if (objectType != OT_DEVICE || propertyId != PID_SUBNET_ADDR)
        return false;
    const uint16_t ia = _deviceObj.individualAddress();
    if (testInfoLength != 1 || testInfo[0] != 0x00 || (ia & 0x00FF) != 0 || ia == 0 || !(_routerObj.couplServControl() & RouterObject::kSnaRead))
        return true;
    const uint8_t side = _netLayer.broadcastInterface();
    const uint8_t sna = ia >> 8;
    uint8_t result = sna; // secondary side: m.n
    if (side == 0)
    {
        if ((sna & 0x0F) != 0 && (sna & 0xF0) != 0)
            return true; // line coupler m.n.0: no response on the primary side
        result = 0x00;   // backbone coupler m.0.0 or line coupler 0.n.0 on the backbone line
    }
    _netLayer.broadcastOnlyOn(side, true);
    applicationLayer().networkParameterReadResponse(priority, NetworkLayerParameter, secCtrl, OT_DEVICE, PID_SUBNET_ADDR, testInfo, 1, &result,
                                                    1);
    _netLayer.broadcastOnlyOn(NetworkLayerCoupler::kBothInterfaces);
    return true;
}

#ifndef KNX_SNA_HEARTBEAT_MS
#define KNX_SNA_HEARTBEAT_MS 86400000UL // "cyclically every 24 hour" (03_05_03 2.4.6 p.26)
#endif

void Bau091A::loopSna()
{
    const uint16_t ia = _deviceObj.individualAddress();
    const uint8_t control = _routerObj.couplServControl();
    if (!_snaStarted)
    {
        _snaStarted = true;
        _snaIa = ia;
        _snaHeartbeatDue = millis() + KNX_SNA_HEARTBEAT_MS;
        _snaPowerUpPending = (control & RouterObject::kSnaUpdateWrite) != 0; // 2.4.5 p.25-26, the optional extension of 2.4.4
    }
    if (_snaPowerUpPending && _dlLayerSecondary.getTPUart().busOperational())
    {
        _snaPowerUpPending = false;
        sendSnaUpdate();
    }
    if (ia != _snaIa)
    {
        _snaIa = ia;
        if (control & RouterObject::kSnaUpdateWrite)
            sendSnaUpdate(); // SNA update on IA change (2.4.4 p.25)
    }
    if ((int32_t)(millis() - _snaHeartbeatDue) >= 0)
    {
        _snaHeartbeatDue += KNX_SNA_HEARTBEAT_MS;
        if (control & RouterObject::kSnaHeartbeat)
            sendSnaUpdate(); // SNA heartbeat (2.4.6 p.26)
    }
}

void Bau091A::sendSnaUpdate()
{
    const uint16_t ia = _deviceObj.individualAddress();
    if ((ia & 0x00FF) != 0 || ia == 0)
        return; // only a router m.n.0 has an SNA to hand out
    networkParameterWriteOn(1, true, OT_DEVICE, PID_SUBNET_ADDR, (uint8_t)(ia >> 8));
}

// A tunnelled frame for IP is queued while the queue takes it, also in a ROUTING_BUSY pause (03_08_05 3.7.1 p.13). An individual
// frame only IP carries (kept off TP by KNX_TUNNELING_STRICT_TOPOLOGY, not for a tunnel) is refused when it neither fits nor
// casts off a queued one of a lower priority (3.7.3 p.13); not counted in PID 72.
bool Bau091A::refuseTunnelFrameToIp(CemiFrame& frame)
{
#if defined(KNX_TUNNELING) && defined(KNX_SEGMENT_COUPLER)
    // A Segment Coupler ignores a frame for beyond its segment under PHYS_FRAME_LOCK, also one of its additional IAs (AN195
    // 2.3.3.2.2.3 p.13): refused here, so the tunnel client gets a negative L_Data.con instead of the positive one of a routed frame.
    if (frame.addressType() == IndividualAddress && (_deviceObj.individualAddress() & 0x00FF) != 0 && !_netLayer.handMode().passIndividual())
    {
        uint8_t sub = LCCONFIG::PHYS_FRAME_ROUT;
        Property* subProp = _routerObj.property(PID_SUB_LCCONFIG);
        if (subProp)
            subProp->read(sub);
        const uint16_t dst = frame.destinationAddress();
        if ((sub & LCCONFIG::PHYS_FRAME) == LCCONFIG::PHYS_FRAME_LOCK && dst != _deviceObj.individualAddress() &&
            _dlLayerSecondary.isRoutedPA(dst) && !_dlLayerSecondary.isTunnelingPA(dst))
            return true;
    }
#endif
#if defined(KNX_TUNNELING) && defined(KNX_TUNNELING_STRICT_TOPOLOGY)
    const uint16_t destination = frame.destinationAddress();
    if (frame.addressType() == GroupAddress || frame.hopCount() == 0 || !_dlLayerSecondary.isRoutedPA(destination)
        || _dlLayerSecondary.isTunnelingPA(destination) || _appProgram.applicationStopped()
        || _dlLayerPrimary.indicationAdmits(_dlLayerSecondary.isTunnelingPA(frame.sourceAddress()), frame.priority()))
        return false;
    // Same decision as NetworkLayerCoupler::routeDataIndividual() for a frame from TP.
    uint8_t lcconfig = LCCONFIG::PHYS_FRAME_ROUT;
    Property* prop_lcconfig = _routerObj.property(PID_SUB_LCCONFIG);
    if (prop_lcconfig)
        prop_lcconfig->read(lcconfig);
    const uint8_t physFrame = lcconfig & LCCONFIG::PHYS_FRAME;
    return physFrame == LCCONFIG::PHYS_FRAME_UNLOCK || _netLayer.handMode().passIndividual() // manual operation routes it
        || (physFrame != LCCONFIG::PHYS_FRAME_LOCK && _netLayer.isRoutedIndividualAddress(destination, 1));
#else
    (void)frame;
    return false;
#endif
}

#ifdef KNX_LTE_ROUTING
TPAckType Bau091A::isAckRequired(uint16_t address, bool isGrpAddr, uint8_t eff)
#else
TPAckType Bau091A::isAckRequired(uint16_t address, bool isGrpAddr)
#endif
{
    // called from TpUartDataLinkLayer
    TPAckType ack = TPAckType::AckReqNone;
    int8_t routed = -1; // routing decision for this frame once taken, so the BUSY check below does not take it again

    uint8_t lcconfig = LCCONFIG::PHYS_FRAME_ROUT | LCCONFIG::PHYS_REPEAT | LCCONFIG::BROADCAST_REPEAT | LCCONFIG::GROUP_IACK_ROUT | LCCONFIG::PHYS_IACK_NORMAL; // default value from spec. in case prop is not availible.
    Property* prop_lcconfig = _routerObj.property(PID_SUB_LCCONFIG);
    if (prop_lcconfig) // guard the pointer (the default lcconfig is always non-zero) -> no null-deref if the property is absent
        prop_lcconfig->read(lcconfig);

    if (isGrpAddr)
    {
#ifdef KNX_LTE_ROUTING
        // LTE-HEE is multicast zone addressed, zone 0000h too (03_02_02 Figure 34 p.30, 03_03_03 2.4.2.3 p.12): GROUP_IACK_ROUT (03_05_01
        // 4.5.5 p.93) follows the LTE table routing condition for frames from TP (03_03_03 2.4.2.4.5.3 p.19), as NetworkLayerCoupler routes
        if (eff != 0)
        {
            routed = _lteObj.isRouted(eff, address, false);
            ack = (routed || !(lcconfig & LCCONFIG::GROUP_IACK_ROUT)) ? TPAckType::AckReqAck : TPAckType::AckReqNone;
        }
        else
#endif
        // ACK for broadcasts
        if (address == 0)
        {
            ack = TPAckType::AckReqAck;
        }
        else
        {
            if(lcconfig & LCCONFIG::GROUP_IACK_ROUT)
            {
                // is group address in filter table? ACK if yes, No if not
                routed = _netLayer.isRoutedGroupAddress(address, 1);
                if(routed)
                    ack = TPAckType::AckReqAck;
                else
                    ack = TPAckType::AckReqNone;
            }
            else
            {
                // all are ACKED
                ack = TPAckType::AckReqAck;
            }
        }
#ifdef KNX_TUNNELING
        if(_ipTunnelServer.isSentToTunnel(address, isGrpAddr))
            ack = TPAckType::AckReqAck;
#endif
    }
    else
    {
        uint8_t physIack = lcconfig & LCCONFIG::PHYS_IACK;
        // Manual operation routes these frames: a configured NACK would reject what it passes on, so the topology rule applies.
        if (physIack == LCCONFIG::PHYS_IACK_NACK && _netLayer.handMode().passIndividual())
            physIack = LCCONFIG::PHYS_IACK_NORMAL;
        if(physIack == LCCONFIG::PHYS_IACK_ALL)
            ack = TPAckType::AckReqAck;
        else if(physIack == LCCONFIG::PHYS_IACK_NACK)
            ack = TPAckType::AckReqNack;
        else
        {
#ifdef KNX_SEGMENT_COUPLER
            // A Segment Coupler acknowledges as it routes (AN195 2.3.3.2.2.3 p.13): PHYS_FRAME_LOCK ignores totally (no ACK),
            // PHYS_FRAME_UNLOCK routes or ignores acknowledged. A coupler with device address 0 keeps the topology rule here
            // (03_03_03 2.4.2.4.5.1 p.15); manual operation keeps it as well.
            const uint8_t physFrame = lcconfig & LCCONFIG::PHYS_FRAME;
            if ((physFrame == LCCONFIG::PHYS_FRAME_LOCK || physFrame == LCCONFIG::PHYS_FRAME_UNLOCK) &&
                (_deviceObj.individualAddress() & 0x00FF) != 0 && !_netLayer.handMode().passIndividual())
                routed = physFrame == LCCONFIG::PHYS_FRAME_UNLOCK;
            else
#endif
            routed = _netLayer.isRoutedIndividualAddress(address, 1);
            if(routed || address == _deviceObj.individualAddress()) // Also ACK for our own individual address
                ack = TPAckType::AckReqAck;
            else
                ack = TPAckType::AckReqNone;
        }

#ifdef KNX_TUNNELING
        // PID 53 entries without an open tunnel are acknowledged too (03_08_04 2.2.2 p.7); cached KNX_TUNNELING scan
        if(_ipTunnelServer.isSentToTunnel(address, isGrpAddr) || _ipTunnelServer.isConfiguredTunnelPa(address))
            ack = TPAckType::AckReqAck;
#endif

    }
    // Coupler data link behaviour: a frame bound for IP is acknowledged BUSY while a received ROUTING_BUSY holds sending back.
    // Checked last and only while paused: the routing decision costs nothing in the normal acknowledge path.
    if (ack == TPAckType::AckReqAck && _dlLayerPrimary.routingPaused() && (isGrpAddr || address != _deviceObj.individualAddress()))
    {
        if (routed < 0)
            routed = isGrpAddr ? (address == 0 ? !(lcconfig & LCCONFIG::BROADCAST_LOCK) : _netLayer.isRoutedGroupAddress(address, 1))
                               : _netLayer.isRoutedIndividualAddress(address, 1);
        if (routed)
            ack = TPAckType::AckReqBusy;
    }
    return ack;
}

// Basic Restart after M_Reset.req (03_05_02 3.7.1.1.1): transport connection and all KNXnet/IP connections closed,
// changed KNXnet/IP parameters (PID 66, PID 67) applied.
void Bau091A::softRestart()
{
    BauSystemBCoupler::softRestart();
    _counters.resetPropertyCounters(); // a Basic Restart resets the communication system (03_05_02 3.7.1.1.1 p.78)
#ifdef KNX_TCP
    _dlLayerPrimary.closeAllTcp(); // M_Reset closes every KNX TCP connection (03_08_02 8.4.3.2d p.44)
#endif
#ifdef KNX_TUNNELING
    _ipTunnelServer.closeAllTunnels();
#endif
    _dlLayerPrimary.reinitialise();
}

// 224.0.0.0-239.255.255.255 without 224.0.0.0/24, which lwIP refuses (as IpDataLinkLayer::enabled())
static bool usableMulticast(const uint8_t* ip)
{
    return ip[0] >= 224 && ip[0] <= 239 && !(ip[0] == 224 && ip[1] == 0 && ip[2] == 0);
}

void Bau091A::routingMulticastAddress(const uint8_t* ipDoA)
{
    // PID 66 always exists here: IpParameterObject (KNX_IS_ROUTER) creates it as DataProperty
    const uint32_t group = ((uint32_t)ipDoA[0] << 24) | ((uint32_t)ipDoA[1] << 16) | ((uint32_t)ipDoA[2] << 8) | ipDoA[3];
    _ipParameters.property(PID_ROUTING_MULTICAST_ADDRESS)->write(group);
    _memory.scheduleSave(); // PID 66 is written to NVM about 5 s later (Memory::loop())
    _dlLayerPrimary.changeRoutingGroup(group);
}

// 03_03_07 4.3.5.3.4 Figure 31 p.41: the device with this serial number takes the 4 octet domain address as its routing multicast address.
// Applied at once, the client retries for 60 s.
void Bau091A::domainAddressSerialNumberWriteIpIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, const uint8_t* ipDoA,
                                                         const uint8_t* knxSerialNumber)
{
    // PID 11 always exists here: DeviceObject creates it as DataProperty.
    if (memcmp(knxSerialNumber, _deviceObj.propertyData(PID_SERIAL_NUMBER), 6) != 0)
        return;
#ifdef KNX_ACCESS_POLICY
    // 4 octet DoA 3FF/00C (AN193 2.2.4.1 p.6): with Security Mode on only the Tool Key A+C; the service has no response
    if (!accessPermitted(Policy::ToolOnSec, secCtrl, AccessType::Write))
        return;
#endif
#ifdef USE_DATASECURE
    // Tool Key A only: dropped (TSSK 2.4.9 p.174); AN193 2.2.4.1 p.6 allows it, the MaC sends it encrypted (03_05_02 2.13 step 3 p.26)
    if (secCtrl.toolAccess && secCtrl.dataSecurity == DataSecurity::Auth)
        return;
#endif
    if (!usableMulticast(ipDoA))
        return;
    routingMulticastAddress(ipDoA);
#ifdef KNX_IP_SECURE_ROUTING
    // routing security off only for the client of a PID 94 write, Tool Key A+C (15D/15D; TSSK 2.4.17 p.184); others move the address only
    if (secCtrl.toolAccess && secCtrl.dataSecurity == DataSecurity::AuthConf)
        routingSecurityVersion(0x00);
#endif
}

#if defined(USE_DATASECURE) && defined(KNX_IP_SECURE_ROUTING)
// 03_03_07 4.3.5.3.4 Figure 32 p.42: multicast address, Routing Security Version, Backbone Key, taken as a whole or not at all, with the
// effect of a PID 91 and a PID 94 write (03_08_09 2.3.1.2.3 p.38). Access Policy 00C/00C (AN193 2.2.4.1 p.6): Tool Key A+C only.
void Bau091A::domainAddressSerialNumberWriteIpSecureIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl,
                                                               const uint8_t* ipSecureDoA, const uint8_t* knxSerialNumber)
{
    if (memcmp(knxSerialNumber, _deviceObj.propertyData(PID_SERIAL_NUMBER), 6) != 0)
        return;
    if (!accessPermitted(Policy::ToolOnly, secCtrl, AccessType::Write))
        return;
    // version 01h only: any other ignores the frame (TSSK 2.4.19 p.186), 00h as well, a 21 octet write carries a key
    if (ipSecureDoA[4] != 0x01 || !usableMulticast(ipSecureDoA))
        return;
    uint8_t key[16];
    memcpy(key, ipSecureDoA + 5, sizeof(key));
    uint8_t count = 1;
    _ipParameters.writeProperty(PID_BACKBONE_KEY, 1, key, count); // the PID 91 write: change report, key store, mc_timer rules
    KnxCrypto::secureZero(key, sizeof(key));
    routingMulticastAddress(ipSecureDoA);
    routingSecurityVersion(0x01);
    uint8_t mode[3] = {0x00, 0x00, 0x01}; // PID 51 WriteServiceID 00h, Security Mode on (TSSK 2.4.18 p.185)
    uint8_t result[2] = {};
    uint8_t resultLength = sizeof(result);
    _secIfObj.command(PID_SECURITY_MODE, mode, sizeof(mode), result, resultLength);
}
#endif

// 03_02_06 4.3.5.3.2: the serial number via A_NetworkParameter_Read in broadcast mode, only in programming mode.
void Bau091A::networkParameterReadIndication(Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint16_t objectType,
                                             uint8_t propertyId, const uint8_t* testInfo, uint16_t testInfoLength)
{
#ifdef KNX_SEGMENT_COUPLER
    if (couplerScanIndication(priority, secCtrl, objectType, propertyId, testInfo, testInfoLength))
        return;
#endif
    if (snaReadIndication(priority, secCtrl, objectType, propertyId, testInfo, testInfoLength))
        return;
    if (objectType != OT_DEVICE || propertyId != PID_SERIAL_NUMBER || testInfoLength < 1 || testInfo[0] != 0x01 || !_deviceObj.progMode())
        return;
    // Random wait 0 to 10 x Tmedia (03_03_07 3.2.6 p.25), Tmedia of TP1 = 20 ms (03_05_02 Table 2); KNX IP defines none.
    deferNetworkParameterResponse(false, priority, hopType, secCtrl, objectType, propertyId, testInfo, testInfoLength, 200);
}

void Bau091A::networkParameterReadIndividualIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                                       uint16_t objectType, uint8_t propertyId)
{
    // 03_03_07 3.2.6 Table 2 p.26: no network parameter is read point to point, so each request gets the negative response:
    // a known object_type with PID FFh, an unknown one FFFFh/FFh
    (void)hopType;
    (void)propertyId;
    const bool known = getInterfaceObject((ObjectType)objectType, 1) != nullptr;
    applicationLayer().networkParameterReadIndividualResponse(priority, asap, secCtrl, known ? objectType : 0xFFFF, 0xFF);
}

// The filter table window of 03_05_01 5.2.1.2 p.311 (Management template 2.22-2.23: 0200h-21FFh accessible, from 2200h protected); a range
// that leaves it fails as a whole, read and write (03_03_07 3.6.2 p.134, 3.6.3 p.136)
static bool inFilterTable(uint16_t memoryAddress, uint8_t number)
{
    return memoryAddress >= kFilterTableAddr && (uint32_t)memoryAddress + number <= kFilterTableAddr + kFilterTableSize;
}

void Bau091A::memoryRoutingTableReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                                               uint16_t memoryAddress)
{
    BauSystemB::memoryRoutingTableReadIndication(priority, hopType, asap, secCtrl, inFilterTable(memoryAddress, number) ? number : 0, memoryAddress);
}

void Bau091A::memoryRoutingTableWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                                                uint16_t memoryAddress, uint8_t* data)
{
    BauSystemB::memoryRoutingTableWriteIndication(priority, hopType, asap, secCtrl, inFilterTable(memoryAddress, number) ? number : 0, memoryAddress,
                                                  data);
}

void Bau091A::routerStatusReadIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl)
{
#ifdef KNX_ACCESS_POLICY
    if (!accessPermitted(Policy::Default, secCtrl, AccessType::Read))
        return;
#endif
    // 09_03 4.1.1.3 p.61: low nibble main line to sub line, high nibble sub line to main line, 3 normal, 2 block, 1 free; the group
    // handling up to 6FFFh of PID_MAIN_LCGRPCONFIG / PID_SUB_LCGRPCONFIG holds the same codes (03_05_01 4.5.6 p.93-94)
    uint8_t mainToSub = LCGRPCONFIG::GROUP_6FFFROUTE, subToMain = LCGRPCONFIG::GROUP_6FFFROUTE;
    _routerObj.property(PID_MAIN_LCGRPCONFIG)->read(mainToSub);
    _routerObj.property(PID_SUB_LCGRPCONFIG)->read(subToMain);
    applicationLayer().routerStatusReadResponse(AckRequested, priority, hopType, asap, secCtrl,
                                                (uint8_t)((subToMain & 0x03) << 4 | (mainToSub & 0x03)));
}

bool Bau091A::configured()
{
    // _configured is set to true initially, if the device was configured with ETS it will be set to true after restart
    
    if (!_configured)
        return false;
    
    // Loaded with a table: the ex-works default (Loaded, no table) is not configured
    _configured = _routerObj.filterTableData() != nullptr;
#ifdef USE_DATASECURE
    _configured &= _secIfObj.loadState() == LS_LOADED;
#endif
    
    return _configured;
}

IpDataLinkLayer* Bau091A::getPrimaryDataLinkLayer() {
    return (IpDataLinkLayer*)&_dlLayerPrimary;
}

TpUartDataLinkLayer* Bau091A::getSecondaryDataLinkLayer() {
    return (TpUartDataLinkLayer*)&_dlLayerSecondary;
}

#ifdef OPENKNX_FTC_CLIENT
uint16_t Bau091A::ftcTxQueueSize() {
    // Read-only depth of the TP transmit FIFO (Transmitter::queueSize() -> _queue.size()). No TX
    // logic is touched -- the fast-transfer pump uses this only to pace itself against the driver.
    return (uint16_t)_dlLayerSecondary.getTPUart().getTransmitter().queueSize();
}
#endif
#ifdef KNX_IP_SECURE_ROUTING
void Bau091A::routingSecurityVersion(uint8_t version)
{
    uint8_t command[4] = {0x00, 0x00, 0x05, version}; // reserved, WriteServiceID 00h, family routing, version
    uint8_t result[4] = {};
    uint8_t resultLength = sizeof(result);
    _ipParameters.command(PID_SECURED_SERVICE_FAMILIES, command, sizeof(command), result, resultLength);
}

bool Bau091A::secureRouting(const uint8_t backboneKey[16], uint16_t latencyTolerance, uint8_t syncLatencyFraction, bool secured, bool powerUp)
{
    KnxIpSecureRouting& unit = _dlLayerPrimary.secureRouting();
    unit.backboneKey(backboneKey); // a different key while running is E11 (03_08_09 2.2.2.3.2.3 p.18)
    unit.latencyTolerance(latencyTolerance);
    unit.syncLatencyFraction(syncLatencyFraction);
    return _dlLayerPrimary.routingSecured(secured, powerUp);
}

void Bau091A::applySecureRouting(bool powerUp)
{
    uint8_t key[16];
    const bool hasKey = _ipParameters.storedKey(PID_BACKBONE_KEY, 1, key); // written or loaded, not the ex-factory zero
    const bool secured = _ipParameters.securedFamilyVersion(Routing) != 0;
    uint16_t latency = KnxIpSecureRouting::DefaultLatencyTolerance;
    uint8_t fraction = KnxIpSecureRouting::DefaultSyncLatencyFraction;
    Property* prop = _ipParameters.property(PID_MULTICAST_LATENCY_TOLERANCE);
    if (prop != nullptr)
        prop->read(latency);
    prop = _ipParameters.property(PID_SYNC_LATENCY_FRACTION);
    if (prop != nullptr)
        prop->read(fraction);
    // secured without a written or loaded PID 91 (new device, factory reset, restored before the key is loaded): fail closed,
    // the ex-factory zero key (2.3.1.2.3 p.37) is no stand-in
    _srtKeyWait = secured && !hasKey;
    secureRouting(hasKey ? key : nullptr, latency, fraction, secured, powerUp);
    KnxCrypto::secureZero(key, sizeof(key));
}

void Bau091A::loopSecureRouting()
{
    if (_srtStartDue)
    {
        _srtStartDue = false;
        applySecureRouting(true);
        return;
    }
    uint8_t key[16];
    if (_ipParameters.storedKey(PID_BACKBONE_KEY, 1, key))
    {
        _srtKeyWait = false;
        _dlLayerPrimary.secureRouting().backboneKey(key); // the data link layer starts the unit, as power-up if still due
    }
    KnxCrypto::secureZero(key, sizeof(key));
}

// 03_08_09 2.3.1 p.37-45: PID 94 reports the family as index; a factory reset reports PID 91 after PID 94 is cleared
void Bau091A::secureChanged(void* context, PropertyID id, uint8_t index)
{
    Bau091A* self = static_cast<Bau091A*>(context);
    if (id == PID_BACKBONE_KEY || id == PID_MULTICAST_LATENCY_TOLERANCE || id == PID_SYNC_LATENCY_FRACTION ||
        (id == PID_SECURED_SERVICE_FAMILIES && index == Routing))
        self->applySecureRouting(false);
    if (self->_secureChangeNext != nullptr)
        self->_secureChangeNext(self->_secureChangeNextCtx, id, index);
}
#endif
#ifdef KNX_TCP
void Bau091A::beforePlatformRestart()
{
    _dlLayerPrimary.closeAllTcp(); // A_Restart / Master Reset close every KNX TCP connection (03_08_02 8.4.3.2d p.44)
}
#endif
#ifdef KNX_SEGMENT_COUPLER
// PID_SEGMENT_STATUS bit 0 (AN195 2.4.2.4.3 p.27): primary = the KNXnet/IP endpoint, secondary = the TP1 bus.
bool Bau091A::segmentCommunicationImpossible(void* ctx, uint8_t side)
{
    Bau091A* bau = static_cast<Bau091A*>(ctx);
    if (side == 1)
        return !bau->_dlLayerPrimary.enabled();
    return !bau->_dlLayerSecondary.getTPUart().busOperational();
}

bool Bau091A::couplerScanIndication(Priority priority, const SecurityControl& secCtrl, uint16_t objectType, uint8_t propertyId, const uint8_t* testInfo,
                                    uint16_t testInfoLength)
{
    if (objectType != OT_ROUTER || propertyId != PID_OBJECT_TYPE || testInfoLength < 1)
        return false;

    if (testInfo[0] == 0x00)
    {
        // NM_Coupler_Scan_LocalSubnetwork (03_05_02 2.23.5 p.64): test_result = 0006h, hop count of the Network Layer.
        // 2.23.5.2 p.65: with more than one Router Object one single response, on the interface of the request.
        if (testInfoLength == 1)
        {
            const uint8_t result[2] = {0x00, (uint8_t)OT_ROUTER};
            _netLayer.broadcastOnlyOn(_netLayer.broadcastInterface());
            applicationLayer().networkParameterReadResponse(priority, NetworkLayerParameter, secCtrl, OT_ROUTER, PID_OBJECT_TYPE,
                                                            testInfo, 1, result, sizeof(result));
            _netLayer.broadcastOnlyOn(NetworkLayerCoupler::kBothInterfaces);
        }
        return true;
    }

    // NM_Coupler_Scan_Directed (AN195 2.5.1.3.2 p.30-31): test_info 01h, random wait time, hcr; reserved bits != 0 -> ignore.
    if (testInfo[0] != 0x01 || testInfoLength != 3 || (testInfo[2] & 0xFE) != 0)
        return true;
    const uint8_t side = _netLayer.broadcastInterface() == 0 ? 0 : 1;
    CouplerScanResponse& r = _couplerScan[side];
    if (r.pending)
        return true; // a repeat while waiting: implementation specific (p.31), the first one stays
    // Random time from 0 to random_wait_time seconds, spread by the serial number and the arrival time.
    const uint8_t* sn = _deviceObj.propertyData(PID_SERIAL_NUMBER);
    uint32_t seed = millis();
    for (uint8_t i = 0; i < 6; i++)
        seed = (seed << 5) ^ (seed >> 27) ^ sn[i];
    const uint32_t hash = seed * 2654435761u;
    r.dueAt = millis() + (uint32_t)(((uint64_t)hash * ((uint32_t)testInfo[1] * 1000u + 1u)) >> 32);
    memcpy(r.testInfo, testInfo, sizeof(r.testInfo));
    r.secCtrl = secCtrl;
    r.priority = priority;
    r.pending = true;
    return true;
}

void Bau091A::sendDueCouplerScans()
{
    for (uint8_t side = 0; side < 2; side++)
    {
        CouplerScanResponse& r = _couplerScan[side];
        if (!r.pending || (int32_t)(millis() - r.dueAt) < 0)
            continue;
        r.pending = false;
        // test_result: object index primary, secondary, PID_COUPLER_TYPE, Rx side 1h/2h (AN195 2.5.1.3.1 p.29).
        uint8_t result[4] = {0xFF, 0xFF, _segmentCoupler.couplerType(), (uint8_t)(side + 1)};
        for (uint8_t idx = 0;; idx++)
        {
            InterfaceObject* obj = BauSystemB::getInterfaceObject(idx);
            if (obj == nullptr)
                break;
            if (obj == &_routerObj)
                result[0] = idx;
            else if (obj == &_routerObjSecondary)
                result[1] = idx;
        }
        // On the side of reception only, as 03_05_02 2.23.5.2 p.65 requires for the local scan; AN195 does not name the side.
        _netLayer.broadcastOnlyOn(side, r.testInfo[2] == 0); // hcr 0: hop count 0 (AN195 2.3.4 p.14)
        applicationLayer().networkParameterReadResponse(r.priority, NetworkLayerParameter, r.secCtrl,
                                                        OT_ROUTER, PID_OBJECT_TYPE, r.testInfo, sizeof(r.testInfo), result, sizeof(result));
        _netLayer.broadcastOnlyOn(NetworkLayerCoupler::kBothInterfaces);
    }
}

// AN195 2.4.2.1.3 p.17: element 0 of PID_DA_FILTER_TABLE is fixed; A_PropertyExtValue_WriteCon to it gets nr_of_elem 0, the
// requested start_index and E_WRITE_ACCESS_DENIED (= E_ACCESS_READ_ONLY, 3.1 p.39), the unconfirmed write is ignored.
void Bau091A::propertyValueExtWriteIndication(Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                              ObjectType objectType, uint16_t objectInstance, uint16_t propertyId, uint8_t numberOfElements,
                                              uint16_t startIndex, uint8_t* data, uint8_t length, bool confirmed)
{
    if (startIndex == 0 && propertyId == PID_DA_FILTER_TABLE && getInterfaceObject(objectType, objectInstance) == &_routerObjSecondary)
    {
        if (confirmed)
            applicationLayer().propertyValueExtWriteConResponse(AckRequested, priority, hopType, asap, secCtrl, objectType, objectInstance,
                                                                propertyId, 0, startIndex, ReturnCodes::AccessReadOnly);
        return;
    }
    BauSystemBCoupler::propertyValueExtWriteIndication(priority, hopType, asap, secCtrl, objectType, objectInstance, propertyId,
                                                       numberOfElements, startIndex, data, length, confirmed);
}
#endif
#endif
