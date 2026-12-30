/**
 * @copyright   Copyright (c) 2018-2024, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "ip_parameter_object.h"
#ifdef USE_IP
#include "device_object.h"
#include "platform.h"
#include "bits.h"
#include "data_property.h"
#include "callback_property.h"
#include "route_rules.h"
#ifdef KNX_IP_SECURE
#include <string.h>
#include "function_property.h"
#include "knx_crypto.h"
#ifdef KNX_PROVISIONING_SLOT
#include "provisioning_slot.h"
#endif
#endif

// 224.0.23.12
#define DEFAULT_MULTICAST_ADDR ((uint32_t)0xE000170C)

#ifdef KNX_IP_SECURE
// 03_08_09 2.3.1.4.3 p.39: hash of the empty password, PID 93 entry 1 ex-factory
static const uint8_t kEmptyPasswordHash[16] = {0xE9, 0xC3, 0x04, 0xB9, 0x14, 0xA3, 0x51, 0x75,
                                               0xFD, 0x7D, 0x1C, 0x67, 0x3A, 0xB5, 0x2F, 0xE1};
static constexpr uint16_t kDefaultLatencyTolerance = 2000; // PID 95, 2.3.1.6.3 p.44
static constexpr uint8_t kDefaultSyncLatencyFraction = 0x1A; // PID 96, 2.3.1.7.3 p.45
#endif

IpParameterObject::IpParameterObject(DeviceObject& deviceObject, Platform& platform, KnxIpCounters* counters): _deviceObject(deviceObject),
    _platform(platform), _counters(counters)
{
    Property* properties[] =
    {
        new DataProperty(PID_OBJECT_TYPE, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t)OT_IP_PARAMETER),
        new DataProperty(PID_PROJECT_INSTALLATION_ID, true, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv3, (uint16_t)0x0000), // factory default 0000h (03_08_03 2.5.2 p.8)
        new CallbackProperty<IpParameterObject>(this, PID_KNX_INDIVIDUAL_ADDRESS, true, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv3,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t 
            {
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }
                // TODO: get property of deviceobject and use it
                pushWord(io->_deviceObject.individualAddress(), data);
                return 1;
            },
            [](IpParameterObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t 
            { 
                io->_deviceObject.individualAddress(getWord(data));
                return 1; 
            }),
#ifdef KNX_TUNNELING
        new DataProperty(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, true, PDT_UNSIGNED_INT, KNX_TUNNELING, ReadLv3 | WriteLv3),
        new DataProperty(PID_CUSTOM_RESERVED_TUNNELS_CTRL, true, PDT_UNSIGNED_CHAR, KNX_TUNNELING, ReadLv3 | WriteLv3), // custom propertiy to control the stacks behaviour for reserverd tunnels, not in Spec (PID >= 200)
        new DataProperty(PID_CUSTOM_RESERVED_TUNNELS_IP, true, PDT_UNSIGNED_LONG, KNX_TUNNELING, ReadLv3 | WriteLv3), // custom propertiy to control the stacks behaviour for reserverd tunnels, not in Spec (PID >= 200)
#endif
        new DataProperty(PID_CURRENT_IP_ASSIGNMENT_METHOD, false, PDT_UNSIGNED_CHAR, 1, ReadLv3 | WriteLv3), // maxElements 1: must hold 1 octet so the resolved method (03_08_03 2.5.5) can be stored; 0 rejected every write
        new DataProperty(PID_IP_ASSIGNMENT_METHOD, true, PDT_UNSIGNED_CHAR, 1, ReadLv3 | WriteLv3, (uint8_t)0x04), // DHCP: one method enabled (03_08_03 2.5.6 p.10)
        new DataProperty(PID_IP_CAPABILITIES, true, PDT_BITSET8, 1, ReadLv3 | WriteLv1),    // maxElements 1: must hold 1 octet so the application can store the IP capabilities (0 rejected every write)
        new CallbackProperty<IpParameterObject>(this, PID_CURRENT_IP_ADDRESS, false, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t 
            { 
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                pushInt(htonl(io->_platform.currentIpAddress()), data);
                return 1;
            }),
        new CallbackProperty<IpParameterObject>(this, PID_CURRENT_SUBNET_MASK, false, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t 
            { 
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                pushInt(htonl(io->_platform.currentSubnetMask()), data);
                return 1;
            }),
        new CallbackProperty<IpParameterObject>(this, PID_CURRENT_DEFAULT_GATEWAY, false, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t 
            { 
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                pushInt(htonl(io->_platform.currentDefaultGateway()), data);
                return 1;
            }),
        // Default 0.0.0.0, not "no element": these carry the CONFIGURED address a configuration tool wrote
        // (03_08_03 2.5.11-2.5.13 p.12) and are only used while manual assignment is enabled. Without a
        // default a DataProperty allocates nothing, so a read of element 1 returns 0 elements and the cEMI
        // server answers Void_DP -- a management client cannot tell that from "the property does not exist"
        // and reports it missing. "Not configured" is the VALUE 0.0.0.0.
        // This does grow the saved stream by one element each: DataProperty::save() writes _currentElements
        // and exactly that many elements (saveSize() only reports an upper bound). restore() reads back with
        // the same convention, so the stream stays self-describing and no following object shifts.
        new DataProperty(PID_IP_ADDRESS, true, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv3, (uint32_t)0),
        new DataProperty(PID_SUBNET_MASK, true, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv3, (uint32_t)0),
        new DataProperty(PID_DEFAULT_GATEWAY, true, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv3, (uint32_t)0),
        new CallbackProperty<IpParameterObject>(this, PID_MAC_ADDRESS, false, PDT_GENERIC_06, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t 
            { 
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                io->_platform.macAddress(data);
                return 1;
            }),
        new CallbackProperty<IpParameterObject>(this, PID_SYSTEM_SETUP_MULTICAST_ADDRESS, false, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t 
            { 
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                pushInt(DEFAULT_MULTICAST_ADDR, data);
                return 1;
            }),
#ifdef KNX_IS_ROUTER
        new DataProperty(PID_ROUTING_MULTICAST_ADDRESS, true, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv3, DEFAULT_MULTICAST_ADDR),
#else
        // Non-routing device: the 0.0.0.0 of 03_08_02 §7.5.4.2 is the DIB field, set in the search and
        // description responses. The property itself is unused here, but ETS writes it while programming the
        // individual address: ETS5 with A_PropertyValue_Write, which compares the response with the written
        // value and fails on a 0. So a write is kept in RAM and read back; it starts at 0 after every restart,
        // which keeps the read consistent with the DIB (KNXnet/IP test 4.2.2) whenever nothing wrote it.
        // It must stay a CallbackProperty and must NOT gain save/restore: InterfaceObject walks
        // the WriteEnable properties into one packed stream with no per-object length, the table objects are
        // restored from the same cursor, and the version check compares only the ETS application -- so any
        // change to the number of bytes this property persists misaligns every device already in the field.
        new CallbackProperty<IpParameterObject>(this, PID_ROUTING_MULTICAST_ADDRESS, true, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv3,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }
                pushInt(io->_routingMulticastRam, data);
                return 1;
            },
            [](IpParameterObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t
            {
                // CallbackProperty::write() admits only start 1, count 1 for this one-element property.
                io->_routingMulticastRam = getInt(data);
                return 1;
            }),
#endif
#ifdef KNX_IS_ROUTER
        // 03_08_03 2.5.23-2.5.26: telegram counters of a KNXnet/IP routing device. Read-only, they
        // never wrap, and they read 0 while no counter object is wired in.
        new CallbackProperty<IpParameterObject>(this, PID_QUEUE_OVERFLOW_TO_IP, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0) { pushWord(1, data); return 1; }
                pushWord(io->_counters ? io->_counters->overflowToIp() : 0, data);
                return 1;
            }),
        new CallbackProperty<IpParameterObject>(this, PID_QUEUE_OVERFLOW_TO_KNX, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0) { pushWord(1, data); return 1; }
                pushWord(io->_counters ? io->_counters->overflowToKnx() : 0, data);
                return 1;
            }),
        new CallbackProperty<IpParameterObject>(this, PID_MSG_TRANSMIT_TO_IP, false, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0) { pushWord(1, data); return 1; }
                pushInt(io->_counters ? io->_counters->transmitToIp() : 0, data);
                return 1;
            }),
        new CallbackProperty<IpParameterObject>(this, PID_MSG_TRANSMIT_TO_KNX, false, PDT_UNSIGNED_LONG, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0) { pushWord(1, data); return 1; }
                pushInt(io->_counters ? io->_counters->transmitToKnx() : 0, data);
                return 1;
            }),
        // 03_08_03 2.5.21 Table 4 p.14, routers only: bit 0 PID 72/73, bit 1 PID 74/75 (74 every datagram sent, 75 acknowledged on TP),
        // bit 2 priority/FIFO beside normal FIFO (PID 71); bits 3-4 not implemented.
        new DataProperty(PID_KNXNETIP_ROUTING_CAPABILITIES, false, PDT_UNSIGNED_CHAR, 1, ReadLv3 | WriteLv0, (uint8_t)0x07),
        // 03_08_03 2.5.22 p.15, levels 3/3 (06 Profiles A.4 p.184): 1 = priority/FIFO, 0 = normal FIFO (03_08_05 3.7.2 p.13) for the
        // queues to TP and to IP. Kept in RAM like PID 78: a persisted writable property changes the NVM layout.
        new CallbackProperty<IpParameterObject>(this, PID_PRIORITY_FIFO_ENABLED, true, PDT_BINARY_INFORMATION, 1, ReadLv3 | WriteLv3,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0) { pushWord(1, data); return 1; }
                data[0] = io->_priorityFifo ? 1 : 0;
                return 1;
            },
            [](IpParameterObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t
            {
                if (start != 1 || count != 1 || data[0] > 1)
                    return 0;
                io->_priorityFifo = data[0] == 1;
                return 1;
            }),
        // 03_08_03 2.5.28 p.16, default 100 ms: tw of the ROUTING_BUSY we send, 20..100 ms (03_08_05 p.11). Writable but
        // kept in RAM: a persisted writable property changes the NVM layout and discards the ETS configuration.
        new CallbackProperty<IpParameterObject>(this, PID_ROUTING_BUSY_WAIT_TIME, true, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv3,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0) { pushWord(1, data); return 1; }
                pushWord(io->_busyWaitTime, data);
                return 1;
            },
            [](IpParameterObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t
            {
                if (start != 1 || count != 1)
                    return 0;
                const uint16_t tw = getWord(data);
                if (tw < 20 || tw > 100)
                    return 0;
                io->_busyWaitTime = tw;
                return 1;
            }),
#else
        // 03_08_03 2.5.28 p.16: mandatory for every KNXnet/IP device; a device without routing sends no ROUTING_BUSY
        // and reports the default 100 ms, read-only (no write callback, not persisted, so the NVM layout stays)
        new CallbackProperty<IpParameterObject>(this, PID_ROUTING_BUSY_WAIT_TIME, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0) { pushWord(1, data); return 1; }
                pushWord(100, data);
                return 1;
            }),
#endif
#ifdef KNX_TUNNELING
        // 03_08_03 2.5.29 p.16-17: read-only, sorted identifiers of the tunnelling IAs; 0 = own IA, n = PID 53 element n.
        new CallbackProperty<IpParameterObject>(this, PID_TUNNELLING_ADDRESSES, false, PDT_UNSIGNED_CHAR, KNX_TUNNELING, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                uint8_t ids[KNX_TUNNELING];
                uint16_t pa[KNX_TUNNELING];
                const uint8_t n = io->tunnellingAddresses(pa, ids);
                if (start == 0) { pushWord(n, data); return 1; }
                if (start > n || count > n - start + 1)
                    return 0;
                for (uint8_t i = 0; i < count; i++)
                    data[i] = ids[start - 1 + i];
                return count;
            }),
#endif
#ifdef KNX_IS_ROUTER
        // Extra routing rules from the ETS project, 6 octets each (route_rules.h); persisted with this object.
        new DataProperty(PID_CUSTOM_ROUTE_RULES, true, PDT_GENERIC_06, RouteRules::kEtsRules, ReadLv3 | WriteLv3),
#endif
        new DataProperty(PID_TTL, true, PDT_UNSIGNED_CHAR, 1, ReadLv3 | WriteLv3, (uint8_t)16),
        new CallbackProperty<IpParameterObject>(this, PID_KNXNETIP_DEVICE_CAPABILITIES, false, PDT_BITSET16, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t 
            { 
                if(start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }

                // 03_08_03 2.5.19 Table 2 p.13. Was hardcoded 0x0001. Same switches as the service
                // families DIB, so property and DIB cannot disagree.
                uint16_t caps = 0;
#ifdef KNX_TUNNELING
                caps |= (1 << 0);   // Device Management
                caps |= (1 << 1);   // Tunnelling
#endif
#ifdef KNX_IS_ROUTER
                caps |= (1 << 2);   // Routing
#endif
#ifdef KNX_IP_SECURE
                caps |= (1 << 6);   // Security (03_08_09 2.6.2.1 p.54)
#endif
                pushWord(caps, data);
                return 1;
            }),
        // 03_08_03 2.5.20 p.14: "shall be implemented by any KNXnet/IP Server". Bit 0 KNX fault, bit 1 IP
        // fault (set after 5 s of failure, cleared when communication resumes -- 3.5.2/3.5.3 p.20). The value
        // is evented: a change is reported with M_PropInfo.ind, which the BAU emits from the change flag.
        // Read-only to a management client (WriteEnable false -> handleMPropWrite answers Read_Only); the
        // write callback exists so the stack itself can set the octet through the generic property path.
        new CallbackProperty<IpParameterObject>(this, PID_KNXNETIP_DEVICE_STATE, false, PDT_UNSIGNED_CHAR, 1, ReadLv3 | WriteLv0,
            [](IpParameterObject* io, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t
            {
                if (start == 0)
                {
                    uint16_t currentNoOfElements = 1;
                    pushWord(currentNoOfElements, data);
                    return 1;
                }
                *data = io->_deviceState;
                return 1;
            },
            [](IpParameterObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t
            {
                if (start == 0)
                    return 1;
                if (io->_deviceState != *data)
                {
                    io->_deviceState = *data;
                    io->_deviceStateChanged = true;
                }
                return 1;
            }),
        new DataProperty(PID_FRIENDLY_NAME, true, PDT_UNSIGNED_CHAR, 30, ReadLv3 | WriteLv3),
#ifdef KNX_IP_SECURE
        // 03_08_09 2.3.1.2-2.3.1.4 p.37-39: keys, never readable (Access Level X/2); not in the KNX memory image
        new CallbackProperty<IpParameterObject>(this, PID_BACKBONE_KEY, true, PDT_GENERIC_16, 1, ReadLv0 | WriteLv2,
            [](IpParameterObject*, uint16_t, uint8_t, uint8_t*) -> uint8_t { return 0; },
            [](IpParameterObject* io, uint16_t, uint8_t, const uint8_t* data) -> uint8_t
            {
                memcpy(io->_backboneKey, data, 16);
                io->_backboneLost = false;
                io->_backboneIsDefault = false;
                io->secureChanged(PID_BACKBONE_KEY, 1);
                return 1;
            }),
        new CallbackProperty<IpParameterObject>(this, PID_DEVICE_AUTHENTICATION_CODE, true, PDT_GENERIC_16, 1, ReadLv0 | WriteLv2,
            [](IpParameterObject*, uint16_t, uint8_t, uint8_t*) -> uint8_t { return 0; },
            [](IpParameterObject* io, uint16_t, uint8_t, const uint8_t* data) -> uint8_t
            {
                memcpy(io->_dac, data, 16);
                io->_dacValid = true;
                io->_dacIsFactory = false;
                io->secureChanged(PID_DEVICE_AUTHENTICATION_CODE, 1);
                return 1;
            }),
        // CallbackProperty::write() keeps start 1.., start + count <= KNX_IP_SECURE_USERS + 1
        new CallbackProperty<IpParameterObject>(this, PID_PASSWORD_HASHES, true, PDT_GENERIC_16, KNX_IP_SECURE_USERS, ReadLv0 | WriteLv2,
            [](IpParameterObject*, uint16_t, uint8_t, uint8_t*) -> uint8_t { return 0; },
            [](IpParameterObject* io, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t
            {
                for (uint8_t i = 0; i < count; i++)
                {
                    const uint8_t entry = (uint8_t)(start - 1 + i);
                    memcpy(io->_hashes[entry], data + 16 * i, 16);
                    io->_hashSet[entry / 8] |= (uint8_t)(1 << (entry % 8));
                    if (entry == 0)
                        io->_hash1IsDefault = false;
                    io->secureChanged(PID_PASSWORD_HASHES, (uint8_t)(entry + 1));
                }
                return count;
            }),
        // 2.3.1.5 p.40-44: WriteServiceID/ReadServiceID 00h; an error answers the return code and the ServiceID (Figure 28)
        new FunctionProperty<IpParameterObject>(this, PID_SECURED_SERVICE_FAMILIES,
            [](IpParameterObject* io, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void
            {
                resultData[1] = length > 1 ? data[1] : 0x00;
                resultLength = 2;
                if (data[0] != 0x00 || length < 2)
                    resultData[0] = ReturnCodes::DataVoid;
                else if (data[1] != 0x00)
                    resultData[0] = ReturnCodes::InvalidCommand;
                else
                {
                    const int8_t slot = length == 4 ? familySlot(data[2]) : -1;
                    if (slot < 0 || data[3] > 0x01) // Table 4 p.44: family not supported, version > 01h reserved
                    {
                        resultData[0] = ReturnCodes::DataVoid;
                        return;
                    }
                    io->_securedFamilies[slot] = data[3];
                    io->secureChanged(PID_SECURED_SERVICE_FAMILIES, data[2]);
                    resultData[0] = ReturnCodes::Success;
                }
            },
            [](IpParameterObject* io, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void
            {
                resultData[1] = length > 1 ? data[1] : 0x00;
                resultLength = 2;
                if (data[0] != 0x00 || length < 2)
                    resultData[0] = ReturnCodes::DataVoid;
                else if (data[1] != 0x00)
                    resultData[0] = ReturnCodes::InvalidCommand;
                else if (length != 3 || familySlot(data[2]) < 0)
                    resultData[0] = ReturnCodes::DataVoid;
                else
                {
                    // Figure 27 p.43: return code, ServiceID, family, security version
                    resultData[0] = ReturnCodes::Success;
                    resultData[2] = data[2];
                    resultData[3] = io->_securedFamilies[familySlot(data[2])];
                    resultLength = 4;
                }
            }),
        new DataProperty(PID_MULTICAST_LATENCY_TOLERANCE, true, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv2, kDefaultLatencyTolerance),
        new DataProperty(PID_SYNC_LATENCY_FRACTION, true, PDT_SCALING, 1, ReadLv3 | WriteLv2, kDefaultSyncLatencyFraction),
#ifdef KNX_TUNNELING
        // 2.3.1.8 p.45-47: (User ID, PID 79 index) pairs, ex-factory empty
        new DataProperty(PID_TUNNELLING_USERS, true, PDT_GENERIC_02, KNX_IP_SECURE_TUNNELLING_USERS, ReadLv2 | WriteLv2),
#endif
#endif
    };
    initializeProperties(sizeof(properties), properties);
#ifdef KNX_IP_SECURE
    memset(_hashes, 0, sizeof(_hashes));
    memset(_hashSet, 0, sizeof(_hashSet));
    memcpy(_hashes[0], kEmptyPasswordHash, 16);
    _hashSet[0] = 0x01;
#ifdef KNX_PROVISIONING_SLOT
    ProvisioningSlot::attachIpParameters(this); // ProvisioningSlot::apply() hands it the FDSK of a valid slot
#endif
#endif
}

#if defined(KNX_IP_SECURE) && defined(KNX_PROVISIONING_SLOT)
IpParameterObject::~IpParameterObject()
{
    ProvisioningSlot::detachIpParameters(this);
}
#endif

// Give a property that came back empty its 0.0.0.0 default (03_08_03 2.5.11-2.5.13 p.12: "not configured"
// is the value, not an absent element). Uses the same write path ETS uses, so nothing else can diverge.
static void seedEmptyProperty(Property* p)
{
    if (p == nullptr || p->ElementSize() != 4)
        return;
    uint8_t probe[4];
    if (p->read(1, 1, probe) != 0)
        return; // already holds a value -- a stored configuration must never be overwritten
    const uint8_t zero[4] = {0, 0, 0, 0};
    p->write((uint16_t)1, (uint8_t)1, zero);
}

const uint8_t* IpParameterObject::restore(const uint8_t* buffer)
{
    return restoreRecord(buffer, false);
}

const uint8_t* IpParameterObject::restoreRecord(const uint8_t* buffer, bool legacy)
{
    for (int i = 0; i < _propertyCount; i++)
    {
        Property* prop = _properties[i];
        if (!prop->WriteEnable())
            continue;
#ifdef KNX_IP_SECURE
        // an apiVersion 2 image predates PID 95-97: they keep their ex-factory values
        if (legacy && (prop->Id() == PID_MULTICAST_LATENCY_TOLERANCE || prop->Id() == PID_SYNC_LATENCY_FRACTION ||
                       prop->Id() == PID_TUNNELLING_USERS))
            continue;
#endif
#ifdef KNX_IS_ROUTER
        // An apiVersion 2 image has no record of the routing rules: the property keeps no element.
        if (legacy && prop->Id() == PID_CUSTOM_ROUTE_RULES)
            continue;
#endif
#ifndef KNX_IS_ROUTER
        // An apiVersion 2 image may still hold PID_ROUTING_MULTICAST_ADDRESS here (stored on every mask until
        // f781eec): 00 01 and a multicast address E0h-EFh, then the TTL record 00 01. Its value is dropped.
        if (legacy && prop->Id() == PID_TTL && buffer[0] == 0x00 && buffer[1] == 0x01 && (buffer[2] & 0xF0) == 0xE0 &&
            buffer[6] == 0x00 && buffer[7] == 0x01)
            buffer += 6;
#endif
        buffer = prop->restore(buffer);
    }

    // The saved element count wins over the constructor default, so a device that was written before these
    // properties had one comes back with 0 elements and answers Void_DP -- which a management client reads
    // as "the property is missing" (KNXA validation tool 20204). Seed them after the restore instead.
    // DataProperty::save() writes _currentElements and only that many elements, and restore() reads with the
    // same convention, so the stream stays self-describing and no offset moves.
    seedEmptyProperty(property(PID_IP_ADDRESS));
    seedEmptyProperty(property(PID_SUBNET_MASK));
    seedEmptyProperty(property(PID_DEFAULT_GATEWAY));

#ifdef KNX_IP_SECURE
    // an image older than PID 94 does not hold it: the families stay plain (2.3.1.5.3 p.40)
    if (!legacy)
    {
        buffer = popByteArray(_securedFamilies, sizeof(_securedFamilies), buffer);
        bool secured = false;
        for (uint8_t& v : _securedFamilies)
        {
            if (v > 0x01)
                v = 0x01;
            secured = secured || v != 0;
        }
        // the keys are not in this image; the ex-factory ones (empty password, FDSK) are no stand-in for a configured
        // secure device (2.3.1.3.3 p.38, 2.3.1.4.3 p.39 name them for the ex-factory state only)
        if (secured)
            dropKeys();
    }
#endif
    return buffer;
}

/** @brief restore() of an apiVersion 2 image: without the routing rules, on a non-router maybe with PID_ROUTING_MULTICAST_ADDRESS. */
const uint8_t* IpParameterObject::restoreLegacy(const uint8_t* buffer)
{
    return restoreRecord(buffer, true);
}

#ifdef KNX_TUNNELING
void IpParameterObject::tunnelSlotTable(uint16_t pa[KNX_TUNNELING])
{
    uint16_t elements = 0;
    readPropertyLength(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, elements);
    const uint8_t* addresses = propertyData(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES);

    if (addresses == nullptr || elements > KNX_TUNNELING)
        elements = 0;

    for (uint8_t i = 0; i < KNX_TUNNELING; i++)
        pa[i] = i < elements ? getWord(addresses + i * 2) : 0;
}

uint8_t IpParameterObject::tunnellingAddresses(uint16_t pa[KNX_TUNNELING], uint8_t* ids)
{
    uint16_t table[KNX_TUNNELING];
    tunnelSlotTable(table);
    const uint16_t ownIa = _deviceObject.individualAddress();
    uint8_t n = 0;

    for (uint8_t i = 0; i < KNX_TUNNELING; i++)
    {
        // device part 00h is no tunnelling address, even when PID 53 holds it (08_TSSH 5.3.1 p.83); 0000h included
        if ((table[i] & 0x00FF) == 0 || table[i] == ownIa)
            continue;

        if (ids != nullptr)
            ids[n] = i + 1;

        pa[n++] = table[i];
    }

    return n;
}

#ifndef KNX_IS_ROUTER
void IpParameterObject::fillTunnelAddresses()
{
    uint16_t elements = 0;
    readPropertyLength(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, elements);
    const uint16_t ownIa = _deviceObject.individualAddress();

    // an ETS list stays; a filled one stays only while the IA it was made for is still the own one
    if (elements != 0 && !(_tunnelAddressesFilled && _tunnelAddressesIa != ownIa))
        return;

    // highest device part used is KNX_TUNNELING + 1, so 00h and FFh never occur
    const uint8_t ownDevicePart = (uint8_t)(ownIa & 0x00FF);
    uint8_t buffer[KNX_TUNNELING * 2];
    uint8_t devicePart = 1;

    for (uint8_t i = 0; i < KNX_TUNNELING; i++)
    {
        if (devicePart == ownDevicePart)
            devicePart++;

        buffer[i * 2] = (uint8_t)(ownIa >> 8);
        buffer[i * 2 + 1] = devicePart++;
    }

    uint8_t count = KNX_TUNNELING;
    InterfaceObject::writeProperty(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, 1, buffer, count);
    _tunnelAddressesFilled = (count == KNX_TUNNELING);
    _tunnelAddressesIa = ownIa;
}

uint8_t* IpParameterObject::saveTunnelProperties(uint8_t* buffer)
{
    if (!_tunnelAddressesFilled)
        return InterfaceObject::save(buffer);

    // keep the filled list in RAM, store PID 53 empty: after a restart it is filled again for the IA of then
    uint8_t kept[KNX_TUNNELING * 2];
    uint16_t elements = 0;
    readPropertyLength(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, elements);
    const uint8_t* data = propertyData(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES);

    if (data == nullptr || elements != KNX_TUNNELING)
        return InterfaceObject::save(buffer);

    memcpy(kept, data, sizeof(kept));
    uint8_t empty[2] = {0, 0};
    uint8_t one = 1;
    InterfaceObject::writeProperty(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, 0, empty, one);
    buffer = InterfaceObject::save(buffer);
    uint8_t count = KNX_TUNNELING;
    InterfaceObject::writeProperty(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, 1, kept, count);
    return buffer;
}
#endif
#endif

#if (defined(KNX_TUNNELING) && !defined(KNX_IS_ROUTER)) || defined(KNX_IP_SECURE)
uint8_t* IpParameterObject::save(uint8_t* buffer)
{
#if defined(KNX_TUNNELING) && !defined(KNX_IS_ROUTER)
    buffer = saveTunnelProperties(buffer);
#else
    buffer = InterfaceObject::save(buffer);
#endif
#ifdef KNX_IP_SECURE
    buffer = pushByteArray(_securedFamilies, sizeof(_securedFamilies), buffer);
#endif
    return buffer;
}
#endif

#ifdef KNX_IP_SECURE
uint16_t IpParameterObject::saveSize()
{
    return InterfaceObject::saveSize() + sizeof(_securedFamilies);
}

uint32_t IpParameterObject::layoutTag()
{
    return fnv1aWord(fnv1aWord(InterfaceObject::layoutTag(), PID_SECURED_SERVICE_FAMILIES), sizeof(_securedFamilies));
}

int8_t IpParameterObject::familySlot(uint8_t family)
{
    // 2.3.1.5.4.1 p.41: 03h, 04h, 05h; a family the device does not serve is not supported (Table 4 p.44)
    switch (family)
    {
#if defined(KNX_TUNNELING) && defined(KNX_TCP) && defined(KNX_CRYPTO_AVAILABLE)
        case 0x03: // only where a secure session can carry them (2.2.3.3 p.26: TCP)
            return 0;
        case 0x04:
            return 1;
#endif
#if defined(KNX_IS_ROUTER) && defined(KNX_IP_SECURE_ROUTING)
        case 0x05: // only where secure routing exists to follow it (2.2.1.4.5 p.14)
            return 2;
#endif
        default:
            return -1;
    }
}

uint8_t IpParameterObject::securedFamilyVersion(uint8_t family) const
{
    const int8_t slot = familySlot(family);
    return slot < 0 ? 0 : _securedFamilies[slot];
}

bool IpParameterObject::deviceAuthenticationCode(uint8_t key[16]) const
{
    if (!_dacValid)
        return false;
    memcpy(key, _dac, 16);
    return true;
}

bool IpParameterObject::passwordHash(uint8_t userId, uint8_t key[16]) const
{
    if (userId == 0 || userId > KNX_IP_SECURE_USERS)
        return false;
    const uint8_t entry = (uint8_t)(userId - 1);
    if (!(_hashSet[entry / 8] & (1 << (entry % 8))))
        return false;
    memcpy(key, _hashes[entry], 16);
    return true;
}

bool IpParameterObject::backboneKey(uint8_t key[16]) const
{
    if (_backboneLost)
        return false;
    memcpy(key, _backboneKey, 16);
    return true;
}

void IpParameterObject::dropKeys()
{
    // only the ex-factory values go; a key loadKey() gave back before restore() stays
    if (_backboneIsDefault)
        _backboneLost = true;
    if (_dacIsFactory || !_dacValid)
    {
        memset(_dac, 0, sizeof(_dac));
        _dacValid = false;
        _dacIsFactory = false;
    }
    if (_hash1IsDefault)
    {
        memset(_hashes[0], 0, 16);
        _hashSet[0] &= (uint8_t)~0x01;
    }
    _keysLost = true;
}

void IpParameterObject::factoryDeviceAuthenticationCode(const uint8_t fdsk[16])
{
    memcpy(_factoryDac, fdsk, 16);
    _factoryDacValid = true;
    if (!_dacValid && !_keysLost)
    {
        memcpy(_dac, fdsk, 16);
        _dacValid = true;
        _dacIsFactory = true;
    }
}

bool IpParameterObject::loadKey(PropertyID id, uint8_t index, const uint8_t key[16])
{
    if (id == PID_BACKBONE_KEY && index == 1)
    {
        memcpy(_backboneKey, key, 16);
        _backboneLost = false;
        _backboneIsDefault = false;
    }
    else if (id == PID_DEVICE_AUTHENTICATION_CODE && index == 1)
    {
        memcpy(_dac, key, 16);
        _dacValid = true;
        _dacIsFactory = false;
    }
    else if (id == PID_PASSWORD_HASHES && index >= 1 && index <= KNX_IP_SECURE_USERS)
    {
        memcpy(_hashes[index - 1], key, 16);
        _hashSet[(index - 1) / 8] |= (uint8_t)(1 << ((index - 1) % 8));
        if (index == 1)
            _hash1IsDefault = false;
    }
    else
        return false;
    return true;
}

bool IpParameterObject::storedKey(PropertyID id, uint8_t index, uint8_t key[16]) const
{
    if (id == PID_BACKBONE_KEY && index == 1 && !_backboneIsDefault && !_backboneLost)
        memcpy(key, _backboneKey, 16);
    else if (id == PID_DEVICE_AUTHENTICATION_CODE && index == 1 && _dacValid && !_dacIsFactory)
        memcpy(key, _dac, 16);
    else if (id == PID_PASSWORD_HASHES && index >= 1 && !(index == 1 && _hash1IsDefault))
        return passwordHash(index, key); // entries above 1 hold a hash only when written or loaded
    else
        return false;
    return true;
}

void IpParameterObject::secureChanged(PropertyID id, uint8_t index)
{
    if (_secureChange != nullptr)
        _secureChange(_secureChangeCtx, id, index);
}

#ifdef KNX_TUNNELING
bool IpParameterObject::tunnellingUserAllowed(uint8_t userId, uint16_t ia)
{
    uint16_t elements = 0;
    readPropertyLength(PID_TUNNELLING_USERS, elements);
    const uint8_t* pairs = propertyData(PID_TUNNELLING_USERS);
    if (pairs == nullptr || elements > KNX_IP_SECURE_TUNNELLING_USERS)
        return false;

    uint16_t pa[KNX_TUNNELING] = {};
    const uint8_t n = tunnellingAddresses(pa, nullptr);
    for (uint16_t i = 0; i < elements; i++)
    {
        const uint8_t user = pairs[2 * i];
        const uint8_t index = pairs[2 * i + 1];
        // invalid entries (User ID 00h, 01h, >= 80h; index 0 or past PID 79) give no right (2.3.1.8.4 p.46)
        if (user == userId && user >= 0x02 && user <= 0x7F && index >= 1 && index <= n && pa[index - 1] == ia)
            return true;
    }
    return false;
}
#endif

void IpParameterObject::secureFactoryReset()
{
    // 2.3.1.2.3 p.37, 2.3.1.3.3 p.38, 2.3.1.4.3 p.39, 2.3.1.5.3 p.40, 2.3.1.6.3 p.44, 2.3.1.7.3 p.45, 2.3.1.8.4 p.46
    memset(_backboneKey, 0, sizeof(_backboneKey));
    memcpy(_dac, _factoryDac, sizeof(_dac));
    _dacValid = _factoryDacValid;
    _dacIsFactory = _factoryDacValid;
    _keysLost = false;
    _backboneLost = false;
    _backboneIsDefault = true;
    _hash1IsDefault = true;
    memset(_hashes, 0, sizeof(_hashes));
    memset(_hashSet, 0, sizeof(_hashSet));
    memcpy(_hashes[0], kEmptyPasswordHash, 16);
    _hashSet[0] = 0x01;
    memset(_securedFamilies, 0, sizeof(_securedFamilies));
    Property* p = property(PID_MULTICAST_LATENCY_TOLERANCE);
    if (p != nullptr)
        p->write(kDefaultLatencyTolerance);
    p = property(PID_SYNC_LATENCY_FRACTION);
    if (p != nullptr)
        p->write(kDefaultSyncLatencyFraction);
#ifdef KNX_TUNNELING
    p = property(PID_TUNNELLING_USERS);
    uint8_t zero[2] = {0, 0};
    if (p != nullptr)
        p->write((uint16_t)0, (uint8_t)1, zero);
#endif
    // index 0: the whole property went back to its ex-factory value
    secureChanged(PID_BACKBONE_KEY, 0);
    secureChanged(PID_DEVICE_AUTHENTICATION_CODE, 0);
    secureChanged(PID_PASSWORD_HASHES, 0);
    secureChanged(PID_SECURED_SERVICE_FAMILIES, 0);
    secureChanged(PID_MULTICAST_LATENCY_TOLERANCE, 0);
    secureChanged(PID_SYNC_LATENCY_FRACTION, 0);
#ifdef KNX_TUNNELING
    secureChanged(PID_TUNNELLING_USERS, 0);
#endif
}
#endif

bool IpParameterObject::deviceStateBit(uint8_t mask, bool set)
{
    const uint8_t next = set ? (uint8_t)(_deviceState | mask) : (uint8_t)(_deviceState & ~mask);
    if (next == _deviceState)
        return false;
    _deviceState = next;
    _deviceStateChanged = true;
    return true;
}

bool IpParameterObject::takeDeviceStateChanged()
{
    if (!_deviceStateChanged)
        return false;
    _deviceStateChanged = false;
    return true;
}

// 03_08_03 3.5.2 p.20: KNX-fault bit set after 5 s without a usable bus, cleared on resume. busOperational is the
// driver's link, chip-silence and bus-voltage state; the IP-fault bit comes from the network module via the same flag.
bool IpParameterObject::updateDeviceState(bool busOperational)
{
    const bool busDown = !busOperational;
    const uint32_t now = millis();

    if (!busDown)
        _knxFaultSince = 0;
    else if (_knxFaultSince == 0)
        _knxFaultSince = now ? now : 1; // 0 marks "no fault pending", so never store it as a timestamp

    const bool knxFault = (_knxFaultSince != 0) && (now - _knxFaultSince >= 5000);
    deviceStateBit(DeviceStateKnxFault, knxFault);

    if (!_deviceStateInit)
    {
        // Seed the state at start-up without reporting it: there is no client to inform yet, and the bus
        // is briefly "not operational" until the driver has the chip connected.
        _deviceStateInit = true;
        takeDeviceStateChanged();
        return false;
    }

    return takeDeviceStateChanged();
}

// Reset a property to "no elements" via the tested write path (ETS uses the same write to set them).
static void clearProperty(Property* p)
{
    if (p == nullptr)
        return;

    uint8_t zero[4] = {0, 0, 0, 0};

    // Reset the element count instead of writing max zero elements: writing them grows _currentElements to
    // _maxElements (03_05_01 4.15.12.2 p.211), which the tunnel server reads as an ETS-configured list.
    if (p->write((uint16_t)0, (uint8_t)1, zero) != 0)
        return;

    // Fallback for a property whose write path has no index-0 reset (a callback property): zero every
    // element, which is what this did before.
    const uint16_t max = p->MaxElements();
    const uint8_t elemSize = p->ElementSize();
    if (max == 0 || elemSize == 0 || elemSize > 4)
        return;
    for (uint16_t i = 1; i <= max; i++)
        p->write(i, (uint8_t)1, zero);
}

#if defined(KNX_IP_SECURE) && defined(KNX_LOG_REFUSED_WRITES)
/** @brief Diagnostic line for a refused element count write (element 0) of id. */
static void logRefusedCount(PropertyID id, uint16_t value)
{
    print("Count write refused: pid 0x");
    print((unsigned int)id, HEX);
    print(" value ");
    println((unsigned int)value);
}
    #define LOG_REFUSED_COUNT(id, value) logRefusedCount(id, value)
#else
    #define LOG_REFUSED_COUNT(id, value) do {} while (0)
#endif

void IpParameterObject::writeProperty(PropertyID id, uint16_t start, uint8_t* data, uint8_t& count)
{
#ifdef KNX_IP_SECURE
    // Element 0 of PID 93 is the element count; ETS writes it (03_04_01 4.3.3.3 p.18). Entries from n on lose their hash.
    // At least 1: user 01h stays (03_08_09 2.3.1.4.1 p.39, footnote a p.53).
    if (id == PID_PASSWORD_HASHES && start == 0 && count == 1 && data != nullptr)
    {
        const uint16_t n = (uint16_t)((data[0] << 8) | data[1]);
        if (n == 0 || n > KNX_IP_SECURE_USERS)
        {
            LOG_REFUSED_COUNT(id, n);
            count = 0;
            return;
        }
        for (uint16_t entry = n; entry < KNX_IP_SECURE_USERS; entry++)
        {
            const uint8_t bit = (uint8_t)(1 << (entry % 8));
            if (!(_hashSet[entry / 8] & bit))
                continue;
            memset(_hashes[entry], 0, 16);
            _hashSet[entry / 8] &= (uint8_t)~bit;
            secureChanged(PID_PASSWORD_HASHES, (uint8_t)(entry + 1));
        }
        return;
    }
#endif
#if defined(KNX_IP_SECURE) && defined(KNX_TUNNELING)
    // ETS writes the element count of PID 97 (index 0, 2 octets): keep the first n pairs, pad missing ones with zero
    if (id == PID_TUNNELLING_USERS && start == 0 && count == 1 && data != nullptr)
    {
        const uint16_t n = (uint16_t)((data[0] << 8) | data[1]);
        Property* prop = property(PID_TUNNELLING_USERS);
        if (prop == nullptr || n > KNX_IP_SECURE_TUNNELLING_USERS)
        {
            LOG_REFUSED_COUNT(id, n);
            count = 0;
            return;
        }
        uint8_t pairs[2 * KNX_IP_SECURE_TUNNELLING_USERS] = {};
        uint16_t current = 0;
        readPropertyLength(PID_TUNNELLING_USERS, current);
        if (current > KNX_IP_SECURE_TUNNELLING_USERS)
            current = KNX_IP_SECURE_TUNNELLING_USERS;
        if (current > 0)
            prop->read(1, (uint8_t)current, pairs);
        const uint8_t empty[2] = {0, 0};
        prop->write(0, 1, empty);
        if (n > 0)
            prop->write(1, (uint8_t)n, pairs);
        count = 1;
        secureChanged(id, 0);
        return;
    }
#endif
#if defined(KNX_TUNNELING) && defined(KNX_LOG_TUNNELING)
    // The base call overwrites count with what the property ACCEPTED (0 on a rejected write), so the
    // requested figure has to be kept here -- a rejected write is the one this log exists for.
    const uint8_t requested = count;
#endif
#ifdef KNX_TUNNELING
    // A written list replaces the filled one entirely: two ETS elements must not keep 14 filled ones behind them.
    const bool replacesFilled = id == PID_ADDITIONAL_INDIVIDUAL_ADDRESSES && _tunnelAddressesFilled;
    // Product rule: a write from element 1 is the whole new list, older entries behind it go (03_04_01 4.3.3.3 p.18
    // only extends an array on a write; reset stays element 0 = 0).
    const bool newList = id == PID_ADDITIONAL_INDIVIDUAL_ADDRESSES && start == 1 && count >= 1 && count <= KNX_TUNNELING;
    if (replacesFilled || newList)
    {
        _tunnelAddressesFilled = false;
        uint8_t empty[2] = {0, 0};
        uint8_t one = 1;
        InterfaceObject::writeProperty(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES, 0, empty, one);
    }
#endif
    InterfaceObject::writeProperty(id, start, data, count);
#ifdef KNX_IP_SECURE
    if (count != 0 && (id == PID_MULTICAST_LATENCY_TOLERANCE || id == PID_SYNC_LATENCY_FRACTION || id == PID_TUNNELLING_USERS))
        secureChanged(id, (uint8_t)start);
#endif
#ifdef KNX_TUNNELING
    if (id == PID_ADDITIONAL_INDIVIDUAL_ADDRESSES)
        _tunnelAddressesWritten = true;
    // a refused write (count 0) leaves the list empty: fill it again at once instead of at the next refresh
    if (replacesFilled && count == 0)
        fillTunnelAddresses();
#endif
#if defined(KNX_TUNNELING) && defined(KNX_LOG_TUNNELING)
    // One line per write of the tunnelling identities: index, requested and accepted count, and the
    // values as they arrived. cemi_server logs the request itself; the accepted count is what this adds.
    if (id == PID_ADDITIONAL_INDIVIDUAL_ADDRESSES && data != nullptr)
    {
        print("AddIA write: start=");
        print(start);
        print(" count=");
        print(requested);
        print(" accepted=");
        print(count);
        for (uint8_t i = 0; i < requested; i++)
        {
            print(" ");
            const uint16_t pa = (uint16_t)((uint16_t)data[i * 2] << 8 | data[i * 2 + 1]);
            print((pa >> 12) & 0x0F); print("."); print((pa >> 8) & 0x0F); print("."); print(pa & 0xFF);
        }
        println();
    }
#endif
}

void IpParameterObject::masterReset(EraseCode eraseCode, uint8_t channel)
{
    (void)channel;
    if (eraseCode != EraseCode::FactoryReset && eraseCode != EraseCode::FactoryResetWithoutIA)
        return;

    // 03_05_02 Table 6 p.84: 02h resets IA, IP address, mask, gateway, multicast address, assignment method
    // and PID 53; 07h keeps them. Both reset the rest of the downloaded configuration.
    const bool network = eraseCode == EraseCode::FactoryReset;
    clearProperty(property(PID_PROJECT_INSTALLATION_ID));
    if (network)
    {
        clearProperty(property(PID_IP_ADDRESS));
        clearProperty(property(PID_SUBNET_MASK));
        clearProperty(property(PID_DEFAULT_GATEWAY));
        property(PID_IP_ASSIGNMENT_METHOD)->write((uint8_t)0x04); // back to the DHCP default; a cleared single element reads 00h
    }
    clearProperty(property(PID_FRIENDLY_NAME));

    Property* ttl = property(PID_TTL);
    if (ttl != nullptr)
    {
        uint8_t v = 16; // the declared default
        ttl->write((uint16_t)1, (uint8_t)1, &v);
    }
#ifdef KNX_IS_ROUTER
    Property* mcast = network ? property(PID_ROUTING_MULTICAST_ADDRESS) : nullptr;
    if (mcast != nullptr)
    {
        uint8_t v[4];
        pushInt(DEFAULT_MULTICAST_ADDR, v);
        mcast->write((uint16_t)1, (uint8_t)1, v);
    }
    clearProperty(property(PID_CUSTOM_ROUTE_RULES));
#endif
#ifdef KNX_TUNNELING
    if (network)
    {
        clearProperty(property(PID_ADDITIONAL_INDIVIDUAL_ADDRESSES));
        _tunnelAddressesFilled = false;
        _tunnelAddressesWritten = true;
    }
    clearProperty(property(PID_CUSTOM_RESERVED_TUNNELS_CTRL));
    clearProperty(property(PID_CUSTOM_RESERVED_TUNNELS_IP));
#endif
#ifdef KNX_IP_SECURE
    secureFactoryReset();
#endif
}

#ifdef KNX_ACCESS_POLICY
AccessPolicy IpParameterObject::accessPolicy(PropertyID id) const
{
    // AN193 2.2.4.6 p.13-14, Object Type 11; every other property 3FF/0CC
    if (id == PID_TUNNELLING_ADDRESSES)
        return Policy::SecCtrl;
#ifdef KNX_IP_SECURE
    // 03_08_09 Table 1 and 2.3.1.2-2.3.1.8 p.37-46, the same with Security Mode on and off (AN193 p.14 has 15F/04C for 94-97: open)
    switch (id)
    {
        case PID_BACKBONE_KEY:
        case PID_DEVICE_AUTHENTICATION_CODE:
        case PID_PASSWORD_HASHES:
            return Policy::ToolWrite; // 008/008: written with the Tool Key (A+C) only, never read
        case PID_SECURED_SERVICE_FAMILIES:
        case PID_MULTICAST_LATENCY_TOLERANCE:
        case PID_SYNC_LATENCY_FRACTION:
            return AccessPolicy{0x15D, 0x15D}; // read by anyone, written (command) with the Tool Key (A+C) only
        case PID_TUNNELLING_USERS:
            return Policy::ToolOnly; // 00C/00C
        default:
            break;
    }
#endif
    return Policy::Default;
}
#endif

#endif
