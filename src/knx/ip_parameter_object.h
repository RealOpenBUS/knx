#pragma once

#include "config.h"
#ifdef USE_IP
#include "interface_object.h"
#include "device_object.h"
#include "platform.h"
#include "knx_ip_counters.h"

#define KNXIP_MULTICAST_PORT 3671

class IpParameterObject : public InterfaceObject
{
  public:
    IpParameterObject(DeviceObject& deviceObject, Platform& platform, KnxIpCounters* counters = nullptr);
    // Master Reset (03_05_02 3.7.1.2 / Table 6): a factory reset clears the tunnelling identities and the
    // downloaded IP configuration; assignment method / capabilities / multicast keep their defaults and
    // the IP stack re-resolves. ETS re-writes the object on the next download.
    void masterReset(EraseCode eraseCode, uint8_t channel) override;
#ifdef KNX_ACCESS_POLICY
    AccessPolicy accessPolicy(PropertyID id) const override;
#endif

    // Logs every write to the additional individual addresses as it arrives, with the accepted count
    // beside the requested one, so a wrong or rejected entry can be pinned on the writer.
    void writeProperty(PropertyID id, uint16_t start, uint8_t* data, uint8_t& count) override;
#if defined(KNX_TUNNELING) && !defined(KNX_IS_ROUTER)
    /** @brief Saves PID 53 empty while it only holds the addresses of fillTunnelAddresses(): they follow the IA. */
    uint8_t* save(uint8_t* buffer) override;
#endif

    // A device saved before PID_IP_ADDRESS / PID_SUBNET_MASK / PID_DEFAULT_GATEWAY carried a default holds
    // "0 elements" for them, and DataProperty::restore() writes that count straight over the constructor
    // default. Restoring the stored state and then seeding the empty ones keeps them readable on every
    // device, not just on one that was never saved.
    const uint8_t* restore(const uint8_t* buffer) override;
#ifndef KNX_IS_ROUTER
    const uint8_t* restoreLegacy(const uint8_t* buffer) override;
#endif
  private:
    const uint8_t* restoreRecord(const uint8_t* buffer, bool legacy);
  public:
#ifdef KNX_TUNNELING
    /**
     * @brief The one source of the tunnel slots: PID 53 by element, zero beyond its elements and for a hole.
     * PID 79, the Tunnelling Information DIB and the connect path all read it, so they cannot disagree.
     */
    void tunnelSlotTable(uint16_t pa[KNX_TUNNELING]);
    /**
     * @brief The addresses a tunnel may get, in PID 53 order: entries != 0 and != the own IA (03_08_04 2.2.2 p.7,
     * 4.2.2 p.18). ids (may be null) receive the 1-based PID 53 element of each, as PID 79 lists them.
     */
    uint8_t tunnellingAddresses(uint16_t pa[KNX_TUNNELING], uint8_t* ids);
#ifdef KNX_IS_ROUTER
    /** @brief A router tunnels only once ETS has set PID 53 (03_08_04 2.2.2 p.7): nothing to fill. */
    void fillTunnelAddresses() {}
    bool tunnelAddressesFilled() const { return false; }
#else
    /**
     * @brief A device whose PID 53 holds no element gets one address per tunnel in its own line, skipping its own
     * device part, 00h and FFh (03_05_01 3.3 p.20). Written like an ETS value, which replaces it on a download.
     * A filled list is made again when the own IA changed since.
     */
    void fillTunnelAddresses();
    /** @brief PID 53 holds only the addresses of fillTunnelAddresses(), none written from outside. */
    bool tunnelAddressesFilled() const { return _tunnelAddressesFilled; }
#endif
    /** @brief True once after a write to PID 53 or its master reset: copies of the list are stale. */
    bool takeTunnelAddressesWritten()
    {
        const bool written = _tunnelAddressesWritten;
        _tunnelAddressesWritten = false;
        return written;
    }
  private:
    bool _tunnelAddressesFilled = false; // PID 53 holds only the addresses of fillTunnelAddresses(); never on a router
#ifndef KNX_IS_ROUTER
    uint16_t _tunnelAddressesIa = 0; // own IA the filled list was made for
#endif
    bool _tunnelAddressesWritten = false;
  public:
#endif

    /** @brief Bits of PID_KNXNETIP_DEVICE_STATE (03_08_03 2.5.20 Table 3 p.14). */
    static constexpr uint8_t DeviceStateKnxFault = 0x01;
    static constexpr uint8_t DeviceStateIpFault = 0x02;

    /** @brief Current PID_KNXNETIP_DEVICE_STATE octet. */
    uint8_t deviceState() const { return _deviceState; }
    /** @brief Set or clear one state bit. Returns true if the octet changed. */
    bool deviceStateBit(uint8_t mask, bool set);
    /** @brief Consume the "value changed" flag; true means an M_PropInfo.ind is due (03_08_03 2.5.20). */
    bool takeDeviceStateChanged();
    /**
     * @brief Qualify the KNX-fault bit (5 s, 03_08_03 3.5.2) and consume the change flag; call once per loop pass.
     * Returns true when an M_PropInfo.ind of PID_KNXNETIP_DEVICE_STATE is due. The first call only seeds.
     */
    bool updateDeviceState(bool busOperational);

  private:
    // Written through the property write callback as well, so a module that only has the generic
    // propertyValueWrite() path (OFM-Network for the IP fault bit) can reach it.
    uint8_t _deviceState = 0;
    uint16_t _busyWaitTime = 100; // PID_ROUTING_BUSY_WAIT_TIME, RAM only
#ifndef KNX_IS_ROUTER
    uint32_t _routingMulticastRam = 0; // PID_ROUTING_MULTICAST_ADDRESS on a non-router, RAM only, never persisted
#endif
    bool _deviceStateChanged = false;
    uint32_t _knxFaultSince = 0;   // millis() the bus first looked unusable; 0 = it does not
    bool _deviceStateInit = false; // first pass seeds the timer without reporting a change

    DeviceObject& _deviceObject;
    Platform& _platform;
    KnxIpCounters* _counters;
};
#endif