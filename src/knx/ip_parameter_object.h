/**
 * @copyright   Copyright (c) 2018-2022, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"
#ifdef USE_IP
#include "interface_object.h"
#include "device_object.h"
#include "platform.h"
#include "knx_ip_counters.h"

#define KNXIP_MULTICAST_PORT 3671

#ifdef KNX_IP_SECURE
// PID 93 entries: 1..127, entry 1 is the management user (03_08_09 2.3.1.4.1 p.39).
#ifndef KNX_IP_SECURE_USERS
    #ifdef KNX_TUNNELING
        #define KNX_IP_SECURE_USERS (KNX_TUNNELING + 1)
    #else
        #define KNX_IP_SECURE_USERS 1
    #endif
#endif
#if KNX_IP_SECURE_USERS < 1 || KNX_IP_SECURE_USERS > 127
    #error "KNX_IP_SECURE_USERS out of 1..127 (03_08_09 2.3.1.4.1 p.39)"
#endif
#ifdef KNX_TUNNELING
// PID 97 entries, one per (user, tunnelling address) pair (03_08_09 2.3.1.8.3 p.45).
#ifndef KNX_IP_SECURE_TUNNELLING_USERS
    #define KNX_IP_SECURE_TUNNELLING_USERS (2 * KNX_TUNNELING)
#endif
#if KNX_IP_SECURE_TUNNELLING_USERS < 1 || KNX_IP_SECURE_TUNNELLING_USERS > 255
    #error "KNX_IP_SECURE_TUNNELLING_USERS out of 1..255"
#endif
#endif
#endif


class IpParameterObject : public InterfaceObject
{
  public:
    IpParameterObject(DeviceObject& deviceObject, Platform& platform, KnxIpCounters* counters = nullptr);
#if defined(KNX_IP_SECURE) && defined(KNX_PROVISIONING_SLOT)
    ~IpParameterObject();
#endif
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
#if (defined(KNX_TUNNELING) && !defined(KNX_IS_ROUTER)) || defined(KNX_IP_SECURE)
    /** @brief Saves PID 53 empty while it only holds the addresses of fillTunnelAddresses(): they follow the IA; then PID 94. */
    uint8_t* save(uint8_t* buffer) override;
#endif
#ifdef KNX_IP_SECURE
    uint16_t saveSize() override;
    uint32_t layoutTag() override;
#endif

    // A device saved before PID_IP_ADDRESS / PID_SUBNET_MASK / PID_DEFAULT_GATEWAY carried a default holds
    // "0 elements" for them, and DataProperty::restore() writes that count straight over the constructor
    // default. Restoring the stored state and then seeding the empty ones keeps them readable on every
    // device, not just on one that was never saved.
    const uint8_t* restore(const uint8_t* buffer) override;
    const uint8_t* restoreLegacy(const uint8_t* buffer) override;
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
#ifndef KNX_IS_ROUTER
    uint8_t* saveTunnelProperties(uint8_t* buffer);
#endif
    bool _tunnelAddressesFilled = false; // PID 53 holds only the addresses of fillTunnelAddresses(); never on a router
#ifndef KNX_IS_ROUTER
    uint16_t _tunnelAddressesIa = 0; // own IA the filled list was made for
#endif
    bool _tunnelAddressesWritten = false;
  public:
#endif

#ifdef KNX_IP_SECURE
    /** @brief Security version PID 94 requires for a service family; 0: plain allowed or family not supported. */
    uint8_t securedFamilyVersion(uint8_t family) const;
    /** @brief PID 92 (03_08_09 2.3.1.3 p.38); false while there is none: no FDSK given, nothing written. */
    bool deviceAuthenticationCode(uint8_t key[16]) const;
    /** @brief PID 93 entry of userId; false for 00h, 80h-FFh and a user without an entry (2.4.1 p.47). */
    bool passwordHash(uint8_t userId, uint8_t key[16]) const;
    /** @brief PID 91 (2.3.1.2 p.37); false while a restored secure configuration has not got it back (see restore()). */
    bool backboneKey(uint8_t key[16]) const;
    /** @brief Ex-factory PID 92, the FDSK (2.3.1.3.3 p.38); in effect until PID 92 is written and again after a factory reset. */
    void factoryDeviceAuthenticationCode(const uint8_t fdsk[16]);
    /**
     * @brief Puts a stored key back at start-up, before or after restore(), without a change report: PID 91/92 index 1,
     *        PID 93 index = User ID.
     * @details restore() of an image with a secured family drops the ex-factory keys (FDSK as PID 92, empty-password hash,
     *          zero PID 91); a key given here stays. No session until PID 92 and a hash are there again.
     */
    bool loadKey(PropertyID id, uint8_t index, const uint8_t key[16]);
    /**
     * @brief Key to keep in non-volatile memory: PID 91/92 index 1, PID 93 index = User ID, each only when written or
     *        loaded. false otherwise; the FDSK and the ex-factory empty-password hash are never handed out.
     */
    bool storedKey(PropertyID id, uint8_t index, uint8_t key[16]) const;
    /** @brief Called after a client changed PID 91-97: index = element of 91/92/93/97, family for 94, 1 for 95/96. */
    using SecureChange = void (*)(void* context, PropertyID id, uint8_t index);
    void secureChangeCallback(SecureChange callback, void* context) { _secureChange = callback; _secureChangeCtx = context; }
    /** @brief The callback registered now, to be called on by a later one. */
    SecureChange secureChangeCallback(void*& context) const { context = _secureChangeCtx; return _secureChange; }
#ifdef KNX_TUNNELING
    /**
     * @brief Whether PID 97 links userId to the tunnelling address ia: PID 97 index n is element n of PID 79, which names
     *        the PID 53 entry (03_08_09 2.3.1.8.3 p.45; 03_08_04 5.4.3.3.2 step 7 p.29). Entries out of range are skipped.
     */
    bool tunnellingUserAllowed(uint8_t userId, uint16_t ia);
#endif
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
#ifdef KNX_IS_ROUTER
    /** @brief PID_PRIORITY_FIFO_ENABLED (03_08_03 2.5.22 p.15): forwarding rule of both routing queues, true = priority/FIFO. */
    bool priorityFifo() const { return _priorityFifo; }
#endif

  private:
    // Written through the property write callback as well, so a module that only has the generic
    // propertyValueWrite() path (OFM-Network for the IP fault bit) can reach it.
    uint8_t _deviceState = 0;
    uint16_t _busyWaitTime = 100; // PID_ROUTING_BUSY_WAIT_TIME, RAM only
#ifdef KNX_IS_ROUTER
    bool _priorityFifo = true; // PID_PRIORITY_FIFO_ENABLED, RAM only
#endif
#ifndef KNX_IS_ROUTER
    uint32_t _routingMulticastRam = 0; // PID_ROUTING_MULTICAST_ADDRESS on a non-router, RAM only, never persisted
#endif
    bool _deviceStateChanged = false;
    uint32_t _knxFaultSince = 0;   // millis() the bus first looked unusable; 0 = it does not
    bool _deviceStateInit = false; // first pass seeds the timer without reporting a change

#ifdef KNX_IP_SECURE
    void secureFactoryReset();
    void secureChanged(PropertyID id, uint8_t index);
    static int8_t familySlot(uint8_t family);
    uint8_t _backboneKey[16] = {};
    uint8_t _dac[16] = {};
    uint8_t _factoryDac[16] = {};
    bool _dacValid = false;
    bool _factoryDacValid = false;
    bool _keysLost = false;     // restored with a secured family: the FDSK does not stand in for PID 92 (until a factory reset)
    bool _backboneLost = false; // the same for PID 91
    // keys that hold only ex-factory values; restore() of a secured image drops those, loaded or written ones stay
    bool _dacIsFactory = false;   // PID 92 is the FDSK stand-in
    bool _hash1IsDefault = true;  // PID 93 entry 1 is the empty-password hash
    bool _backboneIsDefault = true;
    void dropKeys();
    uint8_t _hashes[KNX_IP_SECURE_USERS][16];
    uint8_t _hashSet[(KNX_IP_SECURE_USERS + 7) / 8]; // bit per PID 93 entry that holds a hash
    uint8_t _securedFamilies[3] = {}; // PID 94 for 03h, 04h, 05h
    SecureChange _secureChange = nullptr;
    void* _secureChangeCtx = nullptr;
#endif
    DeviceObject& _deviceObject;
    Platform& _platform;
    KnxIpCounters* _counters;
};
#endif