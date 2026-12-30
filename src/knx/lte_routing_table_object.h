/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "config.h"
#ifdef KNX_LTE_ROUTING

#include "interface_object.h"
#include "data_property.h"

class Memory;

/** Entries of PID_LTE_ROUTETABLE; 03_05_01 4.6.4 p.111 requires at least 32. */
#ifndef KNX_LTE_ROUTETABLE_ENTRIES
#define KNX_LTE_ROUTETABLE_ENTRIES 32
#endif
static_assert(KNX_LTE_ROUTETABLE_ENTRIES >= 32 && KNX_LTE_ROUTETABLE_ENTRIES <= 255, "KNX_LTE_ROUTETABLE_ENTRIES out of range");

/**
 * @brief LTE Address Routing Table Object (object type 7, 03_05_01 4.6 p.110-112): PID 5, 51, 52 and the routing
 *        condition for LTE-HEE extended address type frames.
 */
class LteRoutingTableObject : public InterfaceObject
{
  public:
    explicit LteRoutingTableObject(Memory& memory);

    /** @brief Routing condition of an LTE-HEE frame (EFF 01xxb) per PID 51 and, with NORMAL, the table (4.6.4 p.112). */
    bool isRouted(uint8_t eff, uint16_t zoneAddress, bool fromPrimary) const;

    LoadState loadState() const { return _state; }
    void masterReset(EraseCode eraseCode, uint8_t channel) override;
    void writeProperty(PropertyID id, uint16_t start, uint8_t* data, uint8_t& count) override;
#if defined(KNX_ACCESS_POLICY) && defined(KNX_SECURITY_PROXY)
    /** @brief PID 53 00C/00C (AN192 2.3.2.2 p.47); every other property 3FF/0CC. */
    AccessPolicy accessPolicy(PropertyID id) const override
    {
        return id == PID_SECURITY_PROXY_ZONE_KEY_TABLE ? Policy::ToolOnly : Policy::Default;
    }
#endif

    uint8_t* save(uint8_t* buffer) override;
    const uint8_t* restore(const uint8_t* buffer) override;
    /** @brief An image of apiVersion 2 has no record of this object: nothing is read, the defaults stay. */
    const uint8_t* restoreLegacy(const uint8_t* buffer) override { return buffer; }
    uint16_t saveSize() override;

  private:
    /** @brief PID_LTE_ROUTESELECT: refuses reserved bits and a field set to 0 (not used), 4.6.3 p.111. */
    class RouteSelectProperty : public DataProperty
    {
      public:
        RouteSelectProperty();
        using Property::read;
        using Property::write;
        uint8_t write(uint16_t start, uint8_t count, const uint8_t* data) override;
    };

    void loadEvent(uint8_t event);
    void loadState(LoadState state);

    Memory& _memory;
    LoadState _state = LS_LOADED; // 4.6.2 p.110: the default load state is Loaded
    RouteSelectProperty* _select = nullptr;
    DataProperty* _table = nullptr;
};
#endif
