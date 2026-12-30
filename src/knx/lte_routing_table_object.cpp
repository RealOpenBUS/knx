/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "config.h"
#ifdef KNX_LTE_ROUTING

#include "lte_routing_table_object.h"
#include "bits.h"
#include "callback_property.h"
#include "memory.h"

// PID_LTE_ROUTESELECT (03_05_01 4.6.3 p.111): LTESUB bits 0-1, LTEMAIN bits 4-5; bits 2-3 and 6-7 reserved.
static constexpr uint8_t kSelectPass = 1;
static constexpr uint8_t kSelectNormal = 3;
static constexpr uint8_t kSelectDefault = 0x33; // LTESUB_NORMAL | LTEMAIN_NORMAL, both marked (d)
static constexpr uint8_t kSelectReserved = 0xCC;
// PID_LTE_ROUTETABLE entry (4.6.4 p.111): octet 1 = b7 primary->secondary blocked, b6 secondary->primary blocked, b3-0 EFF
static constexpr uint8_t kEntrySize = 5;
static constexpr uint8_t kBlockedToSecondary = 0x80;
static constexpr uint8_t kBlockedToPrimary = 0x40;

LteRoutingTableObject::RouteSelectProperty::RouteSelectProperty()
    : DataProperty(PID_LTE_ROUTESELECT, true, PDT_BITSET8, 1, ReadLv3 | WriteLv0, kSelectDefault)
{}

uint8_t LteRoutingTableObject::RouteSelectProperty::write(uint16_t start, uint8_t count, const uint8_t* data)
{
    if (start == 1 && count == 1)
    {
        const uint8_t v = data[0];
        if ((v & kSelectReserved) != 0 || (v & 0x03) == 0 || (v & 0x30) == 0)
            return 0;
    }
    return DataProperty::write(start, count, data);
}

LteRoutingTableObject::LteRoutingTableObject(Memory& memory) : _memory(memory)
{
    _select = new RouteSelectProperty();
    _table = new DataProperty(PID_LTE_ROUTETABLE, true, PDT_GENERIC_05, KNX_LTE_ROUTETABLE_ENTRIES, ReadLv3 | WriteLv0);

    // Prof A.3.4 p.160: PID 1 3/x, PID 5, 51 and 52 3/0
    Property* properties[] = {
        new DataProperty(PID_OBJECT_TYPE, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t)OT_LTE_ADDR_ROUTING_TABLE),
        new CallbackProperty<LteRoutingTableObject>(this, PID_LOAD_STATE_CONTROL, true, PDT_CONTROL, 1, ReadLv3 | WriteLv0,
            [](LteRoutingTableObject* obj, uint16_t start, uint8_t count, uint8_t* data) -> uint8_t {
                if (start == 0)
                {
                    pushWord(1, data);
                    return 1;
                }
                data[0] = obj->_state;
                return 1;
            },
            [](LteRoutingTableObject* obj, uint16_t start, uint8_t count, const uint8_t* data) -> uint8_t {
                obj->loadEvent(data[0]);
                return 1;
            }),
        _select,
        _table,
    };
    initializeProperties(sizeof(properties), properties);
}

void LteRoutingTableObject::loadState(LoadState state)
{
    if (state == _state)
        return;
    _state = state;
    _memory.scheduleSave(); // 4.23.2.2 p.293: the load state is kept in non-volatile memory
}

// 03_05_01 Table 94 p.296 for the events of Table 31 p.110, the recommended transition where the table offers a choice.
// Unknown events change nothing (4.23.2.3.2 p.294); no event needs memory, so Loading completes at once.
void LteRoutingTableObject::loadEvent(uint8_t event)
{
    switch (_state)
    {
        case LS_UNLOADED:
            if (event == LE_START_LOADING)
                loadState(LS_LOADING);
            break;
        case LS_LOADED:
            if (event == LE_START_LOADING)
                loadState(LS_LOADING);
            else if (event == LE_ADDITIONAL_LOAD_CONTROLS)
                loadState(LS_ERROR);
            else if (event == LE_UNLOAD)
                loadState(LS_UNLOADED);
            break;
        case LS_LOADING:
            if (event == LE_LOAD_COMPLETED)
                loadState(LS_LOADED);
            else if (event == LE_UNLOAD)
                loadState(LS_UNLOADED);
            break;
        case LS_ERROR:
            if (event == LE_UNLOAD)
                loadState(LS_UNLOADED);
            break;
        default:
            break;
    }
}

bool LteRoutingTableObject::isRouted(uint8_t eff, uint16_t zoneAddress, bool fromPrimary) const
{
    uint8_t select = 0;
    _select->read(select);
    const uint8_t mode = fromPrimary ? (uint8_t)((select >> 4) & 0x03) : (uint8_t)(select & 0x03);
    if (mode == kSelectPass)
        return true;
    if (mode != kSelectNormal)
        return false; // BLOCK; "not used" is refused on write

    // 4.6.2 p.110: the table is to be checked, so nothing is routed unless it is Loaded
    if (_state != LS_LOADED)
        return false;

    uint8_t length[2] = {0, 0};
    _table->read(0, 1, length);
    const uint16_t entries = getWord(length);
    if (entries == 0)
        return true; // 4.6.4 p.111: current length zero routes all

    const uint8_t* table = _table->data();
    const uint8_t blocked = fromPrimary ? kBlockedToSecondary : kBlockedToPrimary;
    for (uint16_t i = 0; i < entries; i++)
    {
        const uint8_t* e = table + i * kEntrySize;
        // 4.6.4 p.112: (ZA AND Mask) = Base with a free direction; the EFF is part of the zone address and compared too
        if ((e[0] & 0x0F) == eff && (e[0] & blocked) == 0 && (zoneAddress & getWord(e + 3)) == getWord(e + 1))
            return true;
    }
    return false;
}

void LteRoutingTableObject::masterReset(EraseCode eraseCode, uint8_t channel)
{
    (void)channel;
    if (eraseCode != EraseCode::FactoryReset && eraseCode != EraseCode::FactoryResetWithoutIA)
        return;

    // the delivery state of 4.6.2 p.110 and 4.6.3 p.111
    const uint8_t empty[2] = {0, 0};
    _table->write(0, 1, empty);
    const uint8_t select = kSelectDefault;
    _select->write(1, 1, &select);
    loadState(LS_LOADED);
}

void LteRoutingTableObject::writeProperty(PropertyID id, uint16_t start, uint8_t* data, uint8_t& count)
{
    InterfaceObject::writeProperty(id, start, data, count);
    // PID 51 and 52; a load event saves in loadState() only when the state changes
    if (count != 0 && id != PID_LOAD_STATE_CONTROL)
        _memory.scheduleSave();
}

uint8_t* LteRoutingTableObject::save(uint8_t* buffer)
{
    buffer = pushByte(_state, buffer);
    return InterfaceObject::save(buffer);
}

const uint8_t* LteRoutingTableObject::restore(const uint8_t* buffer)
{
    uint8_t state = 0;
    buffer = popByte(state, buffer);
    // Table 94 p.296, device restart: each final state stays; anything else is not a state this object writes
    _state = (state == LS_UNLOADED || state == LS_LOADED || state == LS_LOADING || state == LS_ERROR) ? (LoadState)state : LS_UNLOADED;
    return InterfaceObject::restore(buffer);
}

uint16_t LteRoutingTableObject::saveSize()
{
    return 1 + InterfaceObject::saveSize();
}
#endif
