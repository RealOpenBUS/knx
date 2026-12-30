/**
 * @copyright   Copyright (c) 2018-2022, Thomas Kunze, Waldemar Porscha
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include <cstring>

#include "address_table_object.h"
#include "bits.h"
#include "data_property.h"
#include "table_property.h"

using namespace std;

AddressTableObject::AddressTableObject(Memory& memory)
    : TableObject(memory)
{
    Property* properties[] =
    {
        new DataProperty(PID_OBJECT_TYPE, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t)OT_ADDR_TABLE),
        // 03_05_01 4.16.8.2.4 p.238: the group addresses
        new TableProperty(this, PDT_UNSIGNED_INT, [](InterfaceObject* io, uint16_t& count) -> const uint8_t* {
            AddressTableObject* t = static_cast<AddressTableObject*>(io);
            count = t->entryCount();
            return (const uint8_t*)t->_groupAddresses;
        })
    };

    TableObject::initializeProperties(sizeof(properties), properties);
}

uint16_t AddressTableObject::entryCount()
{
    // _groupAddresses is dereferenced in this very condition, so it has to be null-checked first.
    if (loadState() != LS_LOADED || _groupAddresses == nullptr || _groupAddresses[0] == 0xFFFF)
        return 0;

    // The header count is the table's own word and is indexed up to on every received group telegram. The
    // table holds one header word plus one word per entry, so anything beyond tableSize() is unbacked.
    const uint16_t count = ntohs(_groupAddresses[0]);
    if ((uint32_t)(count + 1) * sizeof(uint16_t) > tableSize())
        return 0;

    return count;
}

uint16_t AddressTableObject::getGroupAddress(uint16_t tsap)
{
    // entry 0 is the count word: TSAP 0 has no group address
    if (loadState() != LS_LOADED || tsap == 0 || tsap > entryCount())
        return 0;

    return ntohs(_groupAddresses[tsap]);
}

uint16_t AddressTableObject::getTsap(uint16_t addr)
{
    uint16_t size = entryCount();
    #ifdef USE_BINSEARCH

    uint16_t low,high,i;
    low = 1;
    high = size;

    while(low <= high)
    {
        i = (low+high)/2;
        uint16_t ga = ntohs(_groupAddresses[i]);
        if (ga == addr)
            return i;
        if(addr < ga)
            high = i - 1;
        else
            low = i + 1 ;
    }
    #else
    for (uint16_t i = 1; i <= size; i++)
        if (ntohs(_groupAddresses[i]) == addr)
            return i;
    #endif
    return 0;
}

#pragma region SaveRestore

const uint8_t* AddressTableObject::restore(const uint8_t* buffer)
{
    buffer = TableObject::restore(buffer);

    _groupAddresses = _unvalidatedImage ? nullptr : (uint16_t*)data();

    return buffer;
}

#pragma endregion

bool AddressTableObject::contains(uint16_t addr)
{
    return (getTsap(addr) > 0);
}

void AddressTableObject::beforeStateChange(LoadState& newState)
{
    TableObject::beforeStateChange(newState);
    if (newState != LS_LOADED)
        return;

    _groupAddresses = (uint16_t*)data();
}
