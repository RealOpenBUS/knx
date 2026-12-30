/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "table_property.h"
#include "bits.h"

#include <cstring>

uint8_t TableProperty::read(uint16_t start, uint8_t count, uint8_t* data) const
{
    uint16_t entries = 0;
    const uint8_t* table = _entries(_io, entries);
    if (start == 0)
    {
        pushWord(entries, data);
        return 1;
    }

    if (count == 0 || (uint32_t)start + count - 1 > entries)
        return 0;

    const uint8_t size = ElementSize();
    memcpy(data, table + 2 + (start - 1) * size, count * size); // behind the count word
    return count;
}

uint8_t TableProperty::write(uint16_t start, uint8_t count, const uint8_t* data)
{
    return 0;
}
