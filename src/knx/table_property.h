/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "property.h"

class InterfaceObject;

/** @brief Read-only PID_TABLE (23) of a table object: element 0 the entry count, element i the i-th entry as stored. */
class TableProperty : public Property
{
  public:
    /** @brief Returns the loaded table (count word first) and sets count to its validated entry count, 0 if unloaded. */
    typedef const uint8_t* (*Entries)(InterfaceObject* io, uint16_t& count);

    TableProperty(InterfaceObject* io, PropertyDataType type, Entries entries)
        : Property(PID_TABLE, false, type, 0xFFF, ReadLv3 | WriteLv0), _io(io), _entries(entries)
    {}

    uint8_t read(uint16_t start, uint8_t count, uint8_t* data) const override;
    uint8_t write(uint16_t start, uint8_t count, const uint8_t* data) override;

  private:
    InterfaceObject* _io;
    Entries _entries;
};
