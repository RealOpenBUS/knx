/**
 * @copyright   Copyright (c) 2018-2022, Thomas Kunze, Bernator and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "table_object.h"

class AssociationTableObject : public TableObject
{
  public:
    AssociationTableObject(Memory& memory);

    const uint8_t* restore(const uint8_t* buffer) override;

    int32_t translateAsap(uint16_t asap);
    int32_t nextAsap(uint16_t tsap, uint16_t& startIdx);
    /** @brief TSAP of the next association of asap from startIdx on; -1 after the last one. */
    int32_t nextTsap(uint16_t asap, uint16_t& startIdx);

  protected:
    void beforeStateChange(LoadState& newState) override;

  private:
    uint16_t entryCount();
    uint16_t getTSAP(uint16_t idx);
    uint16_t getASAP(uint16_t idx);
    void prepareBinarySearch();
    uint16_t* _tableData = 0;
    uint16_t sortedEntryCount = 0;
};
