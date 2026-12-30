/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include <stdint.h>

#ifdef KNX_GO_DIAGNOSTICS
/**
 * @brief Group Object Diagnostics (03_05_01 4.8.1) as the BAU serves it: it holds the tables and the layers.
 * @details resultLength carries the room of resultData in and the octets used out, return code first.
 */
class GoDiagnostics
{
  public:
    /** @brief PID_GO_DIAGNOSTICS WriteServiceIDs (03_05_01 4.8.1.3). */
    virtual void goDiagnosticsCommand(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) = 0;
    /** @brief PID_GO_DIAGNOSTICS ReadServiceIDs (03_05_01 4.8.1.4). */
    virtual void goDiagnosticsState(uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) = 0;
    /** @brief Whether A_GroupValue_Read/Write from source may reach the group objects (03_05_01 4.8.1.3.6 p.140). */
    virtual bool groupSenderAllowed(uint16_t source) = 0;
};
#endif
