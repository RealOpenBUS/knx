/**
 * @copyright   Copyright (c) 2018-2019, Thomas Kunze
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "table_object.h"
#include "group_object.h"
#include "go_diagnostics.h"

class GroupObjectTableObject : public TableObject
{
    friend class GroupObject;

  public:
    GroupObjectTableObject(Memory& memory);
    virtual ~GroupObjectTableObject();
    uint16_t entryCount();
    GroupObject& get(uint16_t asap);
    void groupObjects(GroupObject* objs, uint16_t size);

    const uint8_t* restore(const uint8_t* buffer) override;
#ifdef KNX_GO_DIAGNOSTICS
    /** @brief The server of PID_GO_DIAGNOSTICS (03_05_01 4.8.1); without one every request gets E_ERROR. */
    void goDiagnostics(GoDiagnostics* server) { _goDiagnostics = server; }
    /** @brief Group Object Descriptor of asap, 1..entryCount() (03_05_01 4.18.6.2.4.1.1 Table 87 p.271). */
    uint16_t descriptor(uint16_t asap);
#endif

  protected:
    void beforeStateChange(LoadState& newState) override;

  private:
    void freeGroupObjects();
    bool initGroupObjects();
    uint16_t* _tableData = 0;
    GroupObject* _groupObjects = 0;
    uint16_t _groupObjectCount = 0;
#ifdef KNX_GO_DIAGNOSTICS
    GoDiagnostics* _goDiagnostics = nullptr;
#endif
};