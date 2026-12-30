/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "config.h"
#ifdef KNX_SEGMENT_COUPLER

#include <stdint.h>
#include "knx_types.h"
#include "property.h"
#include "save_restore.h"

class Memory;

/**
 * @brief Segment Coupler resources of AN195: Coupler Type (PID 59), Load State of Router Object instance 2 (PID 5),
 *        Device Address Filter Table (PID 68), Temporary IA (PID 69), Segment Status (PID 70) and the individual address
 *        routing of AN195 2.3.3.2.2.
 * @details Coupler Type, Load State and table are one NVM record of their own; the hosting Router Objects only carry the
 *          properties.
 */
class SegmentCoupler : public SaveRestore
{
  public:
    static constexpr uint8_t kCouplerTypeDefault = 2; // Segment Coupler, KNX default for 091Ah (AN195 2.4.2.3.4 p.24)
    static constexpr uint8_t kDaTableSize = 32;       // AN195 2.4.2.1.3 p.16
    static constexpr uint32_t kTempTimeoutMs = 60000; // AN195 2.4.2.2.3.1 p.20

    explicit SegmentCoupler(Memory& memory) : _memory(memory) {}

    /** @brief Source of PID 70: side 1 primary, 2 secondary; returns true while communication is impossible. */
    void statusSource(bool (*fn)(void* ctx, uint8_t side), void* ctx)
    {
        _statusFn = fn;
        _statusCtx = ctx;
    }

    Property* createCouplerTypeProperty();
    /** @brief PID_LOAD_STATE_CONTROL of instance 2; it gates PID 68 (AN195 2.4.2.1.4 p.17, p.38: M in instance 2). */
    Property* createLoadStateProperty();
    Property* createDaFilterTableProperty();
    Property* createTempDaFilterControlProperty();
    Property* createSegmentStatusProperty(uint8_t side);

    uint8_t couplerType() const { return _couplerType; }
    /** @brief Router Object instance 2 is Loaded: PID_DA_FILTER_TABLE counts (AN195 Table 2 p.17). */
    bool tableLoaded() const { return _loadState == LS_LOADED; }

    /** @brief Routing condition of AN195 2.3.3.2.2.2/3 for a frame not addressed to the coupler, Control = PHYS_ROUTE. */
    bool routesIndividual(uint16_t destination, uint16_t ownAddress, bool fromPrimary);

    /** @brief Frames routed by PID_DA_FILTER_TABLE or the temporary IA, by the side they were sent onto; since the start, saturating. */
    uint32_t routedByTable(bool toPrimary) const { return _routedByTable[toPrimary ? 0 : 1]; }
    /** @brief The network layer routed such a frame; loop context. */
    void countRouted(bool toPrimary)
    {
        uint32_t& v = _routedByTable[toPrimary ? 0 : 1];
        if (v != 0xFFFFFFFF)
            v++;
    }

    void masterReset(EraseCode eraseCode);
    /** @brief Clears an expired temporary IA; loop context. */
    void loop();

    uint8_t* save(uint8_t* buffer) override;
    const uint8_t* restore(const uint8_t* buffer) override;
    uint16_t saveSize() override { return 2 + kDaTableSize; }

  private:
    static uint8_t readLoadState(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t writeLoadState(SegmentCoupler* sc, uint16_t start, uint8_t count, const uint8_t* data);
    void loadEvent(uint8_t event);
    static uint8_t readCouplerType(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t writeCouplerType(SegmentCoupler* sc, uint16_t start, uint8_t count, const uint8_t* data);
    static uint8_t readDaTable(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t writeDaTable(SegmentCoupler* sc, uint16_t start, uint8_t count, const uint8_t* data);
    static uint8_t readStatusPrimary(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t readStatusSecondary(SegmentCoupler* sc, uint16_t start, uint8_t count, uint8_t* data);
    uint8_t readStatus(uint8_t side, uint16_t start, uint8_t count, uint8_t* data);

    friend class TempDaFilterControlProperty;
    void tempCommand(const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);

    Memory& _memory;
    bool (*_statusFn)(void* ctx, uint8_t side) = nullptr;
    void* _statusCtx = nullptr;

    uint8_t _couplerType = kCouplerTypeDefault;
    volatile uint8_t _loadState = LS_UNLOADED; // read on the TP receive path
    uint8_t _daTable[kDaTableSize] = {};
    // Volatile (AN195 2.4.2.2.1 p.18); device address only, 0 = not set (NOTE 5 p.18). Read on the TP receive path.
    volatile uint8_t _tempDa = 0;
    volatile uint32_t _tempUntil = 0;
    uint32_t _routedByTable[2] = {}; // [to primary, to secondary]
};

#endif
