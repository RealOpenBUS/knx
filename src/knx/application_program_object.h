/**
 * @copyright   Copyright (c) 2018-2020, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "table_object.h"
#include "bits.h"

// 0100h is a product convention, not a spec constant -- only the filter table at 0200h-21FFh is fixed
// (03_05_01 5.2.1.2 p.311). Overridable so parameters can be placed above the filter table.
#ifndef KNX_091A_APPLICATION_PROGRAM_ADDR
    #define KNX_091A_APPLICATION_PROGRAM_ADDR 0x0100
#endif
#ifndef KNX_091A_APPLICATION_PROGRAM_SIZE
    #define KNX_091A_APPLICATION_PROGRAM_SIZE 0x0100
#endif

class ApplicationProgramObject : public TableObject
{
  public:
    /**
     * @brief Application program with its load state machine (03_05_01 4.21).
     * @param objectType OT_APPLICATION_PROG for Application Program 1, OT_INTERFACE_PROG for Application Program 2.
     */
    ApplicationProgramObject(Memory& memory, ObjectType objectType = OT_APPLICATION_PROG);
    uint8_t* save(uint8_t* buffer) override;
    const uint8_t* restore(const uint8_t* buffer) override;
    uint16_t saveSize() override;
    uint8_t* data(uint32_t addr);
    uint8_t getByte(uint32_t addr);
    uint16_t getWord(uint32_t addr);
    uint32_t getInt(uint32_t addr);
    double getFloat(uint32_t addr, ParameterFloatEncodings encoding);
    void beforeStateChange(LoadState& newState) override;
    void loadEvent(const uint8_t* data) override;
#if defined(KNX_ACCESS_POLICY) && defined(USE_DATASECURE)
    /**
     * @brief PID_OPERATION_MODE 3FF/00C (AN193 v04 p.11, TSSJ template v28 6.1.6); without Data Security the default stays.
     *        03_05_01 4.4.1 p.86 says 15F, but the template writes PID 52 plain with Security Mode off.
     */
    AccessPolicy accessPolicy(PropertyID id) const override
    {
        return id == PID_OPERATION_MODE ? Policy::OperationMode : TableObject::accessPolicy(id);
    }
#endif

    /** @brief Run state Terminated, i.e. the executable part is stopped (03_05_01 4.24 p.298). */
    bool applicationStopped() const { return _applicationStopped; }
    void applicationStopped(bool value) { _applicationStopped = value; }

    /** @brief Set by a BAU that really holds its executable part, and for Application Program 2; others refuse Restart and Stop.
     *  @details Table 96 p.299 makes the events optional, so a BAU without a gate must not report a state it never
     *           enters. 4.21.2.6 p.290 requires them for Application Program 2; this stack runs nothing of it, so there
     *           the state is only reported. */
    bool runControlWritable() const { return _runControlWritable; }
    void runControlWritable(bool value) { _runControlWritable = value; }

#ifdef KNX_GO_DIAGNOSTICS
    /** @brief Diagnostic Mode of PID_OPERATION_MODE (03_05_01 4.4.1); checks time-out, load and run state first. */
    bool diagnosticMode();
    /** @brief Ends Diagnostic Mode after its time-out or once the program is no longer Loaded and Running (4.4.1.1, 4.4.1.4). */
    void updateOperationMode() { updateOperationMode(millis()); }
    /** @brief Limits A_GroupValue_Read/Write to one sender until Diagnostic Mode ends (03_05_01 4.8.1.3.6 p.140). */
    void limitGroupSenders(uint16_t source);
    /** @brief Whether group communication from source passes the sender limit. */
    bool groupSenderAllowed(uint16_t source);
#endif

  private:
#ifdef KNX_GO_DIAGNOSTICS
    void updateOperationMode(uint32_t now);
    void operationMode(bool diagnostic, uint32_t now);
    void operationModeResult(uint8_t returnCode, uint8_t serviceId, uint32_t now, uint8_t* resultData, uint8_t& resultLength);
    static void operationModeCommand(ApplicationProgramObject* io, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
    static void operationModeState(ApplicationProgramObject* io, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
    bool _diagnosticMode = false;
    bool _senderLimited = false;
    uint16_t _senderLimit = 0;
    uint32_t _diagnosticSince = 0;
#endif
    // Written from the main loop, read from the receive context; byte-atomic, so volatile is enough.
    volatile bool _applicationStopped = false;
    bool _runControlWritable = false;
    uint8_t _peiType = 0; // PID_PEI_TYPE as written
};
