/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once

#include "config.h"
#ifdef KNX_SECURITY_PROXY

#include <stdint.h>
#include "knx_types.h"
#include "property.h"
#include "save_restore.h"

static_assert(KNX_PTP_TEMP_ENTRIES >= 1, "KNX_PTP_TEMP_ENTRIES: at least one white list range (AN192 2.3.1.3.4 p.27)");

class Memory;
class DeviceObject;

/**
 * @brief Extended routing algorithm of the Security Proxy (AN192 2.2.2): PID_PTP_CONFIG (80), PID_BC_CONFIG (82),
 *        PID_PTP_ROUTING_TEMP (83) and PID_BC_ROUTING_TEMP (84) of both Router Objects, and the decision they make.
 * @details PID 80 and 82 of both sides are one NVM record (4 octets); white lists and temporary modes are volatile.
 *          Side Primary is Router Object instance 1, Secondary instance 2 (AN192 2.3.1 p.21).
 */
class ExtendedRouting : public SaveRestore
{
  public:
    enum class Side : uint8_t
    {
        Primary = 0,
        Secondary = 1
    };
    /** @brief Frame class of the decision: point-to-point, broadcast or system broadcast. */
    enum class FrameClass : uint8_t
    {
        Ptp,
        Bc,
        Sbc
    };

    static constexpr uint8_t kBlock = 0x00;         // PTP_ROUTE / BC_ROUTE = BLOCK (AN192 p.23, p.25)
    static constexpr uint8_t kRule = 0x01;          // RULE, the KNX default (AN192 p.23, p.25)
    static constexpr uint32_t kTempTimeoutMs = 60000; // AN192 p.29 (white list), p.35 (temporary modes)

    /** @param sbcPrimary/sbcSecondary true when the side supports the SBC services of PID 84 (KNX IP, AN192 2.7.2.1 p.52) */
    ExtendedRouting(Memory& memory, DeviceObject& deviceObject, bool sbcPrimary, bool sbcSecondary);

    Property* createPtpConfigProperty(Side side);
    Property* createBcConfigProperty(Side side);
    /** @brief PID 83, primary Router Object only (AN192 2.7.2 p.52). */
    Property* createPtpRoutingTempProperty();
    Property* createBcRoutingTempProperty(Side side);

    /**
     * @brief Decision of AN192 2.2.2.5 p.15-17 and 2.2.2.6 p.19 for a frame the normal routing conditions pass.
     * @param to side the frame is sent onto
     * @return false when the Security Proxy holds the frame
     */
    bool routes(Side to, FrameClass cls, uint16_t source, uint16_t destination) const;

    /** @brief PTP_ROUTE of PID 80 of a side: kBlock or kRule (AN192 2.3.1.1 p.22-23). */
    uint8_t ptpRoute(Side side) const { return _ptp[(uint8_t)side] & 0x03; }
    /** @brief BC_ROUTE of PID 82 of a side: kBlock or kRule (AN192 2.3.1.2 p.24-25). */
    uint8_t bcRoute(Side side) const { return _bc[(uint8_t)side] & 0x03; }

    /** @brief Ends expired white lists and temporary modes; loop context. */
    void loop();
    void masterReset(EraseCode eraseCode);

    uint8_t* save(uint8_t* buffer) override;
    const uint8_t* restore(const uint8_t* buffer) override;
    /** @brief An apiVersion 2 image has no record of it: PID 80 and 82 keep their defaults. */
    const uint8_t* restoreLegacy(const uint8_t* buffer) override { return buffer; }
    uint16_t saveSize() override { return 4; }

  private:
    struct Entry
    {
        uint16_t user;
        uint16_t start;
        uint16_t count; // 0 = free
        uint32_t until;
    };
    static constexpr uint8_t kModeBc = 0x01;
    static constexpr uint8_t kModeSbc = 0x02;

    friend class PtpRoutingTempProperty;
    friend class BcRoutingTempProperty;
    void ptpTempCommand(const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
    void ptpTempState(const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
    void bcTempCommand(uint8_t side, const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
    void bcTempState(uint8_t side, const uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);

    static uint8_t readConfig(const uint8_t& value, uint16_t start, uint8_t* data);
    uint8_t writeConfig(uint8_t& value, uint8_t written);
    static uint8_t readPtpPrimary(ExtendedRouting* er, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t readPtpSecondary(ExtendedRouting* er, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t readBcPrimary(ExtendedRouting* er, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t readBcSecondary(ExtendedRouting* er, uint16_t start, uint8_t count, uint8_t* data);
    static uint8_t writePtpPrimary(ExtendedRouting* er, uint16_t start, uint8_t count, const uint8_t* data);
    static uint8_t writePtpSecondary(ExtendedRouting* er, uint16_t start, uint8_t count, const uint8_t* data);
    static uint8_t writeBcPrimary(ExtendedRouting* er, uint16_t start, uint8_t count, const uint8_t* data);
    static uint8_t writeBcSecondary(ExtendedRouting* er, uint16_t start, uint8_t count, const uint8_t* data);

    static bool live(const Entry& e, uint32_t now) { return e.count != 0 && (int32_t)(e.until - now) > 0; }
    uint8_t modes(uint8_t side, uint32_t now) const { return (int32_t)(_tempUntil[side] - now) > 0 ? _tempModes[side] : 0; }
    bool whiteListed(uint16_t source, uint16_t destination, uint32_t now) const;
    bool hasUser(uint16_t user, uint32_t now) const;
    /** @brief Partner range [start, start + count - 1] of user covered by its live ranges. */
    bool covers(uint16_t user, uint32_t first, uint32_t last, uint32_t now) const;

    Memory& _memory;
    DeviceObject& _deviceObject;
    bool _sbc[2];
    uint8_t _ptp[2] = {kRule, kRule};
    uint8_t _bc[2] = {kRule, kRule};
    // Volatile (AN192 p.35, p.41: every reset and power cycle give the KNX default)
    uint8_t _tempModes[2] = {0, 0};
    uint32_t _tempUntil[2] = {0, 0};
    Entry _entries[KNX_PTP_TEMP_ENTRIES] = {};
};

#endif
