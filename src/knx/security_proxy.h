#pragma once

#include "config.h"
#ifdef KNX_SECURITY_PROXY

#include <stdint.h>
#include <type_traits>
#include "knx_types.h"
#include "cemi_frame.h"
#include "property.h"
#include "save_restore.h"

static_assert(KNX_SECURITY_PROXY_GRP_KEYS >= 1, "KNX_SECURITY_PROXY_GRP_KEYS: at least one entry of PID_SECURITY_PROXY_GRP_KEY_TABLE");

class Memory;
class DeviceObject;
class RouterObject;
class SecureApplicationLayer;
class ProxyZoneKeyTable;

/**
 * @brief Security Proxy for group communication (AN192 2.2.2.3 p.12-13): PID_SECURITY_PROXY_GRP_KEY_TABLE (81) of the primary
 *        Router Object and the translation secured <-> plain of a routed T_Data_Group frame, decided by Table 8 p.45 and its Rule p.44.
 * @details The table is one NVM record of its own (2 + 19 * KNX_SECURITY_PROXY_GRP_KEYS octets). Crypto, Sequence Number Sending
 *          and the Last Valid SeqNr of PID 54 are those of the S-AL (AN192 2.3.3 p.49). Loop context only: frame() is one buffer.
 */
static_assert(std::is_trivially_destructible<CemiFrame>::value, "SecurityProxy builds a CemiFrame per frame in its own storage and never destroys one");
class SecurityProxy : public SaveRestore
{
  public:
    enum class Verdict : uint8_t
    {
        Unchanged,
        Block,
        Translated
    };
    static constexpr uint8_t kEntrySize = 19; // GA 2, key 16, Security Settings 1 (AN192 Figure 24 p.42)

    SecurityProxy(Memory& memory, DeviceObject& deviceObject, RouterObject& primary, SecureApplicationLayer& sal);

    /** @brief PID 81, primary Router Object only (AN192 2.7.2 p.52). */
    Property* createGroupKeyTableProperty();

    /** @brief PID 53, which makes the coupler Security Proxy for T_Data_Tag_Group; none without KNX_LTE_ROUTING. */
    void zoneKeys(const ProxyZoneKeyTable* table) { _zoneKeys = table; }

    /**
     * @brief Decision for a group frame the normal routing passes, hop count already decremented.
     * @param fromPrimary the frame arrived on the primary side
     * @param lte an LTE-HEE frame, routed by the LTE Address Routing Table: no T_Data_Group
     * @return Translated: frame() and source() hold the frame to send; call sent() after it went out
     */
    Verdict group(bool fromPrimary, NPDU& npdu, uint16_t source, uint16_t destination, bool lte = false);
    NPDU& frame() { return _frame->npdu(); }
    uint16_t source() const { return _source; }
    /** @brief The translated frame went out: its octets are overwritten. */
    void sent();

    void masterReset(EraseCode eraseCode);

    uint8_t* save(uint8_t* buffer) override;
    const uint8_t* restore(const uint8_t* buffer) override;
    uint16_t saveSize() override { return 2 + KNX_SECURITY_PROXY_GRP_KEYS * kEntrySize; }

  private:
    friend class ProxyGroupKeyTableProperty;
    uint8_t readTable(uint16_t start, uint8_t count, uint8_t* data) const;
    uint8_t writeTable(uint16_t start, uint8_t count, const uint8_t* data);
    /** @brief First entry of the group address; nullptr without one. */
    const uint8_t* entry(uint16_t groupAddress) const;
    /** @brief Empties the table, its octets overwritten. */
    void clear();
    /** @brief Overwrites the frame storage; frame() is gone. */
    void wipeFrame();

    Memory& _memory;
    DeviceObject& _deviceObject;
    RouterObject& _router;
    SecureApplicationLayer& _sal;
    const ProxyZoneKeyTable* _zoneKeys = nullptr;
    uint16_t _count = 0;
    uint8_t _table[KNX_SECURITY_PROXY_GRP_KEYS][kEntrySize] = {};
    alignas(CemiFrame) uint8_t _frameStore[sizeof(CemiFrame)] = {};
    CemiFrame* _frame = nullptr; // built in _frameStore with the octet count of the frame to send (CemiFrame::valid())
    uint16_t _source = 0;
};

#ifdef KNX_LTE_ROUTING
static_assert(KNX_SECURITY_PROXY_ZONE_KEYS >= 1 && KNX_SECURITY_PROXY_ZONE_KEYS <= 255, "KNX_SECURITY_PROXY_ZONE_KEYS out of range");

/**
 * @brief PID_SECURITY_PROXY_ZONE_KEY_TABLE (53) of the LTE Address Routing Table Object (AN192 2.3.2.2 p.47-48), kept as one NVM
 *        record of its own (2 + 20 * KNX_SECURITY_PROXY_ZONE_KEYS octets).
 * @details The table decides whether the coupler is Security Proxy for T_Data_Tag_Group (2.2.2.4 p.14-15); a tag group frame is
 *          not translated with it.
 */
class ProxyZoneKeyTable : public SaveRestore
{
  public:
    static constexpr uint8_t kEntrySize = 20; // EFF 1, zone address 2, key 16, Security Settings 1 (AN192 Figure 26 p.47)

    ProxyZoneKeyTable(Memory& memory, RouterObject& primary);

    /** @brief PID 53 of the LTE Address Routing Table Object (AN192 2.2.2.2 p.11). */
    Property* createProperty();
    /** @brief Security Proxy for T_Data_Tag_Group: entries and Router Object 1 Loaded (AN192 2.3.2.2.6 p.48). */
    bool active() const;

    void masterReset(EraseCode eraseCode);

    uint8_t* save(uint8_t* buffer) override;
    const uint8_t* restore(const uint8_t* buffer) override;
    uint16_t saveSize() override { return 2 + KNX_SECURITY_PROXY_ZONE_KEYS * kEntrySize; }

  private:
    friend class ProxyZoneKeyTableProperty;
    uint8_t readTable(uint16_t start, uint8_t count, uint8_t* data) const;
    uint8_t writeTable(uint16_t start, uint8_t count, const uint8_t* data);
    void clear();

    Memory& _memory;
    RouterObject& _router;
    uint16_t _count = 0;
    uint8_t _table[KNX_SECURITY_PROXY_ZONE_KEYS][kEntrySize] = {};
};
#endif

#endif
