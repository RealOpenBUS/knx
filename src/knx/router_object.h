/**
 * @copyright   Copyright (c) 2020-2024, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"

#include "table_object.h"
#include "knx_types.h"

#if defined(KNX_ROUTER_OBJECT_SECONDARY) && !defined(KNX_IS_ROUTER)
    #error "KNX_ROUTER_OBJECT_SECONDARY adds the Router Object of the secondary side to the KNXnet/IP router and needs KNX_IS_ROUTER (mask 091A)"
#endif

class Memory;

enum CouplerModel
{
    Model_1x,
    Model_20
};

enum RouterObjectType
{
    Primary,
    Secondary,
    Single     // Not used, just a placeholder for better readability for coupler model 1.x
};

class RouterObject : public TableObject
{
public:
  RouterObject(Memory& memory, uint32_t staticTableAdr = 0, uint32_t staticTableSize = 0);

  void initialize1x(DptMedium mediumType, uint16_t maxApduSize);
  void initialize20(uint8_t objIndex, DptMedium mediumType, RouterObjectType rtType, uint16_t maxApduSize);
  void initialize(CouplerModel model, uint8_t objIndex, DptMedium mediumType, RouterObjectType rtType, uint16_t maxApduSize);

  bool isGroupAddressInFilterTable(uint16_t groupAddress);

  // Read-only view of the filter table for diagnostics: one bit per group address, nullptr when the
  // table is not loaded. isGroupAddressInFilterTable() answers one address and re-reads
  // PID_FILTER_TABLE_USE every time -- scanning all 65536 addresses that way is not affordable.
  // Only while the table is really loaded: _data survives LS_LOADING and LS_ERROR, and the routing
  // path itself filters everything in those states (isGroupAddressInFilterTable returns false).
  const uint8_t* filterTableData() { return loadState() == LS_LOADED ? data() : nullptr; }
  uint32_t filterTableSize() { return loadState() == LS_LOADED ? tableSize() : 0; }
  bool filterTableInUse();

  bool isRfSbcRoutingEnabled();
  bool isIpSbcRoutingEnabled();

#ifdef KNX_IS_ROUTER
  // PID_COUPL_SERV_CONTROL (03_05_01 4.5.8 p.99), coupler model 1.x only
  static constexpr uint8_t kSnaHeartbeat = 0x02;   // EN_SNA_HEARTBEAT
  static constexpr uint8_t kSnaUpdateWrite = 0x04; // EN_SNA_UPDATE_WRITE
  static constexpr uint8_t kSnaRead = 0x08;        // EN_SNA_READ, the default (d)
  static constexpr uint8_t kSublineStatus = 0x10;  // EN_SUBLINE_STATUS
  /** @brief The bits a write may set: bit 0 (inconsistency check, not in Prof 5.5.6 p.62) and 5-7 (reserved) are refused. */
  static constexpr uint8_t kCouplServSupported = kSnaHeartbeat | kSnaUpdateWrite | kSnaRead | kSublineStatus;
  /** @brief Value of PID_COUPL_SERV_CONTROL; 0 if the object has none (coupler model 2.0). */
  uint8_t couplServControl();
  /** @brief Back to the default 08h, as a factory reset does (03_05_02 3.7.1.2 p.82). */
  void resetCouplServControl();
  /** @brief restore() of an image without PID 57 (apiVersion 2, and the layout before PID 57): PID 57 keeps its default. */
  const uint8_t* restoreLegacy(const uint8_t* buffer) override;
  uint16_t saveSizeBefore57() override;
  uint32_t layoutTagBefore57() override;
#endif
#ifdef KNX_ACCESS_POLICY
  AccessPolicy accessPolicy(PropertyID id) const override;
#endif

  /** @brief As TableObject; 02h/07h clear the octets of the fixed filter table of mask 091A and leave it Loaded without a table. */
  void masterReset(EraseCode eraseCode, uint8_t channel) override;

  const uint8_t* restore(const uint8_t* buffer) override;

protected:
  void beforeStateChange(LoadState& newState) override;
  void loadEvent(const uint8_t* data) override;

private:
#ifdef KNX_IS_ROUTER
  Property* _couplServ = nullptr; // PID 57 of coupler model 1.x, the one record images before it lack
#endif
  // Function properties
  void functionRouteTableControl(bool isCommand, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
  void functionRfEnableSbc(bool isCommand, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
  void functionIpEnableSbc(bool isCommand, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength);
  void setIpSbcRouting(bool enable);

  uint32_t filterTableOctets(); // octets the allocation really holds, capped at the full span
  bool filterTableReadable();   // data() present and at least one octet allocated
  bool commandClearSetRoutingTable(bool bitIsSet);
  bool statusClearSetRoutingTable(bool bitIsSet);
  bool commandClearSetGroupAddress(uint16_t startAddress, uint16_t endAddress, bool bitIsSet);
  bool statusClearSetGroupAddress(uint16_t startAddress, uint16_t endAddress, bool bitIsSet);

  bool _rfSbcRoutingEnabled = false;
  // 03_05_01 4.5.16.1.1: the IP System Broadcast Routing Mode falls back to "Disable" 20 s after it was
  // enabled, and another command prolongs it. Kept as a deadline instead of a flag plus a tick: the mode
  // is only ever read on the routing path, so it can expire lazily. 0 means disabled.
  uint32_t _ipSbcRoutingUntil = 0;
  static constexpr uint32_t kIpSbcRoutingTimeoutMs = 20000;
  CouplerModel _model = CouplerModel::Model_20;
};

#ifdef KNX_ROUTER_OBJECT_SECONDARY
/**
 * @brief Router Object of the secondary side (TP) of mask 091A, next to the coupler model 1.x object of the primary side.
 * @details Profile 091Ah has a single Router Object; the second one comes with the Security Proxy (AN192 2.3.1 p.21) and
 *          the Segment Coupler (AN195 2.8.4.1.3 p.38). It holds only secondary-side resources and persists nothing.
 */
class RouterObjectSecondary : public InterfaceObject
{
  public:
    RouterObjectSecondary();
#if defined(KNX_ACCESS_POLICY) && (defined(KNX_SECURITY_PROXY) || defined(KNX_SEGMENT_COUPLER))
    AccessPolicy accessPolicy(PropertyID id) const override;
#endif
};
#endif
