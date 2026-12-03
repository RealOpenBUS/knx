#pragma once

#include "config.h"
#ifdef USE_DATASECURE

#include "interface_object.h"
#include "knx_types.h"

class SecurityInterfaceObject: public InterfaceObject
{
public:
  SecurityInterfaceObject();

  void masterReset(EraseCode eraseCode, uint8_t channel) override;
#ifdef KNX_ACCESS_POLICY
  AccessPolicy accessPolicy(PropertyID id) const override;
#endif

  bool isSecurityModeEnabled();

  bool isLoaded();

  /**
   * @brief Sets the FDSK, the tool key while none is programmed (03_05_01 6.1.4); nullptr: the device has none.
   * Without a call the compiled default stays.
   */
  static void setFdsk(const uint8_t* key);

  const uint8_t* toolKey();                           // programmed tool key, else the FDSK; nullptr if there is neither
  const uint8_t* p2pKey(uint16_t addressIndex);       // returns p2p key for IA index
  const uint8_t* groupKey(uint16_t addressIndex);     // returns group key for group address index

  uint16_t indAddressIndex(uint16_t indAddr);         // returns 1-based index of address in security IA table

  void setSequenceNumber(bool toolAccess, uint64_t seqNum);
  uint64_t getLastValidSequenceNumber(uint16_t deviceAddr);
  void setLastValidSequenceNumber(uint16_t deviceAddr, uint64_t seqNum);

  DataSecurity getGroupObjectSecurity(uint16_t index);

  LoadState loadState();
  uint8_t* save(uint8_t* buffer) override;
  const uint8_t* restore(const uint8_t* buffer) override;
  uint16_t saveSize() override;

private:
  void setSecurityMode(bool enabled);
  /** @brief Empties a key or link table (Master Reset), its octets overwritten first. */
  void clearResource(PropertyID id);

  void clearFailureLog();
  void getFailureCounters(uint8_t* data);
  uint8_t getFromFailureLogByIndex(uint8_t index, uint8_t* data, uint8_t maxDataLen);

  void errorCode(ErrorCode errorCode);

  void loadEvent(const uint8_t* data);
  void loadEventUnloaded(const uint8_t* data);
  void loadEventLoading(const uint8_t* data);
  void loadEventLoaded(const uint8_t* data);
  void loadEventError(const uint8_t* data);

  void loadState(LoadState newState);
  LoadState _state = LS_UNLOADED;

  bool _securityModeEnabled {false};

  uint16_t getNumberOfElements(PropertyID propId);

  // Our FDSK; never part of a property (03_05_01 6.1.3)
  static uint8_t _fdsk[16];
  static bool _fdskSet;
  static uint8_t _secReport[];
  static uint8_t _secReportCtrl[];
};
#endif
