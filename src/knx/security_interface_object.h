/**
 * @copyright   Copyright (c) 2020-2022, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "config.h"
#ifdef USE_DATASECURE

#include "interface_object.h"
#include "knx_types.h"
#include "secure_counter_storage.h"

// Elements of PID_GO_SECURITY_FLAGS, one per group object of the same index (03_05_01 6.3.15.2 p.349): at least MAIN_MaxKoNumber
#ifndef KNX_GO_SECURITY_FLAGS_MAX
    #define KNX_GO_SECURITY_FLAGS_MAX 256
#endif

class Memory;

class SecurityInterfaceObject: public InterfaceObject
{
public:
  /** @brief Maximum entries of PID_P2P_KEY_TABLE, PID_GRP_KEY_TABLE and PID_SECURITY_INDIVIDUAL_ADDRESS_TABLE.
   *  A Secure application plans at most these as MaxSecurity*Entries (knxprod.h MAIN_MaxSecurity*). */
  static constexpr uint16_t P2PKeyTableEntries = 1;
  static constexpr uint16_t GroupKeyTableEntries = 50;
  static constexpr uint16_t IndividualAddressTableEntries = 32;

  /** @brief @p memory stores the Load State after each change, as for the tables. */
  explicit SecurityInterfaceObject(Memory& memory);

  void masterReset(EraseCode eraseCode, uint8_t channel) override;
  /** @brief After the knx memory of a Master Reset was written: the re-initialisation of 02h, stored at once. */
  void afterMasterReset();
  void writeProperty(PropertyID id, uint16_t start, uint8_t* data, uint8_t& count) override;
#ifdef KNX_ACCESS_POLICY
  AccessPolicy accessPolicy(PropertyID id) const override;
#endif

  bool isSecurityModeEnabled();
  /** @brief The Security Mode changed and the knx memory does not hold it yet: due SecurityModeSaveDelayMs after
   *         the last change, every change (kept over a power cut: 08_TSSJ 3.8.12.1 p.134). */
  bool securityModeSaveDue(uint32_t now);
  /** @brief The save of the Security Mode starts now: one write per change, also when the memory refuses it. */
  void securityModeSaving(uint32_t now);
  static constexpr uint32_t SecurityModeSaveDelayMs = 2000; // the response leaves first; changes in a row give one save

  bool isLoaded();

  /**
   * @brief Sets the FDSK, the tool key while none is programmed (03_05_01 6.1.4); nullptr: the device has none.
   * Without a call the compiled default stays.
   */
  static void setFdsk(const uint8_t* key);

  const uint8_t* toolKey();                           // programmed tool key, else the FDSK; nullptr if there is neither
  const uint8_t* p2pKey(uint16_t addressIndex);       // returns p2p key for IA index
  /** @brief Roles R15..R0 of the P2P entry of an IA index (03_05_01 6.3.6.2 p.331); 0 without an entry or not Loaded. */
  uint16_t p2pRoles(uint16_t addressIndex);
  const uint8_t* groupKey(uint16_t addressIndex);     // returns group key for group address index

  uint16_t indAddressIndex(uint16_t indAddr);         // returns 1-based index of address in security IA table

  /**
   * @brief Storage of Sequence Number Sending and of the Sequence Number for Tool Access (03_03_07 5.3.1 p.156).
   * Without it, or before it is ready, no secure frame is sent or taken.
   */
  void counterStorage(const SecureCounterStorage* storage);
  /** @brief Starts both counters from the storage (once per start); true while they run. */
  bool countersReady();
  /**
   * @brief Sequence Number Sending may go out now: counters run, below FFFFFFFFFFFFh, stored ahead; else asks to store it,
   *        at once (StateNow) for the first frame of a start, or within SyncSavesPerHour when the stored value is exact.
   */
  bool sendable();
  /** @brief Sequence Number Sending: the SeqNr of the next secure frame (PID_SEQUENCE_NUMBER_SENDING). */
  uint64_t sequenceNumberSending() const { return _sequenceNumberSending; }
  /** @brief A frame left with sequenceNumberSending(): counts it up (03_03_07 5.3.1 p.155). */
  void sequenceNumberSent();
  /** @brief Sets Sequence Number Sending (S-A_Sync, PID 59); false for 0 or before the counters run. */
  bool sequenceNumberSending(uint64_t seqNum);
  /**
   * @brief A tool write of PID 59: sets it and stores the value after its answer exactly, at once (TSSJ 3.8.15.7 p.173);
   *        past SyncSavesPerHour, or when that save writes nothing, as S-A_Sync does (a reservation of the store loop).
   */
  bool writeSequenceNumberSending(uint64_t seqNum);
  /** @brief Sequence Number for Tool Access: the last SeqNr taken with the Tool Access flag (03_05_01 6.2 p.325). */
  uint64_t lastValidToolSequenceNumber() const { return _lastValidToolSequenceNumber; }
  /** @brief Raises the Sequence Number for Tool Access and asks to store it past stored + D - lead. */
  void lastValidToolSequenceNumber(uint64_t seqNum);
  /** @brief Asks to store both counters as they are, for a controlled restart (03_03_07 5.3.1 p.156 power down); the erase
   *         code of a Master Reset that follows clears PID 57 first. */
  void beforeRestart(EraseCode eraseCode = Void);

  // reservation as for mc_timer (03_08_09 2.2.4.2 p.36), in frames: a value above stored + D is used only once stored
  static constexpr uint64_t CounterInterval = 0x100000; // D
  static constexpr uint64_t CounterLead = 0x40000;      // frames before stored + D the next value is asked to be stored
  static constexpr uint64_t InitialSequenceNumber = 1;  // ex-factory Sequence Number Sending, 1 to 255 (03_03_07 5.3.1 p.156)
  static constexpr uint8_t SyncSavesPerHour = 12;       // at-once saves of a PID 59 write and of sendable(); EITT TSSJ needs 6
  static constexpr uint64_t FloorCap = 0xFF00;          // highest re-initialisation from the floor: +20 steps stay 16 bit (TSSJ 3.8.15.7 p.176)

  uint64_t getLastValidSequenceNumber(uint16_t deviceAddr);
  /** @brief Sets the Last Valid SeqNr of an IA in PID 54 and reports the state as changed. */
  void setLastValidSequenceNumber(uint16_t deviceAddr, uint64_t seqNum);

  DataSecurity getGroupObjectSecurity(uint16_t index);
  /** @brief Flags C (b1) and A (b0) of a group object (03_05_01 6.3.15.2 p.349); 0 without an element. */
  uint8_t groupObjectSecurityFlags(uint16_t index);
  /** @brief A frame secured with dataSecurity may access the object: flags 00b plain, 01b A, 11b A+C; 10b (C only) none. */
  bool groupObjectAccess(uint16_t index, DataSecurity dataSecurity);

  /** @brief Error types of the Security Failures Log (03_05_01 6.3.9.3.2 p.341). */
  enum FailureType : uint8_t
  {
    SeqNrFailure = 0x02,
    CryptoFailure = 0x03,
    AccessFailure = 0x04
  };
  /** @brief Counts a security failure (saturating at 65535), keeps it as the latest failure, sets Security Failure in PID 57. */
  void securityFailure(FailureType type, uint16_t senderIa, uint64_t seqNum);
  /** @brief True once per failure while PID 58 was and is Enabled; report then holds PID 57 (03_05_01 6.3.11.4 p.344). */
  bool takeSecurityReport(uint8_t& report);

  LoadState loadState();
  uint8_t* save(uint8_t* buffer) override;
  const uint8_t* restore(const uint8_t* buffer) override;
  uint16_t saveSize() override;

private:
  /** @brief A change asks for the deferred save of the knx memory (securityModeSaveDue()). */
  void setSecurityMode(bool enabled);
  /** @brief Empties a key or link table (Master Reset), its octets overwritten first. */
  void clearResource(PropertyID id);
  /** @brief Master Reset 02h: a counter at FF0000000000h or more to the stored re-initialisation value + 20; true: lowered. */
  bool reinitCounters();

  void clearFailureLog();
  void getFailureCounters(uint8_t* data);
  uint8_t getFromFailureLogByIndex(uint8_t index, uint8_t* data, uint8_t maxDataLen);
  /** @brief Hands a state change to the store: SecureCounterStorage::StateLater, StateNow or StateSoon. */
  void stateChanged(uint8_t when, bool reset = false);
  uint16_t writeState(uint8_t* out);
  void readState(const uint8_t* in, uint16_t length);

  void errorCode(ErrorCode errorCode);

  void loadEvent(const uint8_t* data);
  void loadEventUnloaded(const uint8_t* data);
  void loadEventLoading(const uint8_t* data);
  void loadEventLoaded(const uint8_t* data);
  void loadEventError(const uint8_t* data);

  void loadState(LoadState newState);
  Memory& _memory;
  LoadState _state = LS_UNLOADED;

  bool _securityModeEnabled {false};
  bool _modeSavePending = false; // changed, not yet in the knx memory
  uint32_t _modeChangedAt = 0;

  uint16_t getNumberOfElements(PropertyID propId);
  /** @brief The 20 octets of the P2P entry of an IA index, in the property; nullptr without one or not Loaded. */
  const uint8_t* p2pEntry(uint16_t addressIndex);

  const SecureCounterStorage* _counterStorage = nullptr;
  SecureCounterReservation _sendReservation{nullptr, SecureCounterStorage::SequenceNumberSending, CounterInterval, CounterLead};
  SecureCounterReservation _toolReservation{nullptr, SecureCounterStorage::SequenceNumberToolAccess, CounterInterval, CounterLead};
  bool _sendStarted = false;
  bool _sendFirst = false; // no frame of this start asked sendable() yet
  bool _toolStarted = false;
  uint8_t _syncSaves = 0;   // at-once saves of Sequence Number Sending in the hour from _syncHourAt
  uint32_t _syncHourAt = 0;
  /** @brief Takes one of SyncSavesPerHour; false past it. */
  bool takeSyncSave();
  uint64_t _sequenceNumberSending = 0;
  uint64_t _lastValidToolSequenceNumber = 0;
  uint64_t _sendFloor = 0; // SecureCounterStorage::SendingFloor as asked to be stored
  /** @brief fdsk (the FDSK is the tool key): the floor raised to Sequence Number Sending and asked to be stored; true if raised. */
  bool raiseSendFloor(bool fdsk);

  // Security Failures Log (03_05_01 6.3.9 p.336-342): counters of SeqNr, crypto and access failures, the latest failure
  uint16_t _failureCount[3] = {};
  uint16_t _lastFailureIa = 0;
  uint64_t _lastFailureSeq = 0;
  uint8_t _lastFailureType = 0; // 0: none logged
  bool _logReset = false;       // cleared in this start: a stored log is older and not taken back
  bool _reportTouched = false;  // PID 57 changed in this start: a stored value is older and not taken back
  bool _reinitDue = false;      // 02h ran, afterMasterReset() re-initialises the counters
  SecureStateSource _stateSource;

  // Our FDSK; never part of a property (03_05_01 6.1.3)
  static uint8_t _fdsk[16];
  static bool _fdskSet;
  static uint8_t _secReport[];
  static uint8_t _secReportCtrl[];
  uint8_t _reportsPending = 0; // failures with PID 58 Enabled, not yet reported
};
#endif
