/**
 * @copyright   Copyright (c) 2018-2025, Thomas Kunze, Waldemar Porscha and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include <stdint.h>
#include "save_restore.h"
#include "platform.h"
#include "device_object.h"
#include "table_object.h"

#if defined(KNX_SECURITY_PROXY) && defined(KNX_LTE_ROUTING)
// 091A with the Security Proxy (Data Secure and Segment Coupler always): the records below plus PID 80/82 of both sides, PID 81 and 53
#define MAXSAVE 10
#elif defined(KNX_SECURITY_PROXY)
#define MAXSAVE 8
#elif defined(KNX_LTE_ROUTING) && defined(KNX_SEGMENT_COUPLER)
// 091A with Data Secure: Device, Security, cEMI Server, KNXnet/IP Parameter, LTE object, Segment Coupler and the KnxFacade record
#define MAXSAVE 7
#elif defined(KNX_LTE_ROUTING) || defined(KNX_SEGMENT_COUPLER)
// 091A with Data Secure: Device, Security, cEMI Server, KNXnet/IP Parameter, LTE object or Segment Coupler and the KnxFacade record
#define MAXSAVE 6
#else
#define MAXSAVE 5
#endif
#define MAXTABLEOBJ 5 // device BAUs: four tables plus Application Program 2

#ifndef KNX_NVM_RECORDS_ADDR
#define KNX_NVM_RECORDS_ADDR 0 // NVM offset of the records: header and saved objects; the tables follow them unless fixed
#endif
static_assert(KNX_NVM_RECORDS_ADDR % 4 == 0, "KNX_NVM_RECORDS_ADDR: the records start on a 4 octet boundary");
// KNX_NVM_RECORDS_ADDR_BEFORE: where a router without KNX_LTE_ROUTING kept its records. With KNX_LTE_ROUTING they do not fit below
// the filter table any longer; an image with a valid header there is taken over and its header cleared when KNX_NVM_RECORDS_ADDR
// holds no image or one in the layout of this build (Memory::readMemory()). Data Secure builds keep theirs at KNX_NVM_RECORDS_ADDR
// and do not read an image there (KNX_NVM_RECORDS_GUARD): it may own the fixed tables of mask 091A, so the start stays
// unconfigured, and every store clears its header once the records are complete.
#if defined(KNX_NVM_RECORDS_ADDR_BEFORE)
#if KNX_NVM_RECORDS_ADDR_BEFORE != KNX_NVM_RECORDS_ADDR
#if defined(KNX_LTE_ROUTING) && !defined(USE_DATASECURE)
#define KNX_NVM_RECORDS_MOVED
#else
#define KNX_NVM_RECORDS_GUARD
#endif
static_assert(KNX_NVM_RECORDS_ADDR_BEFORE % 4 == 0, "KNX_NVM_RECORDS_ADDR_BEFORE: the records started on a 4 octet boundary");
#endif
#endif
#if MASK_VERSION != 0x091A && defined(USE_DATASECURE)
#undef KNX_NVM_RECORDS_WINDOW // Data Secure locks its own records; the window of its release build would cut into its tables
#endif
#if MASK_VERSION == 0x091A
// Most octets the records of mask 091A may take; Memory refuses longer records, bau091A.cpp keeps them off the fixed tables.
// Host router builds measure 1854 octets with USE_DATASECURE (full key tables), 530 with KNX_LTE_ROUTING and 364 to 440 without.
#if defined(KNX_SECURITY_PROXY)
#define KNX_NVM_RECORDS_MAX 0xC00 // plus PID 81: 2 + 19 * KNX_SECURITY_PROXY_GRP_KEYS octets, with LTE PID 53: 2 + 20 * KNX_SECURITY_PROXY_ZONE_KEYS (2906 measured)
#elif defined(USE_DATASECURE) && defined(KNX_LTE_ROUTING)
#define KNX_NVM_RECORDS_MAX 0x900
#elif defined(USE_DATASECURE)
#define KNX_NVM_RECORDS_MAX 0x800
#elif defined(KNX_LTE_ROUTING)
#define KNX_NVM_RECORDS_MAX 0x400
#else
#define KNX_NVM_RECORDS_MAX 0x200
#endif
#if defined(KNX_NVM_RECORDS_MOVED) || defined(KNX_NVM_RECORDS_GUARD)
// Every 091A build with its records at KNX_NVM_RECORDS_ADDR keeps them below this end: the largest tier above. Locked and filled with
// FFh as a whole, so a build with shorter records neither shows nor keeps the keys a longer one left behind them.
#define KNX_NVM_RECORDS_WINDOW 0xC00
static_assert(KNX_NVM_RECORDS_MAX <= KNX_NVM_RECORDS_WINDOW, "KNX_NVM_RECORDS_MAX past KNX_NVM_RECORDS_WINDOW: raise the window");
#endif
#elif defined(KNX_NVM_RECORDS_WINDOW)
// Set by the build where a firmware for the same hardware with longer records (Data Secure) may have stored before: the window is locked
// and filled with FFh as on mask 091A, bounds the records and holds no table; the tables start behind it.
#define KNX_NVM_RECORDS_MAX KNX_NVM_RECORDS_WINDOW
#define KNX_NVM_TABLES_BEHIND_WINDOW
static_assert(KNX_NVM_RECORDS_WINDOW % 4 == 0, "KNX_NVM_RECORDS_WINDOW: the tables start on a 4 octet boundary");
#if KNX_FLASH_SIZE > 0
static_assert(KNX_NVM_RECORDS_ADDR + KNX_NVM_RECORDS_WINDOW < KNX_FLASH_SIZE, "KNX_NVM_RECORDS_WINDOW leaves no room for the tables");
#endif
#endif
#if defined(USE_DATASECURE) || defined(KNX_NVM_RECORDS_WINDOW)
#define KNX_NVM_RECORDS_LOCKED // no management service reads or writes the records
#endif

class MemoryBlock
{
  public:
    MemoryBlock(){};
    MemoryBlock(uint8_t* address, size_t size)
        : address(address), size(size) {}
    uint8_t* address = nullptr;
    size_t size = 0;
    MemoryBlock* next = nullptr;
};

enum VersionCheckResult
{
    FlashAllInvalid = 0,   //!< All flash content is not valid for this firmware; readMemory() returns early, fills a non-empty NVM with FFh, from the product callback leaves it untouched
    FlashTablesInvalid = 1,//!< All table objects are invalid for this firmware, device object and saveRestores are OK
    FlashValid = 2         //!< Flash content is valid and will be used
};

typedef VersionCheckResult (*VersionCheckCallback)(uint16_t manufacturerId, uint8_t* hardwareType, uint16_t version);

class Memory
{
    friend class TableObject;

  public:
    Memory(Platform& platform, DeviceObject& deviceObject);
    virtual ~Memory();
    void readMemory();
    void writeMemory();
    void saveMemory();
    /** @brief Writes back a pending flash sector, so a read through the flash mapping sees what was written; nothing on Eeprom platforms. */
    void flushBeforeRead();
    /**
     * @param inOlderImages false for a record new in the router (LTE object, Segment Coupler, extended routing, PID 81): an apiVersion 2
     * image and an apiVersion 3 image of the layout before have no record for it; Memory takes such an image over once
     * (legacy loop, takeOverOlder()), the record keeps its defaults.
     */
    void addSaveRestore(SaveRestore* obj, bool inOlderImages = true);
    /**
     * @param inOlderImages false for a table added since apiVersion 2: an image of that version has no record for it.
     * A table added later changes the layout word, so apiVersion 3 images need a migration of their own then.
     */
    void addSaveRestore(TableObject* obj, bool inOlderImages = true);
    void loop();

    uint8_t* allocMemory(size_t size);
    void freeMemory(uint8_t* ptr);
    void writeMemory(uint32_t relativeAddress, size_t size, uint8_t* data);
    /** @brief Writes @p value over @p size octets from @p relativeAddress, octet by octet through writeMemory(). */
    void fillMemory(uint32_t relativeAddress, uint8_t value, size_t size);
    void readMemory(uint32_t relativeAddress, size_t size, uint8_t* data);
    uint8_t* toAbsolute(uint32_t relativeAddress);
    uint8_t* toAbsoluteChecked(uint32_t relativeAddress, size_t size);
#ifdef KNX_NVM_RECORDS_LOCKED
    /**
     * @brief The range reaches into the records of the interface objects, which hold the keys of the Security Interface
     *        Object: no management service reads or writes there (03_05_01 6.3.10.2 p.342, 03_08_09 2.3.1.1 p.37).
     */
    bool holdsKeys(uint32_t relativeAddress, size_t size);
#endif
    uint32_t toRelative(uint8_t* absoluteAddress);
    size_t memorySize();
    void scheduleSave();  // arm the deferred metadata write

    void versionCheckCallback(VersionCheckCallback func);
    VersionCheckCallback versionCheckCallback();
    uint16_t layoutFingerprint();  // identifies the persisted stream layout of this build

  private:
    void removeFromFreeList(MemoryBlock* block);
    void addToUsedList(MemoryBlock* block);
    void removeFromUsedList(MemoryBlock* block);
    void addToFreeList(MemoryBlock* block);
    size_t alignToPageSize(size_t size);
    MemoryBlock* removeFromList(MemoryBlock* head, MemoryBlock* item);
    MemoryBlock* findBlockInList(MemoryBlock* head, uint8_t* address);
    void addNewUsedBlock(uint8_t* address, size_t size);
    static uint32_t mixRecord(uint32_t hash, uint16_t kind, SaveRestore* obj);
    bool takeOlderBlocks(const uint8_t* recordsEnd, const uint16_t* sizes, VersionCheckResult versionCheck);
    bool olderBlockValid(TableObject* table, uint16_t memorySize);
#if MASK_VERSION == 0x091A
    void unloadAndFill(TableObject* table);
    void fillOlderTables();
    uint16_t layoutFingerprintBefore57();
    uint16_t layoutFingerprintWithoutNew();
    void takeOverOlder(const uint8_t* buffer, uint8_t* metadataEnd, VersionCheckResult versionCheck, bool before57);
#endif
#ifdef KNX_NVM_RECORDS_MOVED
    bool recordsOfOtherBuild(uint16_t api, const uint8_t* word);
    void retireImageBefore();
    bool _imageMoved = false; // the image read is the one at KNX_NVM_RECORDS_ADDR_BEFORE, until writeMemory() moved it
#endif
#if defined(KNX_NVM_RECORDS_MOVED) || defined(KNX_NVM_RECORDS_GUARD)
    bool imageBefore();
    void clearApiBefore();
#endif
#ifdef KNX_NVM_RECORDS_LOCKED
    /** @brief End of the locked range: KNX_NVM_RECORDS_ADDR plus KNX_NVM_RECORDS_WINDOW, else plus the size of the records. */
    uint32_t recordsEnd();
#endif
    void invalidateHeader();
    /**
     * @brief Fills a non-empty NVM with FFh at a start that restores nothing: no octet of another build, layout or flash region
     *        stays readable to the memory services. Erased ranges are not written: a blank NVM is not, and the fill does not run
     *        again. With KNX_NVM_RECORDS_ADDR != 0 the headers a start takes are cleared first, so a power cut leaves none over erased tables.
     */
    void eraseUnrestored();
#if KNX_NVM_RECORDS_ADDR != 0
    /** @brief Clears the bits of the api word at NVM offset @p at (0001h to 0003h) that @p keep does not hold, in one program. */
    void clearApiBits(uint32_t at, uint8_t keep);
#endif
    void refuseOlderImage();
    void reserveBelow(uint8_t* end);
    void copyBackwards(uint8_t* from, uint8_t* to, size_t size);
    bool pushTablesAbove(uint8_t* end);
    void moveTablesAbove(uint8_t* end);
#ifdef KNX_NVM_TABLES_BEHIND_WINDOW
    void moveBehindWindow(uint8_t* end);
    bool _apiLast = false; // the next writeMemory() writes the api word after the records (set by moveBehindWindow())
#endif

    void readEraseBlockToBuffer(uint32_t blockNum);
    uint8_t* eraseBlockStart(uint32_t blockNum);
    uint8_t* eraseBlockEnd(uint32_t blockNum);
    void saveBufferdEraseBlock();

    unsigned long _saveTimeout = 0; // timeout for saving memory
    VersionCheckCallback _versionCheckCallback = 0;
    Platform& _platform;
    DeviceObject& _deviceObject;
    SaveRestore* _saveRestores[MAXSAVE] = {0};
    bool _saveInOlderImages[MAXSAVE] = {false};
    TableObject* _tableObjects[MAXTABLEOBJ] = {0};
    bool _tableInOlderImages[MAXTABLEOBJ] = {false};
    uint8_t _saveCount = 0;
    uint8_t _tableObjCount = 0;
    bool _registrationOverflow = false; // a record did not fit MAXSAVE or MAXTABLEOBJ; readMemory() stops the device
    MemoryBlock* _freeList = nullptr;
    MemoryBlock* _usedList = nullptr;
    // 4x pushWord + pushByteArray(LEN_HARDWARE_TYPE)
    uint16_t _metadataSize = 8 + LEN_HARDWARE_TYPE;
};
