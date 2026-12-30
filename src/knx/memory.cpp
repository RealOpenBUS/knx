/**
 * @copyright   Copyright (c) 2018-2026, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "memory.h"

#include <string.h>

#include "bits.h"
#include "data_property.h"

// Header version before the layout word was added; its images are migrated in readMemory().
static constexpr uint16_t kApiVersionWithoutLayoutWord = 2;

Memory::Memory(Platform& platform, DeviceObject& deviceObject)
    : _platform(platform), _deviceObject(deviceObject)
{}

Memory::~Memory()
{}

void Memory::readMemory()
{
    // A record left out would be neither saved nor restored, without any other sign. A build error, so it stops here.
    if (_registrationOverflow)
    {
        println("NVM: more records than MAXSAVE or MAXTABLEOBJ (memory.h)");
        _platform.fatalError();
        return;
    }

    uint8_t* flashStart = _platform.getNonVolatileMemoryStart();
    size_t flashSize = _platform.getNonVolatileMemorySize();
    if (flashStart == nullptr)
    {
        println("no user flash available;");
        return;
    }

    // Refuse a stream larger than the NVM: flashSize - metadataBlockSize is a size_t and would wrap.
    // An empty free list makes allocMemory() return nullptr, answered with E_MAX_TABLE_LENGTH_EXEEDED.
    size_t metadataBlockSize = alignToPageSize(_metadataSize);
    uint8_t* const recordsStart = flashStart + KNX_NVM_RECORDS_ADDR;
#ifdef KNX_NVM_TABLES_BEHIND_WINDOW
    const size_t tablesStart = MAX(metadataBlockSize, (size_t)KNX_NVM_RECORDS_WINDOW); // longer records are refused below
#else
    const size_t tablesStart = metadataBlockSize;
#endif

    if (KNX_NVM_RECORDS_ADDR + tablesStart >= flashSize)
    {
        print("metadata block of ");
        print((uint32_t)tablesStart);
        print(" bytes does not fit the NVM of ");
        print((uint32_t)flashSize);
        println(" bytes -- nothing is restored and no memory is managed");
        return;
    }

#ifdef KNX_NVM_RECORDS_LOCKED
    // the records hold the keys of the Security Interface Object, or of a Secure build that stored in the record window before
    print("RESTORED ");
    print(_metadataSize);
    println(" octets");
#else
    printHex("RESTORED ", recordsStart, _metadataSize);
#endif

    _freeList = new MemoryBlock(recordsStart + tablesStart, flashSize - KNX_NVM_RECORDS_ADDR - tablesStart);
#ifdef KNX_NVM_RECORDS_MAX
    if (metadataBlockSize > KNX_NVM_RECORDS_MAX)
    {
        println("NVM: records longer than KNX_NVM_RECORDS_MAX -- not restored");
        return;
    }
#endif

    uint16_t apiVersion = 0;
    const uint8_t* buffer = popWord(apiVersion, recordsStart);
#ifdef KNX_NVM_RECORDS_MOVED
    // A header at KNX_NVM_RECORDS_ADDR_BEFORE is taken over and moved again when KNX_NVM_RECORDS_ADDR holds no image or one in the
    // layout of this build: the move clears it, so an older firmware wrote it after a downgrade, or a power cut came before the
    // clear (same content). Records of another build there (the Secure firmware) leave it unread.
    _imageMoved = !recordsOfOtherBuild(apiVersion, buffer) && imageBefore();
    if (_imageMoved)
    {
        println("NVM: image at the records address before the move");
        buffer = popWord(apiVersion, flashStart + KNX_NVM_RECORDS_ADDR_BEFORE);
    }
#endif
#ifdef KNX_NVM_RECORDS_GUARD
    // An image at KNX_NVM_RECORDS_ADDR_BEFORE, of a firmware with its records there, may own the fixed tables: the records here
    // are not read over them. Unconfigured, nothing written; the first store clears its header.
    if (imageBefore())
    {
        println("NVM: image at KNX_NVM_RECORDS_ADDR_BEFORE -- not restored");
        return;
    }
#endif

    // apiVersion 2 is the header before the layout word. Its records are the ones of this build minus the
    // tables registered as new (compared against knx v1 2.4.0 and the 2026 product pins; the IP object and the
    // Router Object of mask 091A have their own restoreLegacy()); a change to a record format must end this migration.
    // Of the apiVersion 3 images only the router layout right before PID 57 is migrated (takeOverBefore57()). The router
    // beta 8.2.0 (knx c4ce295) also wrote apiVersion 3 images; it was not shipped, and its images are taken over only
    // when they carry the word before PID 57.
#if defined(KNX_NVM_RECORDS_MOVED)
    // No build wrote an apiVersion 2 image at KNX_NVM_RECORDS_ADDR (it came after the layout word): 0002h there is refused and filled.
    const bool legacy = _imageMoved && apiVersion == kApiVersionWithoutLayoutWord;
#elif defined(KNX_NVM_RECORDS_GUARD)
    const bool legacy = false; // as above
#else
    const bool legacy = (apiVersion == kApiVersionWithoutLayoutWord);
#endif

    uint16_t layoutWord = 0;
    if (!legacy)
        buffer = popWord(layoutWord, buffer);
#if MASK_VERSION == 0x091A
    // A router image of an older layout is taken over once (takeOverOlder()): the one without the records registered as new
    // (addSaveRestore(obj, false)) and the one written before PID 57 was persisted, which has neither; no other word is.
    const bool withoutNew = !legacy && layoutWord != layoutFingerprint() && layoutWord == layoutFingerprintWithoutNew();
    const bool before57 = !legacy && layoutWord != layoutFingerprint() && layoutWord == layoutFingerprintBefore57();
    if (withoutNew || before57)
        layoutWord = layoutFingerprint(); // passes the layout check; the records are read in the older layout
#endif


    uint16_t manufacturerId = 0;
    buffer = popWord(manufacturerId, buffer);

    uint8_t hardwareType[LEN_HARDWARE_TYPE] = {0};
    buffer = popByteArray(hardwareType, LEN_HARDWARE_TYPE, buffer);

    uint16_t version = 0;
    buffer = popWord(version, buffer);

    VersionCheckResult versionCheck = FlashAllInvalid;
    bool productCheck = false; // the product callback decided; in a safe start it refuses a valid image

    // first check correct format of deviceObject-API
    if (_deviceObject.apiVersion == apiVersion || legacy)
    {
        // The records are read back positionally, so a differing layout would be parsed field by field.
        // The product callback cannot see this: it compares the ETS application, not the build.
        if (!legacy && layoutWord != layoutFingerprint())
        {
            print("NVM: layout ");
            print(layoutWord, HEX);
            print(" != ");
            println(layoutFingerprint(), HEX);
        }
        else if (_versionCheckCallback != 0) {
            productCheck = true;
            versionCheck = _versionCheckCallback(manufacturerId, hardwareType, version);
            // callback should provide infomation about version check failure reasons
        }
        else if (_deviceObject.manufacturerId() == manufacturerId &&
                 memcmp(_deviceObject.hardwareType(), hardwareType, LEN_HARDWARE_TYPE) == 0) 
        {
            if (_deviceObject.version() == version) {
                versionCheck = FlashValid;
            } 
            else
            {
                versionCheck = FlashTablesInvalid;
            }
        } 
        else 
        {
            print("NVM: manufacturer ");
            print(manufacturerId, HEX);
            printHex(" hardware ", hardwareType, LEN_HARDWARE_TYPE);
        }
    } 
    else 
    {
        print("NVM: api ");
        print(apiVersion, HEX);
        print(" != ");
        println(_deviceObject.apiVersion, HEX);
    }

    if (versionCheck == FlashAllInvalid)
    {
        println("NVM: not restored");
        if (!productCheck)
            eraseUnrestored();
        return;
    }

#if MASK_VERSION == 0x091A
    if (withoutNew || before57)
    {
        takeOverOlder(buffer, recordsStart + metadataBlockSize, versionCheck, !withoutNew);
        return;
    }
#endif

    if (legacy)
        println("NVM: migrating older image");

    DataProperty::restoredOutOfStep = false;
    for (int i = 0; i < _saveCount; i++)
    {
        if (legacy && !_saveInOlderImages[i])
            continue; // no record in a legacy image: keeps its defaults
        buffer = legacy ? _saveRestores[i]->restoreLegacy(buffer) : _saveRestores[i]->restore(buffer);
    }

#if MASK_VERSION == 0x091A
    if(versionCheck == FlashTablesInvalid)
    {
        println("TableObjects are referring to an older firmware version and are restored, unloaded and filled with 0xff");
    }
#else
    if (versionCheck == FlashTablesInvalid) 
    {
        println("NVM: older application, tables not restored");
        // A legacy image still goes through its table records: they are its only plausibility check.
        if (!legacy)
            return;
    }
#endif
    uint16_t olderSizes[MAXTABLEOBJ] = {0};
    // The records of a legacy image are checked only after this loop; until then no table may use its pointer.
    TableObject::_unvalidatedImage = legacy;
    for (int i = 0; i < _tableObjCount; i++)
    {
        if (legacy && !_tableInOlderImages[i])
            continue; // no record in a legacy image: keeps its defaults
#if MASK_VERSION == 0x091A
        // the Router Object record of a legacy image has no PID 57
        buffer = legacy ? _tableObjects[i]->restoreLegacy(buffer) : _tableObjects[i]->restore(buffer);
#else
        buffer = _tableObjects[i]->restore(buffer);
#endif
        uint16_t memorySize = 0;
        buffer = popWord(memorySize, buffer);
        // A static table's extent is a build constant, so the persisted word may describe the previous
        // firmware's block; dynamic tables keep using the saved word.
        uint32_t blockSize = _tableObjects[i]->_staticTableAdr ? _tableObjects[i]->_size : memorySize;
        if (legacy)
        {
            olderSizes[i] = memorySize; // checked and taken once the end of the records is known
            continue;
        }
        if (blockSize == 0 || _tableObjects[i]->_data == nullptr)
            continue;

        // this works because TableObject saves a relative addr and restores it itself
        addNewUsedBlock(_tableObjects[i]->_data, blockSize);
#if MASK_VERSION == 0x091A
        if (versionCheck == FlashTablesInvalid)
            unloadAndFill(_tableObjects[i]);
#endif
    }
#ifdef KNX_NVM_TABLES_BEHIND_WINDOW
    // Tables of a build without the window lie in it: moved behind it, stored (the store fills the window with FFh), started again
    for (MemoryBlock* b = legacy ? nullptr : _usedList; b != nullptr; b = b->next)
        if (b->address < recordsStart + tablesStart)
        {
            moveBehindWindow(recordsStart + tablesStart);
            writeMemory();
            println("NVM: tables moved behind the record window");
            _platform.restart(); // the tables cached their old place
            return;
        }
#endif

    if (legacy)
    {
        // Tables that do not describe free, disjoint blocks behind the records mean the image belongs to another
        // layout (a legacy image carries no layout identity). It is refused before anything is written.
        if (DataProperty::restoredOutOfStep || !takeOlderBlocks(buffer, olderSizes, versionCheck))
        {
            refuseOlderImage();
            return;
        }
#if MASK_VERSION != 0x091A
        // Checked, but from an older ETS application: unloaded. With the OpenKNX version check the stored
        // hardware type still names the old application, so the next start skips the tables altogether.
        if (versionCheck == FlashTablesInvalid)
            for (int i = 0; i < _tableObjCount; i++)
            {
                _tableObjects[i]->_data = nullptr;
                _tableObjects[i]->_size = 0;
                _tableObjects[i]->_state = LS_UNLOADED;
            }
#endif
        // The grown metadata block now reaches into what the legacy image used for tables.
        uint8_t* metadataEnd = recordsStart + tablesStart;
        reserveBelow(metadataEnd);
#ifdef KNX_NVM_TABLES_BEHIND_WINDOW
        moveBehindWindow(metadataEnd);
#else
        moveTablesAbove(metadataEnd);
#endif
        writeMemory();
#if MASK_VERSION == 0x091A
        if (versionCheck == FlashTablesInvalid)
            fillOlderTables();
#endif
        println("NVM: migrated");
        // The tables were restored without their caches; start again from the checked new image.
        _platform.restart();
    }
#ifdef KNX_NVM_RECORDS_MOVED
    retireImageBefore(); // clears only a half cleared api word 0002h; an image taken over from there restarted above
#endif
}

/**
 * @brief The word stored in the NVM header, identifying the persisted stream layout of this build.
 *
 * Every registered record contributes its kind, its length and the identity of the properties it writes,
 * in registration order, so the word changes exactly when the layout changes. It is computed on demand
 * rather than accumulated at registration: RouterObject fills its property table in initialize(), not in
 * its constructor, so a snapshot taken while registering would miss a coupler whose BAU registers first.
 */
uint16_t Memory::layoutFingerprint()
{
    uint32_t hash = 2166136261u; // FNV-1a offset basis

    // kind tag first, so a save-restore and a table object of equal shape cannot fold to the same word
    for (int i = 0; i < _saveCount; i++)
        hash = mixRecord(hash, 0x0001, _saveRestores[i]);

    for (int i = 0; i < _tableObjCount; i++)
        hash = mixRecord(hash, 0x0002, _tableObjects[i]);

    return (uint16_t)((hash >> 16) ^ (hash & 0xFFFF));
}

uint32_t Memory::mixRecord(uint32_t hash, uint16_t kind, SaveRestore* obj)
{
    const uint32_t tag = obj->layoutTag();

    hash = fnv1aWord(hash, kind);
    hash = fnv1aWord(hash, obj->saveSize());
    hash = fnv1aWord(hash, (uint16_t)(tag >> 16));
    hash = fnv1aWord(hash, (uint16_t)tag);
    return hash;
}

void Memory::writeMemory()
{
    // first get the necessary size of the writeBuffer
    uint16_t writeBufferSize = _metadataSize;
    for (int i = 0; i < _saveCount; i++)
        writeBufferSize = MAX(writeBufferSize, _saveRestores[i]->saveSize());

    for (int i = 0; i < _tableObjCount; i++)
        writeBufferSize = MAX(writeBufferSize, _tableObjects[i]->saveSize() + 2 /*for memory pos*/);
    
    // The stream is written from KNX_NVM_RECORDS_ADDR with no bound behind it; refusing keeps the previous image.
    if (KNX_NVM_RECORDS_ADDR + _metadataSize > memorySize())
    {
        println("metadata stream larger than the NVM -- not written");
        return;
    }
#ifdef KNX_NVM_RECORDS_MAX
    if (alignToPageSize(_metadataSize) > KNX_NVM_RECORDS_MAX)
    {
        println("NVM: records longer than KNX_NVM_RECORDS_MAX -- not written");
        return;
    }
#endif

#ifdef KNX_NVM_RECORDS_MOVED
    // A header at KNX_NVM_RECORDS_ADDR_BEFORE this start left unread: cleared before the records below hold the word of this build,
    // else a later start would take it over them.
    if (!_imageMoved && imageBefore())
        clearApiBefore();
#endif

    uint8_t buffer[writeBufferSize];
    uint32_t flashPos = KNX_NVM_RECORDS_ADDR;
    uint8_t* bufferPos = buffer;

#ifdef KNX_NVM_RECORDS_MOVED
    // Moving the records: the api word goes last, an image cut short keeps FFFFh there and is not taken for a complete one.
    bufferPos = pushWord(_imageMoved ? 0xFFFF : _deviceObject.apiVersion, bufferPos);
#elif defined(KNX_NVM_TABLES_BEHIND_WINDOW)
    bufferPos = pushWord(_apiLast ? 0xFFFF : _deviceObject.apiVersion, bufferPos); // as above, after the tables moved behind the window
#else
    bufferPos = pushWord(_deviceObject.apiVersion, bufferPos);
#endif
    bufferPos = pushWord(layoutFingerprint(), bufferPos);
    bufferPos = pushWord(_deviceObject.manufacturerId(), bufferPos);
    bufferPos = pushByteArray(_deviceObject.hardwareType(), LEN_HARDWARE_TYPE, bufferPos);
    bufferPos = pushWord(_deviceObject.version(), bufferPos);

    flashPos = _platform.writeNonVolatileMemory(flashPos, buffer, bufferPos - buffer);

    for (int i = 0; i < _saveCount; i++)
    {
        bufferPos = _saveRestores[i]->save(buffer);
        flashPos = _platform.writeNonVolatileMemory(flashPos, buffer, bufferPos - buffer);
    }

    for (int i = 0; i < _tableObjCount; i++)
    {
        bufferPos = _tableObjects[i]->save(buffer);

        //save to size of the memoryblock for tableobject too, so that we can rebuild the usedList and freeList
        if (_tableObjects[i]->_data != nullptr)
        {
            MemoryBlock* block = findBlockInList(_usedList, _tableObjects[i]->_data);
            if (block == nullptr)
            {
                println("_data of TableObject not in _usedList");
                _platform.fatalError();
            }
            bufferPos = pushWord(block->size, bufferPos);
        }
        else
            bufferPos = pushWord(0, bufferPos);

        flashPos = _platform.writeNonVolatileMemory(flashPos, buffer, bufferPos - buffer);
    }
#ifdef KNX_NVM_RECORDS_LOCKED
    // a shorter stream leaves the end of the previous one behind: the keys of a cleared table, or of a build with longer records,
    // would stay in the flash
    // the window may reach past a smaller NVM (ESP32: KNX_FLASH_SIZE 0, no static bound): the fill stops at its end
    const uint32_t end = MIN(recordsEnd(), (uint32_t)memorySize());
    memset(buffer, 0xFF, writeBufferSize);
    while (flashPos < end)
    {
        const uint32_t n = (end - flashPos < writeBufferSize) ? end - flashPos : writeBufferSize;
        flashPos = _platform.writeNonVolatileMemory(flashPos, buffer, n);
    }
#endif
    
    _platform.commitNonVolatileMemory();
#ifdef KNX_NVM_RECORDS_GUARD
    // only now, with the records complete: a cut before this keeps the image at KNX_NVM_RECORDS_ADDR_BEFORE, and the start unconfigured
    if (imageBefore())
        clearApiBefore();
#endif
#ifdef KNX_NVM_TABLES_BEHIND_WINDOW
    if (_apiLast)
    {
        uint8_t api[2];
        pushWord(_deviceObject.apiVersion, api); // clears bits of FFFFh only: programmed without an erase
        _platform.writeNonVolatileMemory(KNX_NVM_RECORDS_ADDR, api, sizeof(api));
        _platform.commitNonVolatileMemory();
        _apiLast = false;
    }
#endif
#ifdef KNX_NVM_RECORDS_MOVED
    if (_imageMoved)
    {
        // FFFFh to the api word clears bits only: the flash driver programs it without erasing the sector
        uint8_t api[2];
        pushWord(_deviceObject.apiVersion, api);
        _platform.writeNonVolatileMemory(KNX_NVM_RECORDS_ADDR, api, sizeof(api));
        _platform.commitNonVolatileMemory();
        // only now, with the records complete at KNX_NVM_RECORDS_ADDR: no start takes the image before the move again
        clearApiBefore();
        _imageMoved = false;
    }
#endif
}

void Memory::saveMemory()
{
    _platform.commitNonVolatileMemory();
}

void Memory::flushBeforeRead()
{
    // a write sits in the sector buffer until commit; an unchanged sector is not rewritten, Eeprom platforms read their RAM copy
    if (_platform.NonVolatileMemoryType() != Eeprom)
        _platform.commitNonVolatileMemory();
}

void Memory::addSaveRestore(SaveRestore* obj, bool inOlderImages)
{
    if (_saveCount >= MAXSAVE)
    {
        // Registered from constructors, often before setup(): only noted here, readMemory() reports it.
        _registrationOverflow = true;
        return;
    }

    _saveRestores[_saveCount] = obj;
    _saveInOlderImages[_saveCount] = inOlderImages;
    _saveCount += 1;
    _metadataSize += obj->saveSize();
}

void Memory::addSaveRestore(TableObject* obj, bool inOlderImages)
{
    if (_tableObjCount >= MAXTABLEOBJ)
    {
        _registrationOverflow = true;
        return;
    }

    _tableObjects[_tableObjCount] = obj;
    _tableInOlderImages[_tableObjCount] = inOlderImages;
    _tableObjCount += 1;
    _metadataSize += obj->saveSize();
    _metadataSize += 2; // for size
}

/**
 * @brief Takes over the table blocks of a legacy image, starting the free list behind its records.
 * The old metadata size is not recomputed: a property's maximum may have changed since, the stream has not.
 * Returns false when a dynamic table does not describe a free block, which leaves the image to be refused.
 */
bool Memory::takeOlderBlocks(const uint8_t* recordsEnd, const uint16_t* sizes, VersionCheckResult versionCheck)
{
    uint8_t* start = _platform.getNonVolatileMemoryStart();
    const size_t used = alignToPageSize(recordsEnd - start);
    delete _freeList;
    _freeList = new MemoryBlock(start + used, _platform.getNonVolatileMemorySize() - used);

    for (int i = 0; i < _tableObjCount; i++)
    {
        TableObject* table = _tableObjects[i];
        if (!_tableInOlderImages[i])
            continue;
        if (!table->_staticTableAdr && !olderBlockValid(table, sizes[i]))
            return false;
        const uint32_t blockSize = table->_staticTableAdr ? table->_size : sizes[i];
        if (blockSize == 0 || table->_data == nullptr)
            continue;
        addNewUsedBlock(table->_data, blockSize);
#if MASK_VERSION == 0x091A
        if (versionCheck == FlashTablesInvalid)
            table->loadState(LS_UNLOADED); // filled with FFh by fillOlderTables() once the new image is stored
#else
        (void)versionCheck;
#endif
    }
    return true;
}

#if MASK_VERSION == 0x091A
/** @brief layoutFingerprint() of the router image before PID 57 was persisted: the Router Object record without it, and
 *         without the records registered as new. */
uint16_t Memory::layoutFingerprintBefore57()
{
    uint32_t hash = 2166136261u; // FNV-1a offset basis

    for (int i = 0; i < _saveCount; i++)
        if (_saveInOlderImages[i])
            hash = mixRecord(hash, 0x0001, _saveRestores[i]);

    for (int i = 0; i < _tableObjCount; i++)
    {
        const uint32_t tag = _tableObjects[i]->layoutTagBefore57();
        hash = fnv1aWord(hash, 0x0002);
        hash = fnv1aWord(hash, _tableObjects[i]->saveSizeBefore57());
        hash = fnv1aWord(hash, (uint16_t)(tag >> 16));
        hash = fnv1aWord(hash, (uint16_t)tag);
    }
    return (uint16_t)((hash >> 16) ^ (hash & 0xFFFF));
}

/** @brief layoutFingerprint() of an image without the records registered as new (addSaveRestore(obj, false)). */
uint16_t Memory::layoutFingerprintWithoutNew()
{
    uint32_t hash = 2166136261u; // FNV-1a offset basis

    for (int i = 0; i < _saveCount; i++)
        if (_saveInOlderImages[i])
            hash = mixRecord(hash, 0x0001, _saveRestores[i]);

    for (int i = 0; i < _tableObjCount; i++)
        hash = mixRecord(hash, 0x0002, _tableObjects[i]);

    return (uint16_t)((hash >> 16) ^ (hash & 0xFFFF));
}

/**
 * @brief Takes over a router image of an older layout like a legacy image: the records in their order without the ones
 *        registered as new (they keep their defaults), with @p before57 the Router Object through restoreLegacy() (PID 57
 *        keeps its default 08h), the tables where they are; then the image is stored in the current layout and the router
 *        starts again from it, as after a legacy image: the records were read before takeOlderBlocks() checked the tables
 *        (TableObject::_unvalidatedImage), and the next start reads the stored image the normal way.
 */
void Memory::takeOverOlder(const uint8_t* buffer, uint8_t* metadataEnd, VersionCheckResult versionCheck, bool before57)
{
    println(before57 ? "NVM: migrating the image before PID 57" : "NVM: migrating the image without the new records");
    DataProperty::restoredOutOfStep = false;
    for (int i = 0; i < _saveCount; i++)
        if (_saveInOlderImages[i])
            buffer = _saveRestores[i]->restore(buffer);

    uint16_t sizes[MAXTABLEOBJ] = {0};
    TableObject::_unvalidatedImage = true; // no table uses its pointer before takeOlderBlocks() checked it
    for (int i = 0; i < _tableObjCount; i++)
    {
        buffer = before57 ? _tableObjects[i]->restoreLegacy(buffer) : _tableObjects[i]->restore(buffer);
        buffer = popWord(sizes[i], buffer);
    }

    if (DataProperty::restoredOutOfStep || !takeOlderBlocks(buffer, sizes, versionCheck))
    {
        refuseOlderImage();
        return;
    }
    // as in the legacy path; both tables of mask 091A are static (bau091A.cpp, application_program_object.cpp): nothing moves
    reserveBelow(metadataEnd);
    moveTablesAbove(metadataEnd);
    writeMemory();
    if (versionCheck == FlashTablesInvalid)
        fillOlderTables();
    println("NVM: migrated");
    _platform.restart();
}

/**
 * @brief Fills the tables takeOlderBlocks() unloaded with FFh, after writeMemory() stored the new image: the fill erases the
 *        sectors of the tables, which with the records moved hold the header of the image taken over.
 */
void Memory::fillOlderTables()
{
    uint8_t fillByte = 0xff;
    for (int i = 0; i < _tableObjCount; i++)
    {
        TableObject* table = _tableObjects[i];
        if (!_tableInOlderImages[i] || table->_data == nullptr || table->_size == 0 || table->_state != LS_UNLOADED)
            continue;
        fillMemory(toRelative(table->_data), fillByte, table->_size);
    }
    _platform.commitNonVolatileMemory();
}

/** @brief Unloads a table restored from an older firmware version and fills its data with FFh. */
void Memory::unloadAndFill(TableObject* table)
{
    println("unload and fill with 0xff");
    table->loadState(LS_UNLOADED);
    fillMemory(toRelative(table->_data), 0xff, table->_size);
}
#endif

/**
 * @brief Whether a table record of a legacy image describes a block this build can take over.
 * A pointer exists exactly when a size does; the block is 4-aligned, holds the table and lies in one free block.
 * Compared as offsets: the restored pointer is the NVM start plus an unchecked 32-bit value.
 */
bool Memory::olderBlockValid(TableObject* table, uint16_t memorySize)
{
    if (table->_data == nullptr)
        return memorySize == 0 && table->_state != LS_LOADED;
    const uint32_t relative = toRelative(table->_data);
    if (memorySize == 0 || (relative & 3) != 0 || (memorySize & 3) != 0 || table->_size > memorySize)
        return false;
    for (MemoryBlock* block = _freeList; block != nullptr; block = block->next)
    {
        const uint32_t start = toRelative(block->address);
        if (relative >= start && relative - start <= block->size && memorySize <= block->size - (relative - start))
            return true;
    }
    return false;
}

/** @brief Makes the next start find no valid header. */
void Memory::invalidateHeader()
{
    uint8_t noHeader[2] = {0xFF, 0xFF};
    _platform.writeNonVolatileMemory(KNX_NVM_RECORDS_ADDR, noHeader, sizeof(noHeader));
    _platform.commitNonVolatileMemory();
}

void Memory::eraseUnrestored()
{
#if KNX_NVM_RECORDS_ADDR != 0
    // One bit per program, so a cut leaves no header a start of this or another build takes over erased octets: 0002h at
    // KNX_NVM_RECORDS_ADDR (refused by both builds) first, then the header at KNX_NVM_RECORDS_ADDR_BEFORE (0003h, 0001h, 0000h).
    clearApiBits(KNX_NVM_RECORDS_ADDR, 0x02);
#ifdef KNX_NVM_RECORDS_MOVED
    clearApiBits(KNX_NVM_RECORDS_ADDR_BEFORE, 0x01);
    clearApiBits(KNX_NVM_RECORDS_ADDR_BEFORE, 0x00);
#endif
    clearApiBits(KNX_NVM_RECORDS_ADDR, 0x00);
#endif

    // through the platform, not writeMemory(): that one refuses the record window
    const uint8_t* nvm = _platform.getNonVolatileMemoryStart();
    const size_t size = _platform.getNonVolatileMemorySize();
    uint8_t ff[64];
    memset(ff, 0xFF, sizeof(ff));
    bool written = false;
    for (size_t at = 0; at < size; at += sizeof(ff))
    {
        const size_t n = MIN(sizeof(ff), size - at);
        if (memcmp(nvm + at, ff, n) == 0)
            continue; // erased octets load no sector: a blank NVM is not written
        _platform.writeNonVolatileMemory(at, ff, n);
        written = true;
    }
    if (!written)
        return;
    _platform.commitNonVolatileMemory();
#ifdef KNX_NVM_RECORDS_MOVED
    _imageMoved = false; // the header at KNX_NVM_RECORDS_ADDR_BEFORE is erased: the next store is a plain one
#endif
    println("NVM: filled with FFh");
}

#if KNX_NVM_RECORDS_ADDR != 0
void Memory::clearApiBits(uint32_t at, uint8_t keep)
{
    uint16_t api = 0;
    popWord(api, _platform.getNonVolatileMemoryStart() + at);
    if (api > _deviceObject.apiVersion || (api & keep) == api)
        return; // no header, or no bit to clear: no program
    // bits are cleared only, the flash driver programs without an erase
    uint8_t word[2] = {0x00, (uint8_t)(api & keep)};
    _platform.writeNonVolatileMemory(at, word, sizeof(word));
    _platform.commitNonVolatileMemory();
}
#endif

#if defined(KNX_NVM_RECORDS_MOVED) || defined(KNX_NVM_RECORDS_GUARD)
/** @brief 0000h to the api word at KNX_NVM_RECORDS_ADDR_BEFORE: clears bits only, the flash driver programs it without an erase. */
void Memory::clearApiBefore()
{
    uint8_t none[2] = {0x00, 0x00};
    _platform.writeNonVolatileMemory(KNX_NVM_RECORDS_ADDR_BEFORE, none, sizeof(none));
    _platform.commitNonVolatileMemory();
}
#endif

#ifdef KNX_NVM_RECORDS_MOVED
/**
 * @brief Whether the header at KNX_NVM_RECORDS_ADDR (api word @p api, layout word at @p word) belongs to an image of another build:
 *        api word 0002h (this build writes 0003h), or 0003h with a layout word other than layoutFingerprint(), the word this build
 *        writes. The word follows the records registered, not the application or firmware version.
 */
bool Memory::recordsOfOtherBuild(uint16_t api, const uint8_t* word)
{
    if (api == kApiVersionWithoutLayoutWord)
        return true;
    if (api != _deviceObject.apiVersion)
        return false;
    uint16_t layoutWord = 0;
    popWord(layoutWord, word);
    return layoutWord != layoutFingerprint();
}
#endif

#if defined(KNX_NVM_RECORDS_MOVED) || defined(KNX_NVM_RECORDS_GUARD)
/**
 * @brief Whether KNX_NVM_RECORDS_ADDR_BEFORE holds an image header: api word 0003h, or 0002h with the manufacturer at offset 2 and
 *        not at offset 4. An apiVersion 2 header holds the manufacturer at offset 2 and the hardware type behind it; an apiVersion 3
 *        header whose api word a cut left half cleared (0002h) holds its layout word there and the manufacturer at offset 4.
 */
bool Memory::imageBefore()
{
    const uint8_t* at = _platform.getNonVolatileMemoryStart() + KNX_NVM_RECORDS_ADDR_BEFORE;
    uint16_t api = 0, second = 0, third = 0;
    popWord(third, popWord(second, popWord(api, at)));
    if (api == _deviceObject.apiVersion)
        return true;
    const uint16_t manufacturer = _deviceObject.manufacturerId();
    return api == kApiVersionWithoutLayoutWord && second == manufacturer && third != manufacturer;
}
#endif

#ifdef KNX_NVM_RECORDS_MOVED
/**
 * @brief Called at the end of a start that read the image at KNX_NVM_RECORDS_ADDR: clears an api word 0002h a cut left at
 *        KNX_NVM_RECORDS_ADDR_BEFORE while it was cleared, which an older firmware would read as an apiVersion 2 image.
 */
void Memory::retireImageBefore()
{
    uint16_t before = 0;
    popWord(before, _platform.getNonVolatileMemoryStart() + KNX_NVM_RECORDS_ADDR_BEFORE);
    if (before != kApiVersionWithoutLayoutWord)
        return;
    clearApiBefore();
    println("NVM: header before the move cleared");
}
#endif

/** @brief Discards a legacy image that does not fit this build: the next start finds no valid header. */
void Memory::refuseOlderImage()
{
    println("NVM: legacy image does not fit, discarded");
    invalidateHeader();
#ifdef KNX_NVM_RECORDS_MOVED
    // the header the image was read from, after the records at KNX_NVM_RECORDS_ADDR: a cut between the two takes the image again
    if (_imageMoved)
        clearApiBefore();
#endif
    _platform.restart(); // the records restored so far are not trustworthy
}

/** @brief Takes everything below @p end out of the free list (the list is sorted by address). */
void Memory::reserveBelow(uint8_t* end)
{
    while (_freeList != nullptr && _freeList->address < end)
    {
        MemoryBlock* head = _freeList;
        if (head->address + head->size <= end)
        {
            _freeList = head->next;
            delete head;
            continue;
        }
        head->size -= end - head->address;
        head->address = end;
        break;
    }
}

/** @brief Copies @p size octets from @p from to @p to, last chunk first, so a target above an overlapping source stays intact. */
void Memory::copyBackwards(uint8_t* from, uint8_t* to, size_t size)
{
    uint8_t chunk[32];
    while (size > 0)
    {
        const size_t n = (size < sizeof(chunk)) ? size : sizeof(chunk);
        size -= n;
        readMemory(toRelative(from) + size, n, chunk);
        writeMemory(toRelative(to) + size, n, chunk);
    }
}

/**
 * @brief Moves everything from the lowest used block up to the first free block that can take the growth up in
 * place, so that nothing starts below @p end. Returns false, with nothing written, when no free block is large
 * enough or a static table lies in the way.
 */
bool Memory::pushTablesAbove(uint8_t* end)
{
    uint8_t* start = end;
    for (MemoryBlock* b = _usedList; b != nullptr; b = b->next)
        if (b->address < start)
            start = b->address;
    const size_t shift = end - start;
    MemoryBlock* gap = _freeList; // sorted by address, nothing below end
    while (gap != nullptr && gap->size < shift)
        gap = gap->next;
    if (gap == nullptr)
        return false;
    uint8_t* const stop = gap->address;
    for (int i = 0; i < _tableObjCount; i++)
        if (_tableObjects[i]->_staticTableAdr && _tableObjects[i]->_data >= start && _tableObjects[i]->_data < stop)
            return false;

    println("NVM: tables pushed up in place");
    // From here the old image is overwritten: an interrupted start must find no header, not shifted tables.
    invalidateHeader();
    copyBackwards(start, end, stop - start);
    for (int i = 0; i < _tableObjCount; i++)
        if (_tableObjects[i]->_data >= start && _tableObjects[i]->_data < stop)
            _tableObjects[i]->_data += shift;
    for (MemoryBlock* b = _usedList; b != nullptr; b = b->next)
        if (b->address < stop)
            b->address += shift;
    reserveBelow(stop + shift); // smaller free blocks inside the region moved along; the restart rebuilds the list
    return true;
}

/**
 * @brief Copies each dynamic table whose block starts below @p end into free memory and repoints it.
 * A table that fits nowhere else pushes the blocks up in place; only when that fails too is it unloaded.
 */
void Memory::moveTablesAbove(uint8_t* end)
{
    for (int i = 0; i < _tableObjCount; i++)
    {
        TableObject* table = _tableObjects[i];
        if (table->_data == nullptr || table->_staticTableAdr || table->_data >= end)
            continue;

        MemoryBlock* old = findBlockInList(_usedList, table->_data);
        if (old == nullptr)
            continue;

        uint8_t* target = allocMemory(old->size);
        if (target == nullptr && pushTablesAbove(end))
            continue; // every block below end now starts at or above it
        if (target != nullptr)
        {
            copyBackwards(old->address, target, old->size);
            table->_data = target;
        }
        else
        {
            println("NVM: no room to move a table, unloaded");
            table->_data = nullptr;
            table->_size = 0;
            table->_state = LS_UNLOADED; // set directly: no unload callback is registered this early
        }

        // Not freed: the old header still describes these octets until the new one is written. The restart rebuilds the lists.
        removeFromUsedList(old);
        delete old;
    }
}

#ifdef KNX_NVM_TABLES_BEHIND_WINDOW
/**
 * @brief moveTablesAbove() with the header cleared first, FFh in every octet behind the records that no table holds (committed
 *        before the move reads the flash), and the api word written last by the next writeMemory().
 * @note A move may erase a sector the old header still points into, and it would carry pad octets and gaps of the window along.
 */
void Memory::moveBehindWindow(uint8_t* end)
{
    invalidateHeader();
    _apiLast = true;
    uint8_t ff = 0xFF;
    for (uint8_t* p = toAbsolute(KNX_NVM_RECORDS_ADDR + alignToPageSize(_metadataSize)); p < toAbsolute(memorySize()); p++)
    {
        bool table = false;
        for (int i = 0; i < _tableObjCount; i++)
            table = table || (_tableObjects[i]->_data != nullptr && p >= _tableObjects[i]->_data && p < _tableObjects[i]->_data + _tableObjects[i]->_size);
        if (!table)
            _platform.writeNonVolatileMemory(toRelative(p), &ff, 1);
    }
    _platform.commitNonVolatileMemory();
    moveTablesAbove(end);
}
#endif

size_t Memory::memorySize()
{
    return _platform.getNonVolatileMemorySize();
}

void Memory::scheduleSave()
{
    _saveTimeout = millis();
    if (_saveTimeout == 0)
        _saveTimeout = 1; // 0 means disabled
}

uint8_t* Memory::allocMemory(size_t size)
{
    // always allocate aligned to pagesize
    size = alignToPageSize(size);

    MemoryBlock* freeBlock = _freeList;
    MemoryBlock* blockToUse = nullptr;
    
    // find the smallest possible block that is big enough
    while (freeBlock)
    {
        if (freeBlock->size >= size)
        {
            if (blockToUse != nullptr && (blockToUse->size - size) > (freeBlock->size - size))
                blockToUse = freeBlock;
            else if (blockToUse == nullptr)
                blockToUse = freeBlock;
        }
        freeBlock = freeBlock->next;
    }
    if (!blockToUse)
    {
        // allocTable() checks for null, so the load state machine can answer E_MAX_TABLE_LENGTH_EXEEDED.
        println("No available non volatile memory!");
        return nullptr;
    }

    // An allocation changes the used/free lists exactly as a free does, and both are rebuilt from the
    // persisted metadata on the next boot.
    scheduleSave();

    if (blockToUse->size == size)
    {
        // use whole block
        removeFromFreeList(blockToUse);
        addToUsedList(blockToUse);
        return blockToUse->address;
    }
    else
    {
        // split block
        MemoryBlock* newBlock = new MemoryBlock(blockToUse->address, size);
        addToUsedList(newBlock);

        blockToUse->address += size;
        blockToUse->size -= size;

        return newBlock->address;
    }
}


void Memory::freeMemory(uint8_t* ptr)
{
    MemoryBlock* block = _usedList;
    MemoryBlock* found = nullptr;
    while (block)
    {
        if (block->address == ptr)
        {
            found = block;
            break;
        }
        block = block->next;
    }
    if(!found)
    {
        println("freeMemory for not used pointer called");
        _platform.fatalError();
    }
    removeFromUsedList(block);
    addToFreeList(block);
    scheduleSave();
}

void Memory::writeMemory(uint32_t relativeAddress, size_t size, uint8_t* data)
{
    // Wrap-safe bound: a management write, reachable over the tunnel, must never leave the NVM.
    const size_t nvmSize = _platform.getNonVolatileMemorySize();
    if (size > nvmSize || relativeAddress > nvmSize - size)
        return;
#ifdef KNX_NVM_RECORDS_LOCKED
    if (holdsKeys(relativeAddress, size))
        return; // the records are written by writeMemory() only
#endif
    if(_saveTimeout != 0)
    {
        _saveTimeout = millis();
        if (_saveTimeout == 0)
            _saveTimeout = 1; // prevent 0=disabled; no impact by minimal increased timeout
    }
    _platform.writeNonVolatileMemory(relativeAddress, data, size);
}

void Memory::fillMemory(uint32_t relativeAddress, uint8_t value, size_t size)
{
    for (size_t i = 0; i < size; i++)
        writeMemory(relativeAddress + i, 1, &value);
}

void Memory::readMemory(uint32_t relativeAddress, size_t size, uint8_t* data)
{
    // Same wrap-safe bound on the read side.
    const size_t nvmSize = _platform.getNonVolatileMemorySize();
    if (size > nvmSize || relativeAddress > nvmSize - size)
        return;
    _platform.readNonVolatileMemory(relativeAddress, data, size);
}


uint8_t* Memory::toAbsolute(uint32_t relativeAddress)
{
    return _platform.getNonVolatileMemoryStart() + (ptrdiff_t)relativeAddress;
}

uint8_t* Memory::toAbsoluteChecked(uint32_t relativeAddress, size_t size)
{
    // Wrap-safe NVM bound (same as read/writeMemory): reject an out-of-range range so a management
    // memory-read cannot memcpy past the NVM buffer (OOB read / info-leak). Returns nullptr on reject.
    const size_t nvmSize = _platform.getNonVolatileMemorySize();
    if (size > nvmSize || relativeAddress > nvmSize - size)
        return nullptr;
#ifdef KNX_NVM_RECORDS_LOCKED
    if (holdsKeys(relativeAddress, size))
        return nullptr;
#endif
    return toAbsolute(relativeAddress);
}

#ifdef KNX_NVM_RECORDS_LOCKED
bool Memory::holdsKeys(uint32_t relativeAddress, size_t size)
{
    // a range starting below the records reaches them when it is longer than the gap; an empty range counts as one octet
    const size_t length = size == 0 ? 1 : size;
    return relativeAddress < recordsEnd() &&
           (relativeAddress >= KNX_NVM_RECORDS_ADDR || KNX_NVM_RECORDS_ADDR - relativeAddress < length);
}

uint32_t Memory::recordsEnd()
{
    // the static_asserts of bau091A.cpp and KNX_NVM_RECORDS_MAX keep the fixed tables of mask 091A out of this range
#ifdef KNX_NVM_RECORDS_WINDOW
    return KNX_NVM_RECORDS_ADDR + KNX_NVM_RECORDS_WINDOW;
#else
    return KNX_NVM_RECORDS_ADDR + alignToPageSize(_metadataSize);
#endif
}
#endif


uint32_t Memory::toRelative(uint8_t* absoluteAddress)
{
    return absoluteAddress - _platform.getNonVolatileMemoryStart();
}

MemoryBlock* Memory::removeFromList(MemoryBlock* head, MemoryBlock* item)
{
    // Null guard first: with head and item both null the equality below is true and head->next would
    // dereference null.
    if (!head || !item)
    {
        println("invalid parameters of Memory::removeFromList");
        _platform.fatalError();
    }

    if (head == item)
    {
        MemoryBlock* newHead = head->next;
        head->next = nullptr;
        return newHead;
    }

    bool found = false;
    MemoryBlock* block = head;
    while (block)
    {
        if (block->next == item)
        {
            found = true;
            block->next = item->next;
            break;
        }
        block = block->next;
    }

    if (!found)
    {
        println("tried to remove block from list not in it");
        _platform.fatalError();
    }
    item->next = nullptr;
    return head;
}

void Memory::removeFromFreeList(MemoryBlock* block)
{
    _freeList = removeFromList(_freeList, block);
}


void Memory::removeFromUsedList(MemoryBlock* block)
{
    _usedList = removeFromList(_usedList, block);
}


void Memory::addToUsedList(MemoryBlock* block)
{
    block->next = _usedList;
    _usedList = block;
}


void Memory::addToFreeList(MemoryBlock* block)
{
    if (_freeList == nullptr)
    {
        _freeList = block;
        return;
    }

    // first insert free block in list
    MemoryBlock* current = _freeList;
    while (current)
    {
        if (current->address <= block->address && (current->next == nullptr || block->address < current->next->address))
        {
            //add after current
            block->next = current->next;
            current->next = block;
            break;
        }
        else if (current->address > block->address)
        {
            //add before current
            block->next = current;

            if (current == _freeList)
                _freeList = block;

            // swap current and block for merge
            MemoryBlock* tmp = current;
            current = block;
            block = tmp;

            break;
        }

        current = current->next;
    }
    // now check if we can merge the blocks
    // first current an block
    if ((current->address + current->size) == block->address)
    {
        current->size += block->size;
        current->next = block->next;
        delete block;
        // check further if now current can be merged with current->next
        block = current;
    }

    // if block is the last one, we are done 
    if (block->next == nullptr)
        return;

    // now check block and block->next
    if ((block->address + block->size) == block->next->address)
    {
        // Take the node before advancing, otherwise the absorbed node leaks and the one behind it is freed
        // while the list still points at it.
        MemoryBlock* absorbed = block->next;
        block->size += absorbed->size;
        block->next = absorbed->next;
        delete absorbed;
    }
}

size_t Memory::alignToPageSize(size_t size)
{
    size_t pageSize = 4; //_platform.flashPageSize(); // align to 32bit for now, as aligning to flash-page-size causes side effects in programming
    // pagesize should be a multiply of two
    return (size + pageSize - 1) & (-1*pageSize);
}

MemoryBlock* Memory::findBlockInList(MemoryBlock* head, uint8_t* address)
{
    while (head != nullptr)
    {
        if (head->address == address)
            return head;

        head = head->next;
    }
    return nullptr;
}

void Memory::addNewUsedBlock(uint8_t* address, size_t size)
{
    MemoryBlock* smallerFreeBlock = _freeList;
    // find block in freeList where the new used block is contained in
    while (smallerFreeBlock)
    {
        if (smallerFreeBlock->next == nullptr ||
            (smallerFreeBlock->next != nullptr && smallerFreeBlock->next->address > address))
            break;
        
        smallerFreeBlock = smallerFreeBlock->next;
    }

    if (smallerFreeBlock == nullptr)
    {
        println("addNewUsedBlock: no smallerBlock found");
        _platform.fatalError();
    }

    if ((smallerFreeBlock->address + smallerFreeBlock->size) < (address + size))
    {
        println("addNewUsedBlock: found block can't contain new block");
        _platform.fatalError();
    }

    if (smallerFreeBlock->address == address && smallerFreeBlock->size == size)
    {
        // we take thow whole block
        removeFromFreeList(smallerFreeBlock);
        addToUsedList(smallerFreeBlock);
        return;
    }

    if (smallerFreeBlock->address == address)
    {
        // we take a front part of the block
        smallerFreeBlock->address += size;
        smallerFreeBlock->size -= size;
    }
    else if (address < smallerFreeBlock->address)
    {
        // A block below the free list would underflow (address - block->address); carve the overlap off the
        // front of the free block instead.
        uint8_t* oldEndAddr = smallerFreeBlock->address + smallerFreeBlock->size;
        uint8_t* newStartAddr = address + size;

        if (newStartAddr > smallerFreeBlock->address)
        {
            if (newStartAddr < oldEndAddr)
            {
                smallerFreeBlock->address = newStartAddr;
                smallerFreeBlock->size = oldEndAddr - newStartAddr;
            }
            else
            {
                removeFromFreeList(smallerFreeBlock);
                delete smallerFreeBlock;
            }
        }
    }
    else
    {
        // we take a middle or end part of the block
        uint8_t* oldEndAddr = smallerFreeBlock->address + smallerFreeBlock->size;
        smallerFreeBlock->size = (address - smallerFreeBlock->address);

        if (address + size < oldEndAddr)
        {
            // we take the middle part of the block, so we need a new free block for the end part
            MemoryBlock* newFreeBlock = new MemoryBlock();
            newFreeBlock->next = smallerFreeBlock->next;
            newFreeBlock->address = address + size;
            newFreeBlock->size = oldEndAddr - newFreeBlock->address;
            smallerFreeBlock->next = newFreeBlock;
        }
    }

    MemoryBlock* newUsedBlock = new MemoryBlock(address, size);
    addToUsedList(newUsedBlock);
}

void Memory::versionCheckCallback(VersionCheckCallback func)
{
    _versionCheckCallback = func;
}

VersionCheckCallback Memory::versionCheckCallback()
{
    return _versionCheckCallback;
}

void Memory::loop()
{
    if(_saveTimeout != 0 && millis() - _saveTimeout > 5000)
    {
        println("saveMemory timeout");
        _saveTimeout = 0;
        writeMemory();
    }
}