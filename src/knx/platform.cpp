/**
 * @copyright   Copyright (c) 2019-2025, SirSydom, Marco Scholl, Ing-Dom, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "platform.h"

#include "bits.h"

#include <cstring>
#include <cstdlib>


TPUart::Interface::Abstract* Platform::interface()
{
    return _interface;
}

void Platform::interface(TPUart::Interface::Abstract* interface)
{
    _interface = interface;
}

NvMemoryType Platform::NonVolatileMemoryType()
{
    return _memoryType;
}

void Platform::NonVolatileMemoryType(NvMemoryType type)
{
    _memoryType = type;
}

void Platform::setupSpi()
{}

void Platform::closeSpi()
{}

int Platform::readWriteSpi(uint8_t *data, size_t len)
{
    return 0;
}

// size_t Platform::readBytesUart(uint8_t *buffer, size_t length)
// {
//     return 0;
// }

// int Platform::readUart()
// {
//     return -1;
// }

// size_t Platform::writeUart(const uint8_t *buffer, size_t size)
// {
//     return 0;
// }

// size_t Platform::writeUart(const uint8_t data)
// {
//     return 0;
// }

// int Platform::uartAvailable()
// {
//     return 0;
// }

// void Platform::closeUart()
// {}

// void Platform::setupUart()
// {}

// bool Platform::overflowUart()
// {
//     return false;
// }

// void Platform::flushUart()
// {}

uint32_t Platform::currentIpAddress()
{
    return 0x01020304;
}

uint32_t Platform::currentSubnetMask()
{
    return 0;
}

uint32_t Platform::currentDefaultGateway()
{
    return 0;
}

void Platform::macAddress(uint8_t *data)
{}

uint32_t Platform::uniqueSerialNumber()
{
    return 0x01020304;
}

bool Platform::setupMultiCast(uint32_t addr, uint16_t port)
{
    (void)addr;
    (void)port;
    return true; // a platform without multicast has nothing that can fail
}

void Platform::closeMultiCast()
{}

void Platform::multicastTtl(uint8_t ttl)
{
    (void)ttl;
}

bool Platform::sendBytesMultiCast(uint8_t *buffer, uint16_t len)
{
    return false;
}

bool Platform::sendBytesUniCast(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len)
{
    return false;
}

int Platform::readBytesMultiCast(uint8_t *buffer, uint16_t maxLen)
{
    return 0;
}

int Platform::readBytesMultiCast(uint8_t* buffer, uint16_t maxLen, uint32_t& src_addr, uint16_t& src_port)
{
    return readBytesMultiCast(buffer, maxLen);
}

// Not joined, so the caller keeps IP system broadcast switched off rather than silently dropping frames.
bool Platform::setupMultiCastSecondary(uint32_t addr, uint16_t port)
{
    (void)addr;
    (void)port;
    return false;
}

void Platform::closeMultiCastSecondary()
{}

int Platform::readBytesMultiCastSecondary(uint8_t* buffer, uint16_t maxLen)
{
    (void)buffer;
    (void)maxLen;
    return 0;
}

size_t Platform::flashEraseBlockSize()
{
    return 0;
}

size_t Platform::flashPageSize()
{
    // align to 32bit as default for Eeprom Emulation plattforms
    return 4;
}

uint8_t *Platform::userFlashStart()
{
    return nullptr;
}

size_t Platform::userFlashSizeEraseBlocks()
{
    return 0;
}

void Platform::flashErase(uint16_t eraseBlockNum)
{}

void Platform::flashWritePage(uint16_t pageNumber, uint8_t* data)
{}

uint8_t * Platform::getEepromBuffer(uint32_t size)
{
    return nullptr;
}

void Platform::commitToEeprom()
{}

uint8_t* Platform::getNonVolatileMemoryStart()
{
    if(_memoryType == Flash)
        return userFlashStart();
#ifdef KNX_FLASH_CALLBACK
    else if(_memoryType == Callback)
        return _callbackFlashRead();
#endif
    else
        return getEepromBuffer(KNX_FLASH_SIZE);
}

size_t Platform::getNonVolatileMemorySize()
{
    if(_memoryType == Flash)
        return userFlashSizeEraseBlocks() * flashEraseBlockSize() * flashPageSize();
#ifdef KNX_FLASH_CALLBACK
    else if(_memoryType == Callback)
        return _callbackFlashSize();
#endif
    else
        return KNX_FLASH_SIZE;
}

void Platform::commitNonVolatileMemory()
{
    if(_memoryType == Flash)
    {
        if(_bufferedEraseblockNumber > -1 && _bufferedEraseblockDirty)
        {
            writeBufferedEraseBlock();
            
            free(_eraseblockBuffer);
            _eraseblockBuffer = nullptr;
            _bufferedEraseblockNumber = -1;  // does that make sense?
        }
    }
#ifdef KNX_FLASH_CALLBACK
    else if(_memoryType == Callback)
        return _callbackFlashCommit();
#endif
    else
    {
        commitToEeprom();
    }
}

uint32_t Platform::writeNonVolatileMemory(uint32_t relativeAddress, uint8_t* buffer, size_t size)
{
#ifdef KNX_LOG_MEM
    print("Platform::writeNonVolatileMemory relativeAddress ");
    print(relativeAddress);
    print(" size ");
    println(size);
#endif

    if(_memoryType == Flash)
    {
        while (size > 0)
        {
            loadEraseblockContaining(relativeAddress);
            uint32_t start = _bufferedEraseblockNumber * (flashEraseBlockSize() * flashPageSize());
            uint32_t end = start +  (flashEraseBlockSize() * flashPageSize());

            uint32_t offset = relativeAddress - start;
            uint32_t length = end - relativeAddress;
            if(length > size)
                length = size;
            memcpy(_eraseblockBuffer + offset, buffer, length);
            _bufferedEraseblockDirty = true;

            relativeAddress += length;
            buffer += length;
            size -= length;
        }
        return relativeAddress;
    }
#ifdef KNX_FLASH_CALLBACK
    else if(_memoryType == Callback)
        return _callbackFlashWrite(relativeAddress, buffer, size);
#endif
    else
    {
        memcpy(getEepromBuffer(KNX_FLASH_SIZE)+relativeAddress, buffer, size);
        return relativeAddress+size;
    }
}

uint32_t Platform::readNonVolatileMemory(uint32_t relativeAddress, uint8_t* buffer, size_t size)
{
#ifdef KNX_LOG_MEM
    print("Platform::readNonVolatileMemory relativeAddress ");
    print(relativeAddress);
    print(" size ");
    println(size);
#endif

    if(_memoryType == Flash)
    {
        // flashEraseBlockSize() counts PAGES, not octets -- every other site multiplies by flashPageSize().
        const uint32_t eraseBlockBytes = (uint32_t)flashEraseBlockSize() * (uint32_t)flashPageSize();
        uint32_t offset = 0;
        while (size > 0)
        {
            // bufferd block is "left" of requested memory, read until the end and return
            if(_bufferedEraseblockNumber < getEraseBlockNumberOf(relativeAddress))
            {
                memcpy(buffer+offset, userFlashStart()+relativeAddress, size);
                return relativeAddress + size;
            }
            // bufferd block is "right" of requested memory, and may interfere
            else if(_bufferedEraseblockNumber > getEraseBlockNumberOf(relativeAddress))
            {
                // if the end of the requested memory is before the buffered block, read until the end and return
                int32_t eraseblockNumberEnd = getEraseBlockNumberOf(relativeAddress+size-1);
                if(_bufferedEraseblockNumber > eraseblockNumberEnd)
                {
                    memcpy(buffer+offset, userFlashStart()+relativeAddress, size);
                    return relativeAddress + size;
                }
                // if not, read until the buffered block starts and loop through while again
                else
                {
                    // Read up to where the BUFFERED block starts, not where the requested range ends:
                    // with a request spanning past the buffered block the old bound copied straight
                    // through it and returned stale flash for octets the buffer holds.
                    uint32_t sizeToRead = (_bufferedEraseblockNumber * eraseBlockBytes) - relativeAddress;
                    memcpy(buffer+offset, userFlashStart()+relativeAddress, sizeToRead);
                    relativeAddress += sizeToRead;
                    size -= sizeToRead;
                    offset += sizeToRead;
                }
            }
            // start of requested memory is within the buffered erase block
            else
            {
                // if the end of the requested memory is also in the buffered block, read until the end and return
                int32_t eraseblockNumberEnd = getEraseBlockNumberOf(relativeAddress+size-1);
                if(_bufferedEraseblockNumber == eraseblockNumberEnd)
                {
                    uint8_t* start = _eraseblockBuffer + (relativeAddress - _bufferedEraseblockNumber * eraseBlockBytes);
                    memcpy(buffer+offset, start, size);
                    return relativeAddress + size;
                }
                // if not, read until the end of the buffered block and loop through while again
                else
                {
                    uint32_t offsetInBufferedBlock = relativeAddress - _bufferedEraseblockNumber * eraseBlockBytes;
                    uint8_t* start = _eraseblockBuffer + offsetInBufferedBlock;
                    uint32_t sizeToRead = eraseBlockBytes - offsetInBufferedBlock;
                    memcpy(buffer+offset, start, sizeToRead);
                    relativeAddress += sizeToRead;
                    size -= sizeToRead;
                    offset += sizeToRead;
                }
            }
        }
        return relativeAddress;
    }
#ifdef KNX_FLASH_CALLBACK
    // Callback memory: without this the read falls through to getEepromBuffer(), which is a nullptr on
    // RP2040 without EEPROM emulation.
    else if(_memoryType == Callback)
    {
        memcpy(buffer, _callbackFlashRead() + relativeAddress, size);
        return relativeAddress + size;
    }
#endif
    else
    {
        memcpy(buffer, getEepromBuffer(KNX_FLASH_SIZE)+relativeAddress, size);
        return relativeAddress+size;
    }
}

// writes value repeat times into flash starting at relativeAddress
// returns next free relativeAddress
uint32_t Platform::writeNonVolatileMemory(uint32_t relativeAddress, uint8_t value, size_t repeat)
{
    if(_memoryType == Flash)
    {
        while (repeat > 0)
        {
            loadEraseblockContaining(relativeAddress);
            uint32_t start = _bufferedEraseblockNumber * (flashEraseBlockSize() * flashPageSize());
            uint32_t end = start +  (flashEraseBlockSize() * flashPageSize());

            uint32_t offset = relativeAddress - start;
            uint32_t length = end - relativeAddress;
            if(length > repeat)
                length = repeat;
            memset(_eraseblockBuffer + offset, value, length);
            _bufferedEraseblockDirty = true;

            relativeAddress += length;
            repeat -= length;
        }
        return relativeAddress;
    }
#ifdef KNX_FLASH_CALLBACK
    else if(_memoryType == Callback)  // no caller today
    {
        memset(_callbackFlashRead() + relativeAddress, value, repeat);
        return relativeAddress + repeat;
    }
#endif
    else
    {
        memset(getEepromBuffer(KNX_FLASH_SIZE)+relativeAddress, value, repeat);
        return relativeAddress+repeat;
    }
}

void Platform::loadEraseblockContaining(uint32_t relativeAddress)
{
    int32_t blockNum = getEraseBlockNumberOf(relativeAddress);
    if (blockNum < 0)
    {
        println("loadEraseblockContaining could not get valid eraseblock number");
        fatalError();
    }

    if (blockNum != _bufferedEraseblockNumber && _bufferedEraseblockNumber >= 0)
        writeBufferedEraseBlock();

    bufferEraseBlock(blockNum);
}

int32_t Platform::getEraseBlockNumberOf(uint32_t relativeAddress)
{
    return relativeAddress / (flashEraseBlockSize() * flashPageSize());
}


void Platform::writeBufferedEraseBlock()
{
    if(_bufferedEraseblockNumber > -1 && _bufferedEraseblockDirty)
    {
        flashErase(_bufferedEraseblockNumber);
        for(uint32_t i = 0; i < flashEraseBlockSize(); i++)
        {   
            int32_t pageNumber = _bufferedEraseblockNumber * flashEraseBlockSize() + i;
            uint8_t *data = _eraseblockBuffer + flashPageSize() * i;
            flashWritePage(pageNumber, data);
        }
        _bufferedEraseblockDirty = false;
    }
}


void Platform::bufferEraseBlock(int32_t eraseBlockNumber)
{
    if(_bufferedEraseblockNumber == eraseBlockNumber)
        return;
    
    if(_eraseblockBuffer == nullptr)
    {
        _eraseblockBuffer = (uint8_t*)malloc(flashEraseBlockSize() * flashPageSize());
    }
    memcpy(_eraseblockBuffer, userFlashStart() + eraseBlockNumber * flashEraseBlockSize() * flashPageSize(), flashEraseBlockSize() * flashPageSize());

    _bufferedEraseblockNumber = eraseBlockNumber;
    _bufferedEraseblockDirty = false;
}


#ifdef KNX_FLASH_CALLBACK
void Platform::registerFlashCallbacks(
    FlashCallbackSize callbackFlashSize,
    FlashCallbackRead callbackFlashRead,
    FlashCallbackWrite callbackFlashWrite,
    FlashCallbackCommit callbackFlashCommit)
    {
        println("Set Callback");
        _memoryType = Callback;
        _callbackFlashSize = callbackFlashSize;
        _callbackFlashRead = callbackFlashRead;
        _callbackFlashWrite = callbackFlashWrite;
        _callbackFlashCommit = callbackFlashCommit;
        _callbackFlashSize();
    }

FlashCallbackSize Platform::callbackFlashSize()
{
   return _callbackFlashSize;
}
FlashCallbackRead Platform::callbackFlashRead()
{
   return _callbackFlashRead;
}
FlashCallbackWrite Platform::callbackFlashWrite()
{
   return _callbackFlashWrite;
}
FlashCallbackCommit Platform::callbackFlashCommit()
{
   return _callbackFlashCommit;
}
#endif

#ifdef KNX_TCP
#include <atomic>
#include <string.h>

uint32_t Platform::tcpConnectionId(uint8_t slot) const
{
    return slot < KNX_TCP_CONNECTIONS ? _tcpSlots[slot].id : 0;
}

uint32_t Platform::tcpRemoteIp(uint8_t slot) const
{
    return slot < KNX_TCP_CONNECTIONS && _tcpSlots[slot].id != 0 ? _tcpSlots[slot].remoteIp : 0;
}

uint16_t Platform::tcpRemotePort(uint8_t slot) const
{
    return slot < KNX_TCP_CONNECTIONS && _tcpSlots[slot].id != 0 ? _tcpSlots[slot].remotePort : 0;
}

uint16_t Platform::tcpAvailable(uint8_t slot) const
{
    if (slot >= KNX_TCP_CONNECTIONS)
        return 0;
    const uint16_t head = _tcpSlots[slot].head;
    const uint16_t tail = _tcpSlots[slot].tail;
    return head >= tail ? head - tail : (uint16_t)(KNX_TCP_RX_RING - tail + head);
}

uint16_t Platform::tcpFreeSpace(uint8_t slot) const
{
    if (slot >= KNX_TCP_CONNECTIONS)
        return 0;
    return (uint16_t)(KNX_TCP_RX_RING - 1 - tcpAvailable(slot)); // one cell stays empty: head == tail means empty
}

uint16_t Platform::tcpPeek(uint8_t slot, uint8_t* buffer, uint16_t len) const
{
    const uint16_t avail = tcpAvailable(slot); // 0 for a slot out of range
    const uint16_t n = len < avail ? len : avail;
    if (n == 0)
        return 0;
    uint16_t tail = _tcpSlots[slot].tail;
    for (uint16_t i = 0; i < n; i++)
    {
        buffer[i] = _tcpSlots[slot].ring[tail];
        tail = (uint16_t)(tail + 1 == KNX_TCP_RX_RING ? 0 : tail + 1);
    }
    return n;
}

uint16_t Platform::tcpConsume(uint8_t slot, uint16_t len)
{
    const uint16_t avail = tcpAvailable(slot);
    const uint16_t n = len < avail ? len : avail;
    if (n == 0)
        return 0;
    std::atomic_signal_fence(std::memory_order_seq_cst); // reads of the ring before the tail moves
    _tcpSlots[slot].tail = (uint16_t)((_tcpSlots[slot].tail + n) % KNX_TCP_RX_RING);
    return n;
}

uint16_t Platform::tcpPush(uint8_t slot, const uint8_t* data, uint16_t len)
{
    if (slot >= KNX_TCP_CONNECTIONS || _tcpSlots[slot].id == 0)
        return 0;
    const uint16_t room = tcpFreeSpace(slot);
    const uint16_t n = len < room ? len : room;
    uint16_t head = _tcpSlots[slot].head;
    for (uint16_t i = 0; i < n; i++)
    {
        _tcpSlots[slot].ring[head] = data[i];
        head = (uint16_t)(head + 1 == KNX_TCP_RX_RING ? 0 : head + 1);
    }
    std::atomic_signal_fence(std::memory_order_seq_cst); // ring writes before the head moves
    _tcpSlots[slot].head = head;
    return n;
}

int Platform::tcpSlotOpen(uint32_t remoteIp, uint16_t remotePort)
{
    for (uint8_t i = 0; i < KNX_TCP_CONNECTIONS; i++)
        if (!_tcpSlots[i].reserved)
        {
            _tcpSlots[i].reserved = true;
            _tcpSlots[i].head = 0;
            _tcpSlots[i].tail = 0;
            _tcpSlots[i].remoteIp = remoteIp;
            _tcpSlots[i].remotePort = remotePort;
            _tcpSlots[i].handle = nullptr;
            if (_tcpNextId == 0)
                _tcpNextId = 1;
            std::atomic_signal_fence(std::memory_order_seq_cst);
            _tcpSlots[i].id = _tcpNextId++;
            return i;
        }
    _tcpRefused = _tcpRefused + 1;
    return -1;
}

void Platform::tcpSlotClosed(uint8_t slot)
{
    if (slot >= KNX_TCP_CONNECTIONS)
        return;
    _tcpSlots[slot].id = 0;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    _tcpSlots[slot].handle = nullptr;
    _tcpSlots[slot].remoteIp = 0;
    _tcpSlots[slot].remotePort = 0;
    _tcpSlots[slot].head = 0;
    _tcpSlots[slot].tail = 0;
}

void Platform::tcpSlotRelease(uint8_t slot)
{
    if (slot < KNX_TCP_CONNECTIONS && _tcpSlots[slot].id == 0)
        _tcpSlots[slot].reserved = false;
}

void* Platform::tcpHandle(uint8_t slot) const
{
    return slot < KNX_TCP_CONNECTIONS ? _tcpSlots[slot].handle : nullptr;
}

void Platform::tcpHandle(uint8_t slot, void* handle)
{
    if (slot < KNX_TCP_CONNECTIONS)
        _tcpSlots[slot].handle = handle;
}
#endif
