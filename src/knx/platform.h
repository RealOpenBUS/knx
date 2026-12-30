/**
 * @copyright   Copyright (c) 2018-2025, SirSydom, Thomas Kunze, Marco Scholl and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include "save_restore.h"
#include "knx_tcp_config.h"

// Platform entropy for the DRBG of the crypto facade (knx_random.h): only where a build can have the facade.
#if defined(KNX_IP_SECURE) || defined(USE_DATASECURE) || defined(KNX_CRYPTO_BEARSSL)
    #define KNX_PLATFORM_ENTROPY
#endif

// Provisioning slot (FDSK, serial number) of a Data Secure build, see provisioning_slot.h.
#ifdef USE_DATASECURE
    #define KNX_PROVISIONING_SLOT
#endif

#include "TPUart/Interface/Abstract.h"

#ifndef KNX_FLASH_CALLBACK
#ifndef KNX_FLASH_SIZE
#define KNX_FLASH_SIZE 1024
#pragma warning "KNX_FLASH_SIZE not defined, using 1024"
#endif
#endif

#ifdef KNX_FLASH_CALLBACK
#ifndef KNX_FLASH_SIZE
#define KNX_FLASH_SIZE 0
#endif
typedef uint32_t (*FlashCallbackSize)();
typedef uint8_t* (*FlashCallbackRead)();
typedef uint32_t (*FlashCallbackWrite)(uint32_t relativeAddress, uint8_t* buffer, size_t len);
typedef void (*FlashCallbackCommit)();
#endif

// Octets the KNXnet/IP layer reads a datagram into; a platform queue drops longer ones.
#define KNXIP_RX_MAX_DATAGRAM 512

/** @brief Receive queue of the routing socket, where the platform keeps one of its own. Its drops are not in PID 72/73. */
struct MulticastRxStats
{
    uint16_t backlog = 0;  // datagrams waiting
    uint16_t peak = 0;     // highest backlog since boot
    uint32_t capacity = 0; // queue size in octets
    uint32_t dropped = 0;  // lost: the queue was full, or its content went stale unread
    uint32_t oversize = 0; // longer than KNXIP_RX_MAX_DATAGRAM, discarded
};

enum NvMemoryType
{
    Eeprom,
    Flash,
    Callback
};

class Platform
{
  public:
    virtual ~Platform() {}

    TPUart::Interface::Abstract* interface();
    void interface(TPUart::Interface::Abstract* interface);

    // ip config
    virtual uint32_t currentIpAddress();
    virtual uint32_t currentSubnetMask();
    virtual uint32_t currentDefaultGateway();
    virtual void macAddress(uint8_t* data);

    // unique serial number
    virtual uint32_t uniqueSerialNumber();

#ifdef KNX_PLATFORM_ENTROPY
    /** @brief Fills out with len octets of hardware entropy for the DRBG (knx_random.h); false if the platform has none. */
    virtual bool entropy(uint8_t* out, size_t len) { (void)out; (void)len; return false; }
#endif

#ifdef KNX_PROVISIONING_SLOT
    /** @brief Copies the first length octets of the provisioning slot into buffer; false if the platform has no slot. */
    virtual bool readProvisioningSlot(uint8_t* buffer, size_t length) { (void)buffer; (void)length; return false; }
    /** @brief Erases the slot sector and programs it with data (4096 octets, in RAM); false if the platform has no slot or a step fails. */
    virtual bool writeProvisioningSlot(const uint8_t* data, size_t length) { (void)data; (void)length; return false; }
#endif

    // basic stuff
    virtual void restart() = 0;
    virtual void fatalError() = 0;

    //multicast socket
    virtual bool setupMultiCast(uint32_t addr, uint16_t port); // false: the group was not joined
    virtual void closeMultiCast();
    virtual bool sendBytesMultiCast(uint8_t* buffer, uint16_t len);
    virtual int readBytesMultiCast(uint8_t* buffer, uint16_t maxLen);
    virtual int readBytesMultiCast(uint8_t* buffer, uint16_t maxLen, uint32_t& src_addr, uint16_t& src_port);
    // TTL of outgoing multicast datagrams (PID 67, 03_08_03 2.5.18). Kept by the platform across re-joins;
    // set it before setupMultiCast(). Default: no-op.
    virtual void multicastTtl(uint8_t ttl);
    // A second group on the routing socket, told apart per datagram by lastMulticastDestination(). Default: unsupported.
    virtual bool joinMultiCastExtra(uint32_t addr) { (void)addr; return false; }
    virtual bool multicastTtlAtJoinOnly() { return true; }    // a changed TTL reaches the socket at a join, if at all
    // True when a second multicast socket receives only its own group; not on the lwIP platforms here. Default: false.
    virtual bool multiCastSecondaryIsolated() { return false; }
    // Destination (host order) of the datagram the last readBytesMultiCast() returned: the joined group it was sent
    // to, otherwise an address that is no group (255.255.255.255); 0 if the platform cannot tell.
    virtual uint32_t lastMulticastDestination() { return 0; }
    // Datagrams received on the routing socket and not yet read. Default: the platform cannot tell.
    virtual uint16_t multicastRxBacklog() { return 0; }
    // A ROUTING_BUSY from another host is received and not yet read. Default: not tracked.
    virtual bool routingBusyPending() { return false; }
    // millis() at reception of the ROUTING_BUSY the last readBytesMultiCast() returned; fallback when not recorded.
    virtual uint32_t routingBusyReceivedAt(uint32_t fallback) { return fallback; }
    // Hands datagrams still waiting in the network chip to the stack (a ROUTING_BUSY among them). Default: no-op.
    virtual void pollReceive() {}
    // false: the platform keeps no receive queue of its own and counts nothing.
    virtual bool multicastRxStats(MulticastRxStats& stats) { (void)stats; return false; }

    // Second multicast socket for the system setup group (03_02_06 4.1.3). Default: not joined, nothing received.
    virtual bool setupMultiCastSecondary(uint32_t addr, uint16_t port); // false: the group was not joined
    virtual void closeMultiCastSecondary();
    virtual int readBytesMultiCastSecondary(uint8_t* buffer, uint16_t maxLen);

    //unicast socket
    virtual bool sendBytesUniCast(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len);

#ifdef KNX_TCP
    // KNXnet/IP over TCP (03_08_02 Core 8.4.3). The defaults keep TCP off; TCP is optional (Core 8.4.1 p.43).
    /** @brief Listener on port (the control endpoint port, Core 8.6.3.3 p.51); false: no listener. */
    virtual bool setupTcpServer(uint16_t port) { (void)port; return false; }
    /** @brief Closes every connection and stops accepting; the listener may stay bound for the next setupTcpServer(). */
    virtual void closeTcpServer() {}
    /** @brief Once per loop pass: accept, move received octets into the rings, notice a closed peer. */
    virtual void loopTcpServer() {}
    /** @brief One whole KNXnet/IP frame on the connection in slot; false: nothing left the device. */
    virtual bool sendBytesTcp(uint8_t slot, const uint8_t* buffer, uint16_t len) { (void)slot; (void)buffer; (void)len; return false; }
    /** @brief Closes the connection in slot (FIN); the slot stays reserved until tcpSlotRelease(). */
    virtual void closeTcp(uint8_t slot) { tcpSlotClosed(slot); }

    /** @brief Generation of the connection in slot; 0: slot free. Tells two connections on one slot apart. */
    uint32_t tcpConnectionId(uint8_t slot) const;
    /** @brief Peer address of the connection in slot, in the order readBytesMultiCast() reports a source; 0 while free. */
    uint32_t tcpRemoteIp(uint8_t slot) const;
    /** @brief Peer port of the connection in slot; 0 while free or when the platform does not report it. */
    uint16_t tcpRemotePort(uint8_t slot) const;
    /** @brief Connections refused because every slot was taken (Core 8.4.3.1 p.44), since start. */
    uint32_t tcpRefusedCount() const { return _tcpRefused; }
    /** @brief Octets waiting in the ring of slot. */
    uint16_t tcpAvailable(uint8_t slot) const;
    /** @brief Copies up to len waiting octets without consuming them; returns the count. */
    uint16_t tcpPeek(uint8_t slot, uint8_t* buffer, uint16_t len) const;
    /** @brief Consumes up to len waiting octets; returns the count. */
    uint16_t tcpConsume(uint8_t slot, uint16_t len);
    /** @brief The consumer is done with the closed connection in slot: a new connection may take it. No-op while open. */
    void tcpSlotRelease(uint8_t slot);

  protected:
    /** @brief A free slot for a new connection from remoteIp:remotePort, or -1 (then the connection is refused, Core 8.4.3.1 p.44). */
    int tcpSlotOpen(uint32_t remoteIp, uint16_t remotePort = 0);
    /** @brief Room left in the ring of slot. */
    uint16_t tcpFreeSpace(uint8_t slot) const;
    /** @brief Producer side: copies what fits of data into the ring of slot; returns the count taken. */
    uint16_t tcpPush(uint8_t slot, const uint8_t* data, uint16_t len);
    /** @brief The connection in slot is gone; the slot is taken again only after tcpSlotRelease(). */
    void tcpSlotClosed(uint8_t slot);
    /** @brief Platform handle of the connection in slot (tcp_pcb*, client object). */
    void* tcpHandle(uint8_t slot) const;
    void tcpHandle(uint8_t slot, void* handle);

  private:
    // Single producer (network callback or loopTcpServer) and single consumer (the KNX loop): head moves only on the
    // producer side, tail only on the consumer side.
    struct TcpSlot
    {
        volatile uint32_t id = 0;
        volatile bool reserved = false; // from open until the consumer released the closed connection
        uint16_t remotePort = 0;
        uint32_t remoteIp = 0;
        volatile uint16_t head = 0;
        volatile uint16_t tail = 0;
        void* handle = nullptr;
        uint8_t ring[KNX_TCP_RX_RING];
    };
    TcpSlot _tcpSlots[KNX_TCP_CONNECTIONS];
    uint32_t _tcpNextId = 1;
    volatile uint32_t _tcpRefused = 0; // written by the producer side only

  public:
#endif

    // SPI
    virtual void setupSpi();
    virtual void closeSpi();
    virtual int readWriteSpi(uint8_t *data, size_t len);

    //Memory

    // --- Overwrite these methods in the device-plattform to use the EEPROM Emulation API for UserMemory ----
    //
    // --- changes to the UserMemory are written directly into the address space starting at getEepromBuffer
    // --- commitToEeprom must save this to a non-volatile area if neccessary
    virtual uint8_t* getEepromBuffer(uint32_t size);
    virtual void commitToEeprom();
    // -------------------------------------------------------------------------------------------------------

    virtual uint8_t* getNonVolatileMemoryStart();
    virtual size_t getNonVolatileMemorySize();
    virtual void commitNonVolatileMemory();
    // address is relative to start of nonvolatile memory
    virtual uint32_t writeNonVolatileMemory(uint32_t relativeAddress, uint8_t* buffer, size_t size);
    virtual uint32_t readNonVolatileMemory(uint32_t relativeAddress, uint8_t* buffer, size_t size);
    virtual uint32_t writeNonVolatileMemory(uint32_t relativeAddress, uint8_t value, size_t repeat);

    NvMemoryType NonVolatileMemoryType();
    void NonVolatileMemoryType(NvMemoryType type);

    // --- Overwrite these methods in the device-plattform to use flash memory handling by the knx stack ---
    // --- also set _memoryType = Flash in the device-plattform's contructor
    // --- optional: overwrite writeBufferedEraseBlock() in the device-plattform to reduce overhead when flashing multiple pages

    // size of one flash page in bytes
    virtual size_t flashPageSize();
    
#ifdef KNX_FLASH_CALLBACK
    void registerFlashCallbacks(
        FlashCallbackSize callbackFlashSize,
        FlashCallbackRead callbackFlashRead,
        FlashCallbackWrite callbackFlashWrite,
        FlashCallbackCommit callbackFlashCommit);

    FlashCallbackSize callbackFlashSize();
    FlashCallbackRead callbackFlashRead();
    FlashCallbackWrite callbackFlashWrite();
    FlashCallbackCommit callbackFlashCommit();
#endif

  protected:
    // size of one EraseBlock in pages
    virtual size_t flashEraseBlockSize();
    // start of user flash aligned to start of an erase block
    virtual uint8_t* userFlashStart();
    // size of the user flash in EraseBlocks
    virtual size_t userFlashSizeEraseBlocks();
    //relativ to userFlashStart
    virtual void flashErase(uint16_t eraseBlockNum);
    //write a single page to flash (pageNumber relative to userFashStart
    virtual void flashWritePage(uint16_t pageNumber, uint8_t* data);

    TPUart::Interface::Abstract* _interface;

    // -------------------------------------------------------------------------------------------------------

    NvMemoryType _memoryType = Eeprom;

    void loadEraseblockContaining(uint32_t relativeAddress);
    int32_t getEraseBlockNumberOf(uint32_t relativeAddress);
    // writes _eraseblockBuffer to flash
    virtual void writeBufferedEraseBlock();
    // copies a EraseBlock into the _eraseblockBuffer
    void bufferEraseBlock(int32_t eraseBlockNumber);

    // in theory we would have to use this buffer for memory reads too,
    // but because ets always restarts the device after programming it
    // we can ignore this issue
    uint8_t* _eraseblockBuffer = nullptr;
    int32_t _bufferedEraseblockNumber = -1;
    bool _bufferedEraseblockDirty = false;

#ifdef KNX_FLASH_CALLBACK
    FlashCallbackSize _callbackFlashSize = nullptr;
    FlashCallbackRead _callbackFlashRead = nullptr;
    FlashCallbackWrite _callbackFlashWrite = nullptr;
    FlashCallbackCommit _callbackFlashCommit = nullptr;
#endif
};
