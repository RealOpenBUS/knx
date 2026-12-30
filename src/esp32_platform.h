/**
 * @copyright   Copyright (c) 2019-2025, Fabian Schmieder, Ing-Dom, Thomas Kunze and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#ifdef ARDUINO_ARCH_ESP32
#include "arduino_platform.h"
#include "TPUart/Interface/Abstract.h"
#include "knx/config.h" // USE_IP


#include <WiFiUdp.h>
#ifdef KNX_TCP
#include <WiFiServer.h>
#include <WiFiClient.h>
#endif

struct udp_pcb;

class Esp32Platform : public ArduinoPlatform
{
public:
    Esp32Platform();
    Esp32Platform(TPUart::Interface::Abstract* interface);

#ifdef KNX_PLATFORM_ENTROPY
    // entropy collected in the constructor with the SAR ADC noise source, then esp_fill_random()
    bool entropy(uint8_t* out, size_t len) override;
#endif
#ifdef KNX_PROVISIONING_SLOT
    // provisioning slot in the data partition KNX_PROVISIONING_PARTITION (default "knxsec")
    bool readProvisioningSlot(uint8_t* buffer, size_t length) override;
    bool writeProvisioningSlot(const uint8_t* data, size_t length) override;
#endif

    // ip stuff
    uint32_t currentIpAddress() override;
    // Joins the routing (and system setup) group on netif; IP4_ADDR_ANY4 joins only reach interfaces that
    // existed at join time, e.g. not a WiFi AP started later. Caller holds the tcpip core lock.
    static bool joinMulticastGroups(struct netif* netif);
    uint32_t currentSubnetMask() override;
    uint32_t currentDefaultGateway() override;
    void macAddress(uint8_t* addr) override;

    // unique serial number
    uint32_t uniqueSerialNumber() override;

    // basic stuff
    void restart();

#ifdef USE_IP // KNX_IP_LAN: Ethernet, else WiFi
    //multicast
    bool setupMultiCast(uint32_t addr, uint16_t port) override;
    void closeMultiCast() override;
    bool sendBytesMultiCast(uint8_t* buffer, uint16_t len) override;
    int readBytesMultiCast(uint8_t* buffer, uint16_t maxLen, uint32_t& src_addr, uint16_t& src_port) override;
    void multicastTtl(uint8_t ttl) override { _mcastTtl = ttl; }
    bool multicastTtlAtJoinOnly() override { return false; } // applied per send
    bool joinMultiCastExtra(uint32_t addr) override;
    uint32_t lastMulticastDestination() override;

    //second multicast socket: system setup group, for IP system broadcast
    bool setupMultiCastSecondary(uint32_t addr, uint16_t port) override;
    void closeMultiCastSecondary() override;
    int readBytesMultiCastSecondary(uint8_t* buffer, uint16_t maxLen) override;

    //unicast
    bool sendBytesUniCast(uint32_t addr, uint16_t port, uint8_t* buffer, uint16_t len) override;

    //receive queue of the routing socket
    uint16_t multicastRxBacklog() override;
    bool routingBusyPending() override;
    uint32_t routingBusyReceivedAt(uint32_t fallback) override;
    bool multicastRxStats(MulticastRxStats& stats) override;
#ifdef KNX_TCP
    // KNXnet/IP over TCP (03_08_02 Core 8.4.3): WiFiServer/WiFiClient, polled from loopTcpServer()
    bool setupTcpServer(uint16_t port) override;
    void closeTcpServer() override;
    void loopTcpServer() override;
    bool sendBytesTcp(uint8_t slot, const uint8_t* buffer, uint16_t len) override;
    void closeTcp(uint8_t slot) override;
#endif
#endif

    //memory
    uint8_t* getEepromBuffer(uint32_t size);
    void commitToEeprom();

    protected: IPAddress _remoteIP;
    protected: uint16_t _remotePort;

private:
#ifdef USE_IP
    void removeRoutingSocket(); // caller holds the lwIP core lock
    bool routingSend(uint32_t netAddr, uint16_t port, const uint8_t* data, uint16_t len, bool group);
    // _pcb, _port, _rxCut, _rxEpoch: written under the lwIP core lock by setup/close, both on the loop task.
    struct udp_pcb* _pcb = nullptr; // routing socket, ANY:port; also the unicast source
    uint16_t _port = 0;
    uint32_t _rxCut = 0;            // ring index up to which the records belong to a removed socket
    uint32_t _rxEpoch = 0;          // raised after _rxCut at every socket removal
    uint32_t _rxEpochSeen = 0;      // loop() only
    uint32_t _lastReadTick = 0;     // xTaskGetTickCount() of the last readBytesMultiCast() or setupMultiCast()
    uint8_t _lastDstClass = 0;      // destination class of the datagram last read
    WiFiUDP _udpSbc;
#ifdef KNX_TCP
    WiFiServer* _tcpServer = nullptr;
#endif
#endif
    uint8_t _mcastTtl = 16; // PID 67 default; applied per send
    // int8_t _rxPin = -1; 
    // int8_t _txPin = -1;
#ifdef KNX_PLATFORM_ENTROPY
  private:
    void collectStartupEntropy();
    uint8_t _startupEntropy[64] = {0};
    size_t _startupEntropyLeft = 0;
#endif
};

#endif
