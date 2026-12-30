/**
 * @copyright   Copyright (c) 2019-2024, Ing-Dom, Thomas Kunze
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include <cstdint>
#include "config.h"

#ifdef USE_IP

#define LEN_CRI 4

//TODO vervollständigen
enum ConnectionType : uint8_t
{
  DEVICE_MGMT_CONNECTION = 3,
  TUNNEL_CONNECTION = 4,
  REMLOG_CONNECTION = 6,
  REMCONF_CONNECTION = 7,
  OBJSVR_CONNECTION = 8
};

// Connection Request Information
class KnxIpCRI
{
  public:
    KnxIpCRI(uint8_t* data);
    virtual ~KnxIpCRI();
    ConnectionType type() const;
    void type(ConnectionType value);
    void layer(uint8_t layer);
    uint8_t layer() const;
    uint8_t length() const;
    void length(uint8_t value);
    /** @brief Extended CRI (03_08_04 5.4.3.2 Figure 5 p.26): structure length 6, the requested IA follows the layer. */
    bool isExtended() const { return length() == 6; }
    /** @brief The requested IA of an Extended CRI; read only after the length was checked against the datagram. */
    uint16_t individualAddress() const;

  protected:
    uint8_t* _data = 0;
};
#endif
