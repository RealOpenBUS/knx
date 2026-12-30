/**
 * @copyright   Copyright (c) 2024, Ing-Dom
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include <stdint.h>

#include "config.h"

#ifndef KNX_SERVICE_FAMILY_CORE
#define KNX_SERVICE_FAMILY_CORE 1
#endif

#ifndef KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT
// 2 = cEMI T_Data_Individual/Connected on the device management connection (03_08_03 4.2.5 p.23).
#ifdef KNX_CEMI_TRANSPORT_LAYER
#define KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT 2
#else
#define KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT 1
#endif
#endif

#ifndef KNX_SERVICE_FAMILY_TUNNELING
#define KNX_SERVICE_FAMILY_TUNNELING 1
#endif

// 06 Profiles 5.8.3.3.1 p.66 (Tunnelling v2 column): Tunnelling v2 requires Core v02 and Device Management v02
#if KNX_SERVICE_FAMILY_TUNNELING >= 2 && KNX_SERVICE_FAMILY_CORE < 2
    #error "KNX_SERVICE_FAMILY_TUNNELING >= 2 needs KNX_SERVICE_FAMILY_CORE >= 2 (06 Profiles 5.8.3.3.1)"
#endif
#if KNX_SERVICE_FAMILY_TUNNELING >= 2 && KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT < 2
    #error "KNX_SERVICE_FAMILY_TUNNELING >= 2 needs KNX_SERVICE_FAMILY_DEVICE_MANAGEMENT >= 2 (KNX_CEMI_TRANSPORT_LAYER, 06 Profiles 5.8.3.3.1)"
#endif

#ifndef KNX_SERVICE_FAMILY_REMOTE_CONF
// Remote Diagnosis and Configuration (03_08_07): 0 = not built, 1 = version 1, served and reported only while
// the product switches it on (IpDataLinkLayer::remoteConfDiag()).
#define KNX_SERVICE_FAMILY_REMOTE_CONF 0
#endif
#if KNX_SERVICE_FAMILY_REMOTE_CONF > 1
#error "KNX_SERVICE_FAMILY_REMOTE_CONF: 03_08_07 defines version 1 only"
#endif

#ifndef KNX_SERVICE_FAMILY_ROUTING
// 2 = IP system broadcast (Profiles 9.3 p.122, 08_TSSK 2.4.30): RP2040 and ESP32 join the system setup group on the routing socket.
#if defined(KNX_IP_LAN) || defined(KNX_IP_WIFI)
#define KNX_SERVICE_FAMILY_ROUTING 2
#else
#define KNX_SERVICE_FAMILY_ROUTING 1
#endif
#endif

// Supported Service Families DIB (03_08_02 7.5.4.3): 2 header octets plus one entry per family.
#define LEN_SERVICE_FAMILIES 2 // octets per entry: family id + version

// Families in SEARCH_RESPONSE and DESCRIPTION_RESPONSE: Core; Device Management and Tunnelling only with
// KNX_TUNNELING (both served by IpTunnelServer); Routing only on a router (0x091A).
#ifdef KNX_TUNNELING
#define KNX_SERVICE_FAMILY_COUNT_TUNNEL 2
#else
#define KNX_SERVICE_FAMILY_COUNT_TUNNEL 0
#endif
#ifdef KNX_IS_ROUTER
#define KNX_SERVICE_FAMILY_COUNT_ROUTING 1
#else
#define KNX_SERVICE_FAMILY_COUNT_ROUTING 0
#endif
#define LEN_SUPP_SVC_DIB (2 + (1 + KNX_SERVICE_FAMILY_COUNT_TUNNEL + KNX_SERVICE_FAMILY_COUNT_ROUTING) * LEN_SERVICE_FAMILIES)

// KNXnet/IP Secure family 09h, version 01h, only in SEARCH_RESPONSE_EXTENDED (03_08_09 2.6.2.1 p.54)
#ifdef KNX_IP_SECURE
#define KNX_SERVICE_FAMILY_SECURITY 1
#define KNX_SERVICE_FAMILY_COUNT_SECURITY 1
#else
#define KNX_SERVICE_FAMILY_COUNT_SECURITY 0
#endif

// SEARCH_RESPONSE_EXTENDED: all supported families (03_08_02 Table 3, p.26). Device Management is served by the
// tunnel server only, so it is listed only with KNX_TUNNELING.
#define LEN_SUPP_SVC_DIB_EXT (LEN_SUPP_SVC_DIB + KNX_SERVICE_FAMILY_COUNT_SECURITY * LEN_SERVICE_FAMILIES)

/** @brief Length of a Supported Service Families DIB of `base` octets with Remote Diagnosis and Configuration listed or not. */
constexpr uint8_t lenSuppSvcDib(uint8_t base, bool remoteConf)
{
    return (uint8_t)(base + (remoteConf ? LEN_SERVICE_FAMILIES : 0));
}
