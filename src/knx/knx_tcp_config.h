/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#pragma once
// KNXnet/IP over TCP (03_08_02 Core 8.4.3). Off unless the build sets KNX_TCP; TCP is optional (Core 8.4.1 p.43).
// Kept apart from config.h so platform.h can read it without MASK_VERSION.
#ifdef KNX_TCP

// KNX_TCP_CONNECTIONS - concurrent TCP connections the server accepts (at least one, Core 8.4.3.1 p.44).
#ifndef KNX_TCP_CONNECTIONS
    #define KNX_TCP_CONNECTIONS 2
#endif
// KNX_TCP_FRAME_CAP - longest frame handled; a longer one is skipped without closing (Core 8.4.3.3 p.45).
#ifndef KNX_TCP_FRAME_CAP
    #define KNX_TCP_FRAME_CAP 512
#endif
// KNX_TCP_RX_RING - receive ring per connection in octets; must exceed KNX_TCP_FRAME_CAP so a whole frame fits.
// RP2040 (raw lwIP): at least TCP_WND + 1 (checked there), so the window keeps every received segment within the ring;
// 11681 = TCP_WND of the arduino-pico core (8 * TCP_MSS) + 1.
#ifndef KNX_TCP_RX_RING
    #ifdef ARDUINO_ARCH_RP2040
        #define KNX_TCP_RX_RING 11681
    #else
        #define KNX_TCP_RX_RING 1536
    #endif
#endif
// KNX_TCP_IDLE_MS - no inner connection or session and no octet for this long: close (Core 8.4.3.2a p.44, 8.4.3.3 p.45).
#ifndef KNX_TCP_IDLE_MS
    #define KNX_TCP_IDLE_MS 10000
#endif

#if KNX_TCP_CONNECTIONS < 1 || KNX_TCP_CONNECTIONS > 254
    #error "KNX_TCP_CONNECTIONS out of 1..254"
#endif
#if KNX_TCP_RX_RING <= KNX_TCP_FRAME_CAP || KNX_TCP_RX_RING > 65535
    #error "KNX_TCP_RX_RING must exceed KNX_TCP_FRAME_CAP and fit 16 bit"
#endif
#if KNX_TCP_FRAME_CAP < 508
    #error "KNX_TCP_FRAME_CAP below 508 (08_TSSK 2.5.11 handles a 508-octet frame)"
#endif

#endif
