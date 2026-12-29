#pragma once

// KNX_MEDIUM_RUNTIME: one firmware for TP, LAN and WiFi. The product detects the medium once at the start and calls
// Bau57B0::selectMedium() before knx.start(); without the flag nothing of this exists.
#ifdef KNX_MEDIUM_RUNTIME
#include <stdint.h>

enum class KnxMedium : uint8_t
{
    Tp,
    Lan,
    Wifi
};

/** @brief Medium in use, set by Bau57B0::selectMedium(). */
inline KnxMedium knxMedium = KnxMedium::Wifi;
#endif
