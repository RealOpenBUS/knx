/**
 * @copyright   Copyright (c) 2024, Ing-Dom
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "knx_ip_frame.h"
#include "cemi_frame.h"
#include "knx_ip_ch.h"
#ifdef USE_IP

class KnxIpTunnelingRequest : public KnxIpFrame
{
  public:
    KnxIpTunnelingRequest(uint8_t* data, uint16_t length);
    KnxIpTunnelingRequest(const CemiFrame& frame); // by const ref: no per-frame CemiFrame copy on tunnel fan-out
    CemiFrame& frame();
    KnxIpCH& connectionHeader();
  private:
    CemiFrame _frame;
    KnxIpCH _ch;
};
#endif