/**
 * @copyright   Copyright (c) 2024, Ing-Dom
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "knx_ip_cri.h"
#ifdef USE_IP
KnxIpCRI::KnxIpCRI(uint8_t* data) : _data(data)
{}

KnxIpCRI::~KnxIpCRI()
{}

uint8_t KnxIpCRI::length() const
{
    return *_data;
}

void KnxIpCRI::length(uint8_t value)
{
    *_data = value;
}

ConnectionType KnxIpCRI::type() const
{
    return (ConnectionType)_data[1];
}

void KnxIpCRI::type(ConnectionType value)
{
    _data[1] = value;
}

uint16_t KnxIpCRI::individualAddress() const
{
    return (uint16_t)((_data[4] << 8) | _data[5]);
}

uint8_t KnxIpCRI::layer() const
{
    return _data[2];
}

void KnxIpCRI::layer(uint8_t value)
{
    _data[2] = value;
}
#endif