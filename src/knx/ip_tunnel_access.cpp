/**
 * @copyright   Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms in NOTICE)
 */
#include "config.h"
#ifdef KNX_TUNNEL_ACCESS

#include "ip_tunnel_server.h"
#include "cemi_frame.h"
#include "tpdu.h"
#include "apdu.h"

// Rights per tunnel slot and for the device-management connection. The product sets them from its parameters;
// CemiServer::frameReceived asks accessAllows() before it serves a request.

namespace
{
/** @brief Refusal class of a service (03_03_07 Table 1 p.9-11), 0 for a service no class covers. */
uint8_t denyClass(ApduType type)
{
    const uint16_t apci = (uint16_t)type;
    // A_Restart: bit 0 is the restart type, bits 4..1 are reserved, bit 5 marks the response (03_03_07 Fig. 39 p.51)
    if ((apci & 0x3E0) == 0x380)
        return IpTunnelServer::DENY_RESTART;
    // USERMSG, reserved 2CAh-2F7h and manufacturer specific 2F8h-2FEh (Table 1 p.9-10): with the user memory services
    if (apci >= 0x2CA && apci <= 0x2FE)
        return IpTunnelServer::DENY_MEMORY_WRITE;
    switch (type)
    {
        case MemoryWrite:
        case MemoryExtWrite:
        case UserMemoryWrite:
        case MemoryBitWrite:
        case UserMemoryBitWrite:
            return IpTunnelServer::DENY_MEMORY_WRITE;
        case IndividualAddressWrite:
        case IndividualAddressSerialNumberWrite:
            return IpTunnelServer::DENY_ADDRESS_WRITE;
        case PropertyValueWrite:
        case PropertyValueExtWriteCon:
        case PropertyValueExtWriteUnCon:
        case FunctionPropertyCommand:
        case FunctionPropertyExtCommand:
            return IpTunnelServer::DENY_PROPERTY_WRITE;
        case AuthorizeRequest:
        case KeyWrite:
            return IpTunnelServer::DENY_AUTHORIZE;
        case RoutingTableOpen: // A_FilterTable_Open sets the filter table to Loaded (03_05_01 5.2.1.4 p.312)
        case RoutingTableWrite:
        case MemoryRouterWrite:
        case RouterStatusWrite:
            return IpTunnelServer::DENY_COUPLER;
        case NetworkParameterWrite:
        case SystemNetworkParameterWrite:
        case LinkWrite:
        case DomainAddressWrite:
        case DomainAddressSerialNumberWrite:
            return IpTunnelServer::DENY_NETWORK_PARAM;
        default:
            return 0;
    }
}

/** @brief The TPDU carries an APCI: a data PDU (03_03_04 clause 2 Figure 2). */
bool hasApci(TpduType type)
{
    return type == DataBroadcast || type == DataGroup || type == DataInduvidual || type == DataConnected;
}

/** @brief A request the rights decide on; every other message code is not served anyway. M_Reset.req counts on a data
 *         tunnel only: on device management its reception is enabled at any time (03_06_03 4.1.7.5.1 p.111). */
bool isRequest(MessageCode code)
{
    switch (code)
    {
        case L_data_req:
        case M_Reset_req:
        case M_PropRead_req:
        case M_PropWrite_req:
        case M_FuncPropCommand_req:
        case M_FuncPropStateRead_req:
        case T_Data_Individual_req:
        case T_Data_Connected_req:
            return true;
        default:
            return false;
    }
}
} // namespace

void IpTunnelServer::tunnelAccess(uint8_t slot, uint8_t profile, uint16_t gaFrom, uint16_t gaTo)
{
    if (slot >= KNX_TUNNELING)
        return;
    _access[slot] = profile;
    _accessGaFrom[slot] = gaFrom;
    _accessGaTo[slot] = gaTo;
}

bool IpTunnelServer::accessAllows(uint8_t channelId, CemiFrame& frame)
{
    if (channelId == 0 || !isRequest(frame.messageCode()))
        return true;

    for (uint8_t i = 0; i < KNX_TUNNELING + KNX_TUNNELING_DEVMGMT; i++)
    {
        KnxIpTunnelConnection& t = tunnels[i];
        if (t.ChannelId != channelId)
            continue;

        bool allowed;
        if (t.IsConfig)
            allowed = frame.messageCode() == M_Reset_req || devMgmtAllows(frame);
        else
            allowed = slotAllows(t.AccessSlot, frame);

        if (!allowed && t.StatAccessDenied != 0xFFFF)
            t.StatAccessDenied++;
        return allowed;
    }
    return true; // not a connection of this server
}

bool IpTunnelServer::refusedByMask(ApduType type, bool toGroup) const
{
    // A_SecureService carries its service encrypted (03_03_07 p.151): with any class refused it passes to a group only
    if (type == SecureService)
        return _denyMask != 0 && !toGroup;
    return (_denyMask & denyClass(type)) != 0;
}

bool IpTunnelServer::slotAllows(uint8_t slot, CemiFrame& frame)
{
    const uint8_t profile = slot < KNX_TUNNELING ? _access[slot] : (uint8_t)ACCESS_FULL;
    const MessageCode code = frame.messageCode();

    // Local transport services are no tunnelling service (03_08_04 2.2.1 p.6) and reach this device's management like
    // an individual frame: full rights only, and the refused classes apply. An octet count of 0 carries no APCI octet.
    if (code == T_Data_Individual_req || code == T_Data_Connected_req)
        return profile == ACCESS_FULL && (frame.npdu().octetCount() == 0 || !refusedByMask(frame.apdu().type(), false));

    // M_Reset.req: its reception leads to a re-initialisation (03_06_03 4.1.7.5.1 p.111) on every profile; only class 2
    // refused stops it, a deviation the user chose (help text of the class)
    if (code == M_Reset_req)
        return (_denyMask & DENY_RESTART) == 0;

    // device management services: full rights only, and a property write counts in its refused class
    if (code != L_data_req)
        return profile == ACCESS_FULL &&
               !((code == M_PropWrite_req || code == M_FuncPropCommand_req) && (_denyMask & DENY_PROPERTY_WRITE) != 0);

    const TpduType tpdu = frame.tpdu().type();
    const bool apci = hasApci(tpdu);
    const ApduType service = apci ? frame.apdu().type() : GroupValueRead;
    const bool group = frame.addressType() == GroupAddress;
    const uint16_t destination = frame.destinationAddress();
    const bool groupNotBroadcast = group && destination != 0;

    // refused service classes apply to every tunnel slot, full rights included; a data PDU with reserved TPCI bits is
    // classified by its APCI octet as well
    if (frame.npdu().octetCount() > 0 && !frame.tpdu().control() && refusedByMask(frame.apdu().type(), groupNotBroadcast))
        return false;

    switch (profile)
    {
        case ACCESS_FULL:
            return true;
        case ACCESS_GROUP_ONLY:
            return groupNotBroadcast;
        case ACCESS_READ_ONLY:
            return groupNotBroadcast && apci && service == GroupValueRead;
        case ACCESS_GA_RANGE:
            return groupNotBroadcast && destination >= _accessGaFrom[slot] && destination <= _accessGaTo[slot];
        default:
            return false; // a value the parameters do not define
    }
}

bool IpTunnelServer::connectionReadOnly(uint8_t channelId) const
{
    if (channelId == 0)
        return false;
    for (uint8_t i = 0; i < KNX_TUNNELING + KNX_TUNNELING_DEVMGMT; i++)
    {
        const KnxIpTunnelConnection& t = tunnels[i];
        if (t.ChannelId != channelId)
            continue;
        if (t.IsConfig)
            return _devMgmtAccess != ACCESS_FULL;
        return t.AccessSlot < KNX_TUNNELING && _access[t.AccessSlot] != ACCESS_FULL;
    }
    return false;
}

uint8_t IpTunnelServer::connectionProfile(const KnxIpTunnelConnection& c) const
{
    if (c.IsConfig)
        return _devMgmtAccess;
    return c.AccessSlot < KNX_TUNNELING ? _access[c.AccessSlot] : (uint8_t)ACCESS_FULL; // as slotAllows() decides
}

bool IpTunnelServer::devMgmtAllows(CemiFrame& frame) const
{
    if (_devMgmtAccess == ACCESS_FULL)
        return true;
    // reading stays possible; every write and transport service is refused
    return frame.messageCode() == M_PropRead_req || frame.messageCode() == M_FuncPropStateRead_req;
}

#endif // KNX_TUNNEL_ACCESS
