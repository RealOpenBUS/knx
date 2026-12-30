/**
 * @copyright   Copyright (c) 2018-2022, nanosonde, Thomas Kunze, croghostrider
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include "application_layer.h"
#include <stdint.h>
#include "knx_types.h"
#include "apdu.h"
#include "bits.h"
#include "simple_map.h"

class DeviceObject;
class SecurityInterfaceObject;
class AssociationTableObject;
class AddressTableObject;
class BusAccessUnit;
/**
 * This is an implementation of the application layer as specified in @cite knx:3/5/1.
 * It provides methods for the BusAccessUnit to do different things and translates this 
 * call to an APDU and calls the correct method of the TransportLayer. 
 * It also takes calls from TransportLayer, decodes the submitted APDU and calls the coresponding
 * methods of the BusAccessUnit class.
 */
class SecureApplicationLayer :  public ApplicationLayer
{
  public:
    /**
     * The constructor.
     * @param assocTable The AssociationTable is used to translate between asap (i.e. group objects) and group addresses.
     * @param bau methods are called here depending of the content of the APDU
     */
    SecureApplicationLayer(DeviceObject& deviceObj, SecurityInterfaceObject& secIfObj, BusAccessUnit& bau);

    void groupAddressTable(AddressTableObject& addrTable);

    // from transport layer
     void dataGroupIndication(HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu) override;
     void dataGroupConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap,
                                  APDU& apdu, bool status) override;
     void dataBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu) override;
     void dataBroadcastConfirm(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, bool status) override;
     void dataSystemBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu) override;
     void dataSystemBroadcastConfirm(HopCountType hopType, Priority priority, APDU& apdu, bool status) override;
     void dataIndividualIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu) override;
     void dataIndividualConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, bool status) override;
     void dataConnectedIndication(Priority priority, uint16_t tsap, APDU& apdu) override;
     void dataConnectedConfirm(uint16_t tsap) override;

    void loop();

    /**
     * @brief A group object or the access policy refused the received frame in delivery (03_05_01 6.3.9.3.2 p.341, Error
     *        Type 04h): logged once per frame with its sender and SeqNr (0 for a plain frame). Outside a received frame: nothing.
     */
    void accessFailure();
    /** @brief An own group frame sent within a received one is delivered to the own objects too: not logged against its sender. */
    bool holdIndication()
    {
        const bool active = _indActive;
        _indActive = false;
        return active;
    }
    /** @brief The received frame is logged again after the own frame, with the state holdIndication() returned. */
    void resumeIndication(bool active) { _indActive = active; }
    /** @brief Whether the last secured group request was not sent and confirmed negatively (03_03_07 5.5.3.3 p.168); clears it. */
    bool takeGroupSendFailure();
#ifdef KNX_SECURITY_PROXY
    /**
     * @brief Opens a routed S-A_Data group frame with a key of the Security Proxy Group Key Table (AN192 2.2.2.3 p.12): the
     *        checks of a received frame (03_03_07 5.3.1 p.156, 5.2.1.1 p.151) with the Security Object Loaded (08_TSSS 3.1.5.5 p.67).
     * @param plain receives the plain TPDU, TPCI octet first: secured.length() - 12 octets
     */
    bool proxyOpenGroup(APDU& secured, const uint8_t* key, uint8_t* plain);
    /**
     * @brief Secures a plain group or tag group TPDU for the Security Proxy with the own IA and Sequence Number Sending (AN192 2.2.2.3
     *        p.13, 2.2.2.4 p.15); the TPCI of plain[0] goes into the frame and B0, the field behind the SeqNr is 000000b.
     * @param secured receives the secure TPDU, TPCI octet first: plainLength + 13 octets
     * @param eff the EFF of the frame for B0 (03_03_07 Figure 100 p.146)
     */
    bool proxySealGroup(uint16_t groupAddress, uint8_t* plain, uint8_t plainLength, const uint8_t* key, DataSecurity security, uint8_t* secured,
                        uint8_t eff);
    /**
     * @brief Length check of a routed secured group frame as for a received one: false, and a cryptographic error counted, when the
     *        frame is too short to be secure (03_05_01 6.3.9.3.2 p.340 item 2).
     */
    bool proxyLengthValid(APDU& secured) { return receivedLengthValid(secured); }
#endif

  protected:
    // to transport layer
     void dataGroupRequest(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl& secCtrl) override;
     void dataBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl) override;
     void dataSystemBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl) override;
     void dataIndividualRequest(AckType ack, HopCountType hopType, Priority priority, uint16_t destination, APDU& apdu, const SecurityControl& secCtrl) override;
     void dataConnectedRequest(uint16_t tsap, Priority priority, APDU& apdu, const SecurityControl& secCtrl) override; // apdu must be valid until it was confirmed

  private:
    enum class AddrType : uint8_t
    {
        group,
        individual,
        unknown
    };

    struct Addr
    {
        Addr() = default;
        Addr(uint16_t addr) : addr{addr} {} // full 16-bit IA/GA

        uint16_t addr;
        AddrType addrType{AddrType::unknown};

        bool operator ==(const Addr &cmpAddr) const
        {
            if ((cmpAddr.addrType == AddrType::unknown) || (addrType == AddrType::unknown))
            {
                println("Unknown address type detected!");
                return false;
            }
            return (cmpAddr.addr == addr) && (cmpAddr.addrType == addrType);
        }
    };

    struct GrpAddr : Addr
    {
        GrpAddr() {addrType = AddrType::group;}
        GrpAddr(uint16_t addr) : Addr{addr} {addrType = AddrType::group;}
    };

    struct IndAddr : Addr
    {
        IndAddr() { addrType = AddrType::individual; }
        IndAddr(uint16_t addr) : Addr{addr} { addrType = AddrType::individual; }
    };

    uint32_t authOnlyWireMac(uint32_t mac, const uint8_t* ctr0, const uint8_t* key);
    uint32_t calcAuthOnlyMac(uint8_t scf, uint8_t* apdu, uint8_t apduLength, const uint8_t *key, uint8_t* iv);
    uint32_t calcConfAuthMac(uint8_t* associatedData, uint16_t associatedDataLength, uint8_t* apdu, uint8_t apduLength, const uint8_t* key, uint8_t* iv);

    void block0(uint8_t* buffer, uint8_t* seqNum, uint16_t indSrcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, uint8_t extFrameFormat, uint8_t tpci, uint8_t apci, uint8_t payloadLength);
    void blockCtr0(uint8_t* buffer, uint8_t* seqNum, uint16_t indSrcAddr, uint16_t dstAddr);

    const uint8_t* securityKey(uint16_t addr, bool isGroupAddress);

    uint16_t groupAddressIndex(uint16_t groupAddr);     // returns 1-based index of address in group address table
    uint16_t groupObjectIndex(uint16_t groupAddrIndex); // returns 1-based index of object in association table

    uint8_t groupObjectSecurity(uint16_t groupObjectIndex);

    uint64_t nextSequenceNumber(bool toolAccess);
    void updateSequenceNumber(bool toolAccess, uint64_t seqNum);

    uint64_t lastValidSequenceNumber(bool toolAcces, uint16_t srcAddr);
    void updateLastValidSequence(bool toolAccess, uint16_t remoteAddr, uint64_t seqNo);

    bool getRandomNumber(uint64_t& value); // false: no entropy, nothing may be sent

    bool isSyncService(APDU& secureAsdu);
    bool secureApduLengthValid(APDU& secureApdu);

    void sendSyncRequest(uint16_t dstAddr, bool dstAddrIsGroupAddr, const SecurityControl &secCtrl, bool systemBcast);
    void sendSyncResponse(uint16_t dstAddr, bool dstAddrIsGroupAddr, const SecurityControl &secCtrl, uint64_t remoteNextSeqNum, bool systemBcast, bool connected, Priority priority);
    void receivedSyncRequest(uint16_t srcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, const SecurityControl &secCtrl, uint8_t* seq, uint64_t challenge, bool systemBcast, bool connected, Priority priority);
    void receivedSyncResponse(uint16_t remoteAddr, const SecurityControl &secCtrl, uint8_t* plainApdu);

    /** @param priority of the received frame; an S-A_Sync_Res takes it (03_03_07 5.3.2 p.162). */
    bool decrypt(uint8_t* plainApdu, uint16_t plainapduLength, uint16_t srcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, uint8_t tpci, uint8_t* secureAsdu, SecurityControl &secCtrl, bool systemBcast, bool fromBus, Priority priority = SystemPriority);
    bool secure(uint8_t* buffer, uint16_t service, uint16_t srcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, uint8_t tpci, uint8_t* apdu, uint16_t apduLength, const SecurityControl &secCtrl, bool systemBcast);

    bool decodeSecureApdu(APDU& secureApdu, APDU& plainApdu, SecurityControl &secCtrl, bool fromBus);
    bool createSecureApdu(APDU& plainApdu, APDU& secureApdu, const SecurityControl &secCtrl, bool local = false, bool connected = false);
    /** @brief The frame in work came, and an individual answer goes back, over the local cEMI Transport Layer. */
    bool localTransport();

    void encryptAesCbc(uint8_t* buffer, uint16_t bufLen, const uint8_t* iv, const uint8_t* key);
    void xcryptAesCtr(uint8_t* buffer, uint16_t bufLen, const uint8_t* iv, const uint8_t* key);

    bool _syncReqBroadcastIncoming{false};
    bool _syncReqBroadcastOutgoing{false};
    uint32_t _lastSyncRes = 0;
    bool _syncResSent = false; // the 1 s rule (03_03_07 5.3.2 step 1 p.160) only applies after a first sync.res

    Map<Addr, uint64_t, 1> _pendingOutgoingSyncRequests; // Store challenges for outgoing sync requests
    Map<Addr, uint64_t, 1> _pendingIncomingSyncRequests; // Store challenges for incoming sync requests

    SecurityInterfaceObject& _secIfObj;
    DeviceObject& _deviceObj;
    AddressTableObject* _addrTab = nullptr;

    /** @brief The received frame is in delivery from here on, for accessFailure(); secured: its SeqNr follows the SCF. */
    void beginIndication(APDU& apdu, bool secured);
    /** @brief secureApduLengthValid() of a received frame; a wrong length counts as cryptographic failure. */
    bool receivedLengthValid(APDU& apdu);

    // the received frame in delivery, for accessFailure()
    bool _indActive = false;
    bool _indLogged = false;
    uint16_t _indSource = 0;
    uint64_t _indSeq = 0;
    bool _groupSendFailed = false;
#ifdef KNX_SECURITY_PROXY
    friend class ProxyKeyScope;
    const uint8_t* _proxyKey = nullptr; // key of the proxy call in work: securityKey() answers it for every group address
    uint8_t _proxyEff = 0;              // EFF of the frame of the proxy call in work, for B0
#endif
};
