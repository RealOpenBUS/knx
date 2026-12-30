/**
 * @copyright   Copyright (c) 2018-2020, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "config.h"
#ifdef USE_DATASECURE

#include "secure_application_layer.h"
#include "transport_layer.h"
#include "cemi_frame.h"
#include "association_table_object.h"
#include "address_table_object.h"
#include "security_interface_object.h"
#include "device_object.h"
#include "apdu.h"
#include "bau.h"
#include "string.h"
#include "bits.h"
#include "knx_random.h"

// Select what cipher modes to include. We need AES128-CBC and AES128-CTR modes.
#define CBC 1
#define CTR 1
#define ECB 0
#include "aes.hpp"

static constexpr uint8_t kSecureDataPdu = 0;
static constexpr uint8_t kSecureSyncRequest = 2;
static constexpr uint8_t kSecureSyncResponse = 3;
// APDU::length() of S-A_Sync_Req/Res: APCI low octet, SCF, 6 + 12 octets, MAC 4 (03_03_07 Figure 109/110 p.159/161).
static constexpr uint8_t kSecureSyncLength = 1 + 1 + 6 + 12 + 4;
// Minimum APDU::length() of S-A_Data: APCI low octet, SCF, SeqNr 6, plain APDU 2, MAC 4 (Figure 103/104 p.147/149).
static constexpr uint8_t kSecureDataMinLength = 1 + 1 + 6 + 2 + 4;

/** @brief Overwrites an AES context with zeroes; volatile so the stores are not dropped (RoundKey[0..15] is the key). */
static void wipeAesCtx(struct AES_ctx* ctx)
{
    volatile uint8_t* p = (volatile uint8_t*)ctx;
    for (size_t i = 0; i < sizeof(struct AES_ctx); i++)
        p[i] = 0;
}

/** @brief Frame for a decrypted APDU: overwritten when it goes out of scope, so no plaintext stays on the stack. */
class PlainFrame : public CemiFrame
{
  public:
    explicit PlainFrame(uint16_t apduLength) : CemiFrame(apduLength) {}
    ~PlainFrame() { wipe(); }
};

SecureApplicationLayer::SecureApplicationLayer(DeviceObject &deviceObj, SecurityInterfaceObject &secIfObj, BusAccessUnit& bau):
    ApplicationLayer(bau),
    _secIfObj(secIfObj),
    _deviceObj(deviceObj)
{
}

void SecureApplicationLayer::groupAddressTable(AddressTableObject &addrTable)
{
    _addrTab = &addrTable;
}

/* from transport layer */

void SecureApplicationLayer::dataGroupIndication(HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu)
{
    if (_addrTab == nullptr)
        return;

    println("dataGroupIndication");

    if (apdu.type() == SecureService)
    {
        if (!receivedLengthValid(apdu))
            return;

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, true))
        {
            // Process decrypted inner APDU
            beginIndication(apdu, true);
            ApplicationLayer::dataGroupIndication(hopType, priority, tsap, plainFrame.apdu(), secCtrl);
            _indActive = false;
        }
        return;
    }

    beginIndication(apdu, false);
    ApplicationLayer::dataGroupIndication(hopType, priority, tsap, apdu);
    _indActive = false;
}

void SecureApplicationLayer::beginIndication(APDU& apdu, bool secured)
{
    _indActive = true;
    _indLogged = false;
    _indSource = apdu.frame().sourceAddress();
    _indSeq = secured ? sixBytesToUInt64(apdu.data() + 2) : 0; // after the SCF
}

void SecureApplicationLayer::accessFailure()
{
    if (!_indActive || _indLogged)
        return;
    _indLogged = true;
    _secIfObj.securityFailure(SecurityInterfaceObject::AccessFailure, _indSource, _indSeq);
}

bool SecureApplicationLayer::receivedLengthValid(APDU& apdu)
{
    if (secureApduLengthValid(apdu))
        return true;
    // a fixed-length service of another length, or too short to be secure: cryptographic failure (03_05_01 6.3.9.3.2 p.340)
    const uint64_t seq = apdu.length() >= 8 ? sixBytesToUInt64(apdu.data() + 2) : 0;
    _secIfObj.securityFailure(SecurityInterfaceObject::CryptoFailure, apdu.frame().sourceAddress(), seq);
    return false;
}

bool SecureApplicationLayer::takeGroupSendFailure()
{
    const bool failed = _groupSendFailed;
    _groupSendFailed = false;
    return failed;
}

void SecureApplicationLayer::dataGroupConfirm(AckType ack, HopCountType hopType, Priority priority,  uint16_t tsap, APDU& apdu, bool status)
{
    println("dataGroupConfirm");

    if (apdu.type() == SecureService)
    {
        if (!secureApduLengthValid(apdu))
            return;

        // We do not care about confirmations of our sync communication
        if (isSyncService(apdu))
        {
            return;
        }

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, false))
        {
            // Process decrypted inner APDU
            ApplicationLayer::dataGroupConfirm(ack, hopType, priority, tsap, plainFrame.apdu(), secCtrl, status);
        }
        return;
    }

    ApplicationLayer::dataGroupConfirm(ack, hopType, priority, tsap, apdu, status);
}

void SecureApplicationLayer::dataBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu)
{
    println("dataBroadcastIndication");

    if (apdu.type() == SecureService)
    {
        if (!receivedLengthValid(apdu))
            return;

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, true))
        {
            // Process decrypted inner APDU
            beginIndication(apdu, true);
            ApplicationLayer::dataBroadcastIndication(hopType, priority, source, plainFrame.apdu(), secCtrl);
            _indActive = false;
        }
        return;
    }

    beginIndication(apdu, false);
    ApplicationLayer::dataBroadcastIndication(hopType, priority, source, apdu);
    _indActive = false;
}

void SecureApplicationLayer::dataBroadcastConfirm(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, bool status)
{
    println("dataBroadcastConfirm");

    if (apdu.type() == SecureService)
    {
        if (!secureApduLengthValid(apdu))
            return;

        // We do not care about confirmations of our sync communication
        if (isSyncService(apdu))
        {
            return;
        }

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, false))
        {
            // Process decrypted inner APDU
            ApplicationLayer::dataBroadcastConfirm(ack, hopType, priority, plainFrame.apdu(), secCtrl, status);
        }
        return;
    }
    ApplicationLayer::dataBroadcastConfirm(ack, hopType, priority, apdu, status);
}

void SecureApplicationLayer::dataSystemBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu)
{
    println("dataSystemBroadcastIndication");

    if (apdu.type() == SecureService)
    {
        if (!receivedLengthValid(apdu))
            return;

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, true))
        {
            // Process decrypted inner APDU
            beginIndication(apdu, true);
            ApplicationLayer::dataSystemBroadcastIndication(hopType, priority, source, plainFrame.apdu(), secCtrl);
            _indActive = false;
        }
        return;
    }

    beginIndication(apdu, false);
    ApplicationLayer::dataSystemBroadcastIndication(hopType, priority, source, apdu);
    _indActive = false;
}

void SecureApplicationLayer::dataSystemBroadcastConfirm(HopCountType hopType, Priority priority, APDU& apdu, bool status)
{
    println("dataSystemBroadcastConfirm");

    if (apdu.type() == SecureService)
    {
        if (!secureApduLengthValid(apdu))
            return;

        // We do not care about confirmations of our sync communication
        if (isSyncService(apdu))
        {
            return;
        }

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, false))
        {
            // Process decrypted inner APDU
            ApplicationLayer::dataSystemBroadcastConfirm(hopType, priority, plainFrame.apdu(), secCtrl, status);
        }
        return;
    }

    ApplicationLayer::dataSystemBroadcastConfirm(hopType, priority, apdu, status);
}

void SecureApplicationLayer::dataIndividualIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu)
{
    println("dataIndividualIndication");

    if (apdu.type() == SecureService)
    {
        if (!receivedLengthValid(apdu))
            return;

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, true))
        {
            // Process decrypted inner APDU
            beginIndication(apdu, true);
            ApplicationLayer::dataIndividualIndication(hopType, priority, source, plainFrame.apdu(), secCtrl);
            _indActive = false;
        }
        return;
    }

    beginIndication(apdu, false);
    ApplicationLayer::dataIndividualIndication(hopType, priority, source, apdu);
    _indActive = false;
}

void SecureApplicationLayer::dataIndividualConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t source, APDU& apdu, bool status)
{
    println("dataIndividualConfirm");

    if (apdu.type() == SecureService)
    {
        if (!secureApduLengthValid(apdu))
            return;

        // We do not care about confirmations of our sync communication
        if (isSyncService(apdu))
        {
            return;
        }

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, false))
        {
            // Process decrypted inner APDU
            // The plain AL user gets the plain APDU back, as in every other path (03_03_07 5.2.1.1 p.150, 5.5.1 p.165)
            ApplicationLayer::dataIndividualConfirm(ack, hopType, priority, source, plainFrame.apdu(), secCtrl, status);
        }
        return;
    }
    else
    {
        ApplicationLayer::dataIndividualConfirm(ack, hopType, priority, source, apdu, status);
    }
}

void SecureApplicationLayer::dataConnectedIndication(Priority priority, uint16_t tsap, APDU& apdu)
{
    println("dataConnectedIndication");

    if (apdu.type() == SecureService)
    {
        if (!receivedLengthValid(apdu))
            return;

        // Will be filled in by decodeSecureApdu()
        SecurityControl secCtrl;

        // Decrypt secure APDU
        // Somehow ugly that we need to know the size in advance here at this point
        uint16_t plainApduLength = apdu.length() - 3 - 6 - 4; // secureAdsuLength - sizeof(tpci,apci,scf) - sizeof(seqNum) - sizeof(mac)
        PlainFrame plainFrame(plainApduLength);
        // Decrypt secure APDU
        if (decodeSecureApdu(apdu, plainFrame.apdu(), secCtrl, true))
        {
            // Process decrypted inner APDU
            beginIndication(apdu, true);
            ApplicationLayer::dataConnectedIndication(priority, tsap, plainFrame.apdu(), secCtrl);
            _indActive = false;
        }
        return;
    }

    beginIndication(apdu, false);
    ApplicationLayer::dataConnectedIndication(priority, tsap, apdu);
    _indActive = false;
}

void SecureApplicationLayer::dataConnectedConfirm(uint16_t tsap)
{
    // Just the confirmation issued by the transport layer in case of T_DATA_CONNECTED
    ApplicationLayer::dataConnectedConfirm(tsap);
}

/* to transport layer */

void SecureApplicationLayer::dataGroupRequest(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl& secCtrl)
{
    if (_addrTab == nullptr)
        return;

    println("dataGroupRequest");

    if (secCtrl.dataSecurity != DataSecurity::None)
    {
        apdu.frame().sourceAddress(_deviceObj.individualAddress());
        apdu.frame().destinationAddress(_addrTab->getGroupAddress(tsap));
        apdu.frame().addressType(GroupAddress);

        uint16_t secureApduLength = apdu.length() + 3 + 6 + 4; // 3(TPCI,APCI,SCF) + sizeof(seqNum) + apdu.length() + 4
        CemiFrame secureFrame(secureApduLength);
        // create secure APDU
        if (createSecureApdu(apdu, secureFrame.apdu(), secCtrl))
        {
            ApplicationLayer::dataGroupRequest(ack, hopType, priority, tsap, secureFrame.apdu(), secCtrl);
        }
        else
        {
            // no key, not Loaded, Tool Key asked for, or no SeqNr: confirmed negatively (03_03_07 5.5.3.3 p.168, 5.5.2 item 3 p.166)
            _groupSendFailed = true;
            ApplicationLayer::dataGroupConfirm(ack, hopType, priority, apdu.frame().destinationAddress(), apdu, secCtrl, false);
        }
        return;
    }

    ApplicationLayer::dataGroupRequest(ack, hopType, priority, tsap, apdu, secCtrl);
}

void SecureApplicationLayer::dataBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl)
{
    println("dataBroadcastRequest");

    if (secCtrl.dataSecurity != DataSecurity::None)
    {
        apdu.frame().sourceAddress(_deviceObj.individualAddress());
        apdu.frame().destinationAddress(0x0000);
        apdu.frame().addressType(GroupAddress);
        apdu.frame().systemBroadcast(Broadcast);

        uint16_t secureApduLength = apdu.length() + 3 + 6 + 4; // 3(TPCI,APCI,SCF) + sizeof(seqNum) + apdu.length() + 4
        CemiFrame secureFrame(secureApduLength);
        // create secure APDU
        if (createSecureApdu(apdu, secureFrame.apdu(), secCtrl))
        {
            ApplicationLayer::dataBroadcastRequest(ack, hopType, priority, secureFrame.apdu(), secCtrl);
        }
        else
            ApplicationLayer::dataBroadcastConfirm(ack, hopType, SystemPriority, apdu, secCtrl, false); // 5.5.7.3 1.1.2 p.177
        return;
    }

    ApplicationLayer::dataBroadcastRequest(ack, hopType, priority, apdu, secCtrl);
}

void SecureApplicationLayer::dataSystemBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl)
{
    println("dataSystemBroadcastRequest");

    if (secCtrl.dataSecurity != DataSecurity::None)
    {
        apdu.frame().sourceAddress(_deviceObj.individualAddress());
        apdu.frame().destinationAddress(0x0000);
        apdu.frame().addressType(GroupAddress);
        apdu.frame().systemBroadcast(SysBroadcast);

        uint16_t secureApduLength = apdu.length() + 3 + 6 + 4; // 3(TPCI,APCI,SCF) + sizeof(seqNum) + apdu.length() + 4
        CemiFrame secureFrame(secureApduLength);
        // create secure APDU
        if (createSecureApdu(apdu, secureFrame.apdu(), secCtrl))
        {
            ApplicationLayer::dataSystemBroadcastRequest(ack, hopType, SystemPriority, secureFrame.apdu(), secCtrl);
        }
        else
            ApplicationLayer::dataSystemBroadcastConfirm(hopType, SystemPriority, apdu, secCtrl, false); // 5.5.6.3 1.1.2 p.176
        return;
    }

    ApplicationLayer::dataSystemBroadcastRequest(ack, hopType, SystemPriority, apdu, secCtrl);
}

void SecureApplicationLayer::dataIndividualRequest(AckType ack, HopCountType hopType, Priority priority, uint16_t destination, APDU& apdu, const SecurityControl& secCtrl)
{
    println("dataIndividualRequest");

    if (secCtrl.dataSecurity != DataSecurity::None)
    {
        apdu.frame().sourceAddress(_deviceObj.individualAddress());
        apdu.frame().destinationAddress(destination);
        apdu.frame().addressType(IndividualAddress);

        uint16_t secureApduLength = apdu.length() + 3 + 6 + 4; // 3(TPCI,APCI,SCF) + sizeof(seqNum) + apdu.length() + 4
        CemiFrame secureFrame(secureApduLength);
        // create secure APDU; TransportLayer::dataIndividualRequest() hands it to the local cEMI client while one is served
        if (createSecureApdu(apdu, secureFrame.apdu(), secCtrl, localTransport()))
        {
            ApplicationLayer::dataIndividualRequest(ack, hopType, priority, destination, secureFrame.apdu(), secCtrl);
        }
        else
            ApplicationLayer::dataIndividualConfirm(ack, hopType, priority, destination, apdu, secCtrl, false); // 5.5.5.3 1.1.2.2 p.174
        return;
    }

    ApplicationLayer::dataIndividualRequest(ack, hopType, priority, destination, apdu, secCtrl);
}

void SecureApplicationLayer::dataConnectedRequest(uint16_t tsap, Priority priority, APDU& apdu, const SecurityControl &secCtrl)
{
    println("dataConnectedRequest");

    if (secCtrl.dataSecurity != DataSecurity::None)
    {
        apdu.frame().sourceAddress(_deviceObj.individualAddress());
        apdu.frame().destinationAddress(_transportLayer->getConnectionAddress());
        apdu.frame().addressType(IndividualAddress);

        uint16_t secureApduLength = apdu.length() + 3 + 6 + 4; // 3(TPCI,APCI,SCF) + sizeof(seqNum) + apdu.length() + 4
        CemiFrame secureFrame(secureApduLength);
        // create secure APDU; T_Data_Connected: TPCI 40h | SeqNo in the frame and in B0
        if (createSecureApdu(apdu, secureFrame.apdu(), secCtrl, false, true))
        {
            ApplicationLayer::dataConnectedRequest(tsap, priority, secureFrame.apdu(), secCtrl);
        }
        else // the connected confirm carries no status: confirmed negatively as an individual service
            ApplicationLayer::dataIndividualConfirm(AckDontCare, NetworkLayerParameter, priority, tsap, apdu, secCtrl, false); // 5.5.5.3 1.1.2.2 p.174
        return;
    }

    // apdu must be valid until it was confirmed
    ApplicationLayer::dataConnectedRequest(tsap, priority, apdu, secCtrl);
}

void SecureApplicationLayer::encryptAesCbc(uint8_t* buffer, uint16_t bufLen, const uint8_t* iv, const uint8_t* key)
{
    // Use zeroes as IV for first round
    uint8_t zeroIv[16] = {0x00};

    struct AES_ctx ctx;
    AES_init_ctx_iv(&ctx, key, zeroIv);

    // Now encrypt first block B0.
    AES_CBC_encrypt_buffer(&ctx, (uint8_t*) iv, 16);

    // Encrypt remaining buffer
    AES_CBC_encrypt_buffer(&ctx, buffer, bufLen);
    wipeAesCtx(&ctx);
}

void SecureApplicationLayer::xcryptAesCtr(uint8_t* buffer, uint16_t bufLen, const uint8_t* iv, const uint8_t* key)
{
    struct AES_ctx ctx;

    AES_init_ctx_iv(&ctx, key, iv);

    AES_CTR_xcrypt_buffer(&ctx, buffer, bufLen);
    wipeAesCtx(&ctx);
}

// A-only MAC field on the bus: MSB32(Yn) xor MSB32(S0) (Figure 103 p.147, Annex A step 8 p.182, p.184);
// with KNX_SECURE_AONLY_MAC_PLAIN MSB32(Yn) alone (5.1.3.4.2 step 5 p.148 read alone)
uint32_t SecureApplicationLayer::authOnlyWireMac(uint32_t mac, const uint8_t* ctr0, const uint8_t* key)
{
#ifdef KNX_SECURE_AONLY_MAC_PLAIN
    (void)ctr0;
    (void)key;
    return mac;
#else
    uint8_t buf[4];
    pushInt(mac, buf);
    xcryptAesCtr(buf, sizeof(buf), ctr0, key); // first keystream block of Ctr0 = S0
    uint32_t wire = 0;
    popInt(wire, buf);
    return wire;
#endif
}

uint32_t SecureApplicationLayer::calcAuthOnlyMac(uint8_t scf, uint8_t* apdu, uint8_t apduLength, const uint8_t* key, uint8_t* iv)
{
    // 03_03_07 5.1.3.4.2 p.148: A = SCF | 000000b | plain APDU, P empty (q = 0 in B0); returns MSB32(Yn)
    uint16_t associatedDataLength = 1 + apduLength;
    uint16_t bufLen = 2 + associatedDataLength; // 2 bytes for the length field a
    // AES-128 operates on blocks of 16 bytes, add padding
    uint16_t bufLenPadded = (bufLen + 15) / 16 * 16;
    uint8_t buffer[bufLenPadded];
    // Make sure to have zeroes everywhere, because of the padding
    memset(buffer, 0x00, bufLenPadded);

    uint8_t* pBuf = buffer;

    pBuf = pushWord(associatedDataLength, pBuf);
    pBuf = pushByte(scf, pBuf);
    pBuf = pushByteArray(apdu, apduLength, pBuf);

    encryptAesCbc(buffer, bufLenPadded, iv, key);

    uint32_t mac;
    popInt(mac, &buffer[bufLenPadded - 16]); // Yn is the last block

    return mac;
}

uint32_t SecureApplicationLayer::calcConfAuthMac(uint8_t* associatedData, uint16_t associatedDataLength,
                            uint8_t* apdu, uint8_t apduLength,
                            const uint8_t* key, uint8_t* iv)
{
    uint16_t bufLen = 2 + associatedDataLength + apduLength; // 2 bytes for the length field (uint16_t)
    // AES-128 operates on blocks of 16 bytes, add padding
    uint16_t bufLenPadded = (bufLen + 15) / 16 * 16;
    uint8_t buffer[bufLenPadded];
    // Make sure to have zeroes everywhere, because of the padding
    memset(buffer, 0x00, bufLenPadded);

    uint8_t* pBuf = buffer;

    pBuf = pushWord(associatedDataLength, pBuf);
    pBuf = pushByteArray(associatedData, associatedDataLength, pBuf);
    pBuf = pushByteArray(apdu, apduLength, pBuf);

    encryptAesCbc(buffer, bufLenPadded, iv, key);

    uint32_t mac;
    popInt(mac, &buffer[bufLenPadded - 16]); // bufLenPadded has a guaranteed minimum size of 16 bytes

    return mac;
}

void SecureApplicationLayer::block0(uint8_t* buffer, uint8_t* seqNum, uint16_t indSrcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, uint8_t extFrameFormat, uint8_t tpci, uint8_t apci, uint8_t payloadLength)
{
    uint8_t* pBuf = buffer;
    pBuf = pushByteArray(seqNum, 6, pBuf);
    pBuf = pushWord(indSrcAddr, pBuf);
    pBuf = pushWord(dstAddr, pBuf);
    pBuf = pushByte(0x00, pBuf); // FT: frametype
    pBuf = pushByte( (dstAddrIsGroupAddr ? 0x80 : 0x00) | (extFrameFormat & 0xf), pBuf); // AT: address type
    pBuf = pushByte(tpci, pBuf); // TPCI
    pBuf = pushByte(apci, pBuf); // APCI // draft spec shows something different!
    pBuf = pushByte(0x00, pBuf); // Reserved: fixed 0x00 (really?)
    pBuf = pushByte(payloadLength, pBuf); // Payload length
}

void SecureApplicationLayer::blockCtr0(uint8_t* buffer, uint8_t* seqNum, uint16_t indSrcAddr, uint16_t dstAddr)
{
    uint8_t* pBuf = buffer;
    pBuf = pushByteArray(seqNum, 6, pBuf);
    pBuf = pushWord(indSrcAddr, pBuf);
    pBuf = pushWord(dstAddr, pBuf);
    pBuf = pushInt(0x00000000, pBuf);
    pBuf = pushByte(0x01, pBuf);
}

uint16_t SecureApplicationLayer::groupAddressIndex(uint16_t groupAddr)
{
    // Just for safety reasons, we should never get here, because the dataGroupIndication will return already return early without doing anything
    if (_addrTab == nullptr)
        return 0;
    return _addrTab->getTsap(groupAddr);
}

const uint8_t* SecureApplicationLayer::securityKey(uint16_t addr, bool isGroupAddress)
{
#ifdef KNX_SECURITY_PROXY
    if (_proxyKey != nullptr)
        return isGroupAddress ? _proxyKey : nullptr; // zone 0000h included (AN192 2.3.2.2.4 p.48)
#endif
    if (isGroupAddress)
    {
        uint16_t gaIndex = groupAddressIndex(addr);
        if (gaIndex > 0)
            return _secIfObj.groupKey(gaIndex);
    }
    else
    {
        uint16_t iaIndex = _secIfObj.indAddressIndex(addr);
        if (iaIndex > 0)
            return _secIfObj.p2pKey(iaIndex);
    }

    return nullptr;
}

// one Sequence Number Sending for all secure communication, tool access included (03_03_07 5.3.1 p.154)
uint64_t SecureApplicationLayer::nextSequenceNumber(bool toolAccess)
{
    (void)toolAccess;
    return _secIfObj.sequenceNumberSending();
}

void SecureApplicationLayer::updateSequenceNumber(bool toolAccess, uint64_t seqNum)
{
    (void)toolAccess;
    _secIfObj.sequenceNumberSending(seqNum);
}

uint64_t SecureApplicationLayer::lastValidSequenceNumber(bool toolAccess, uint16_t srcAddr)
{
    if (toolAccess)
        return _secIfObj.lastValidToolSequenceNumber(); // one tool (03_05_01 6.2 p.325)
    return _secIfObj.getLastValidSequenceNumber(srcAddr);
}

void SecureApplicationLayer::updateLastValidSequence(bool toolAccess, uint16_t remoteAddr, uint64_t seqNo)
{
    // Only ever upwards: a lower value would reopen the replay window (03_03_07 5.3.1 p.156, 5.3.2 p.161/163).
    if (seqNo <= lastValidSequenceNumber(toolAccess, remoteAddr))
        return;

    if (toolAccess)
        _secIfObj.lastValidToolSequenceNumber(seqNo);
    else
    {
        _secIfObj.setLastValidSequenceNumber(remoteAddr, seqNo);
    }
}

void SecureApplicationLayer::sendSyncRequest(uint16_t dstAddr, bool dstAddrIsGroupAddr, const SecurityControl &secCtrl, bool systemBcast)
{
    if (secCtrl.dataSecurity != DataSecurity::AuthConf)
    {
        println("sync.req is always sent with auth+conf!");
        return;
    }

    _syncReqBroadcastOutgoing = (dstAddr == 0x0000) && dstAddrIsGroupAddr;

    // Challenge from the DRBG (5.3.2 p.159); without a random number the request is not sent
    uint64_t challenge;
    if (!getRandomNumber(challenge))
    {
        println("SyncRequest: no random number");
        return;
    }

    uint8_t asdu[6];
    sixBytesFromUInt64(challenge, &asdu[0]);

    CemiFrame request(2 + 6 + sizeof(asdu) + 4); // 2 bytes (APCI, SCF) + 6 bytes (SeqNum) + 6 bytes (challenge) + 4 bytes (MAC)
                                                      // Note: additional TPCI byte is already handled internally!

    uint8_t tpci = 0;
    if (!_syncReqBroadcastOutgoing)
    {
        if (isConnected())
        {
            tpci |= 0x40 | _transportLayer->getTpciSeqNum(); // get next TPCI sequence number for MAC calculation from TL (T_DATA_CONNECTED)
        }
    }
    print("sendSyncRequest: TPCI: ");
    println(tpci, HEX);

    if(secure(request.data() + APDU_LPDU_DIFF, kSecureSyncRequest, _deviceObj.individualAddress(), dstAddr, dstAddrIsGroupAddr, tpci, asdu, sizeof(asdu), secCtrl, systemBcast))
    {
        println("SyncRequest: ");
        request.apdu().printPDU();

        if (_syncReqBroadcastOutgoing)
        {
            _transportLayer->dataBroadcastRequest(AckType::AckDontCare, HopCountType::NetworkLayerParameter, Priority::SystemPriority, request.apdu());
        }
        else
        {
            // either send on T_DATA_INDIVIDUAL or T_DATA_CONNECTED
            if (isConnected())
            {
                _transportLayer->dataConnectedRequest(getConnectedTsasp(), SystemPriority, request.apdu());
            }
            else
            {
                // Send encrypted SyncResponse message using T_DATA_INDIVIDUAL
                _transportLayer->dataIndividualRequest(AckType::AckDontCare, NetworkLayerParameter, SystemPriority, dstAddr, request.apdu());
            }
        }

        Addr toAddr = _syncReqBroadcastOutgoing ? (Addr)GrpAddr(0) : (Addr)IndAddr(dstAddr);
        _pendingOutgoingSyncRequests.insertOrAssign(toAddr, challenge);
    }
    else
    {
        println("SyncRequest: failure during encryption");
    }
}

void SecureApplicationLayer::sendSyncResponse(uint16_t dstAddr, bool dstAddrIsGroupAddr, const SecurityControl &secCtrl, uint64_t remoteNextSeqNum, bool systemBcast, bool connected, Priority priority)
{
    if (secCtrl.dataSecurity != DataSecurity::AuthConf)
    {
        println("sync.res is always sent with auth+conf!");
        return;
    }

    uint64_t ourNextSeqNum = nextSequenceNumber(secCtrl.toolAccess);
    if (ourNextSeqNum >= 0xFFFFFFFFFFFFull)
        return; // FFFFFFFFFFFFh: no further secure frame (5.3.1 p.155)

    uint8_t asdu[12];
    sixBytesFromUInt64(ourNextSeqNum, &asdu[0]);
    sixBytesFromUInt64(remoteNextSeqNum < 0xFFFFFFFFFFFFull ? remoteNextSeqNum : 0xFFFFFFFFFFFFull, &asdu[6]); // last valid + 1 may pass 48 bits

    CemiFrame response(2 + 6 + sizeof(asdu) + 4); // 2 bytes (APCI, SCF) + 6 bytes (SeqNum) + 12 bytes + 4 bytes (MAC)
                                                      // Note: additional TPCI byte is already handled internally!

    // A sync.req over the local cEMI Transport Layer is answered there: SA, DA and TL sequence number 0 (03_03_07 5.1.3.2 p.146)
    const bool local = !dstAddrIsGroupAddr && localTransport();
    // T_Data_Connected only when the sync.req came over the connection; else TPCI 0 (Figure 101 p.146)
    uint8_t tpci = connected ? 0x40 | _transportLayer->getTpciSeqNum() : 0;
    print("sendSyncResponse: TPCI: ");
    println(tpci, HEX);

    if(secure(response.data() + APDU_LPDU_DIFF, kSecureSyncResponse, local ? 0 : _deviceObj.individualAddress(), dstAddr, dstAddrIsGroupAddr, tpci, asdu, sizeof(asdu), secCtrl, systemBcast))
    {
        _lastSyncRes = millis();
        _syncResSent = true;

        println("SyncResponse: ");
        response.apdu().printPDU();

        if (_syncReqBroadcastIncoming)
        {
            // same comm_mode as the sync.req (5.3.2 p.161)
            if (systemBcast)
                _transportLayer->dataSystemBroadcastRequest(AckType::AckDontCare, HopCountType::NetworkLayerParameter, priority, response.apdu());
            else
                _transportLayer->dataBroadcastRequest(AckType::AckDontCare, HopCountType::NetworkLayerParameter, priority, response.apdu());
        }
        else
        {
            // T_DATA_CONNECTED to the requester on its connection, else T_DATA_INDIVIDUAL to the requester
            if (connected)
            {
                _transportLayer->dataConnectedRequest(getConnectedTsasp(), priority, response.apdu());
            }
            else
            {
                // Send encrypted SyncResponse message using T_DATA_INDIVIDUAL
                _transportLayer->dataIndividualRequest(AckType::AckDontCare, NetworkLayerParameter, priority, dstAddr, response.apdu());
            }
        }
    }
    else
    {
        println("SyncResponse: failure during encryption");
    }
}

void SecureApplicationLayer::receivedSyncRequest(uint16_t srcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, const SecurityControl &secCtrl, uint8_t* seqNum, uint64_t challenge, bool systemBcast, bool connected, Priority priority)
{
    println("Received SyncRequest:");

    uint64_t nextRemoteSeqNum = sixBytesToUInt64(seqNum);
    uint64_t nextSeqNum = 1 + lastValidSequenceNumber(secCtrl.toolAccess, srcAddr);

    if (nextRemoteSeqNum > nextSeqNum)
    {
        updateLastValidSequence(secCtrl.toolAccess, srcAddr, nextRemoteSeqNum - 1);
        nextSeqNum = nextRemoteSeqNum;
    }

    _syncReqBroadcastIncoming = (dstAddr == 0x0000) && dstAddrIsGroupAddr;

    // Challenge for the sync.res sent right below; the map holds one entry, one left behind must not block this one
    _pendingIncomingSyncRequests.clear();
    _pendingIncomingSyncRequests.insertOrAssign(_syncReqBroadcastIncoming ? (Addr) GrpAddr(0) : (Addr) IndAddr(srcAddr), challenge);

    uint16_t toAddr = _syncReqBroadcastIncoming ? dstAddr : srcAddr;
    bool toIsGroupAddress = _syncReqBroadcastIncoming;
    sendSyncResponse(toAddr, toIsGroupAddress, secCtrl, nextSeqNum, systemBcast, connected, priority); // the priority of the sync.req (TSSJ 3.3.x; 03_03_07 5.3.2 p.162)
}

void SecureApplicationLayer::receivedSyncResponse(uint16_t remote, const SecurityControl &secCtrl, uint8_t* plainApdu)
{
    println("Received SyncResponse:");

    if (_syncReqBroadcastOutgoing)
    {
        if (_pendingOutgoingSyncRequests.get(GrpAddr(0)) == nullptr)
        {
            println("Cannot handle sync.res without pending sync.req! (broadcast/systembroadcast)");
            return;
        }
    }
    else
    {
        if (_pendingOutgoingSyncRequests.get(IndAddr(remote)) == nullptr)
        {
            println("Cannot handle sync.res without pending sync.req!");
            return;
        }
    }

    // Bytes 0-5 in the "APDU" buffer contain the remote sequence number
    // Bytes 6-11 in the "APDU" buffer contain the local sequence number
    uint64_t remoteSeq = sixBytesToUInt64(plainApdu + 0);
    uint64_t localSeq = sixBytesToUInt64(plainApdu + 6);

    uint64_t last = lastValidSequenceNumber(secCtrl.toolAccess, remote);
    if (remoteSeq - 1 > last)
    {
        //logger.debug("sync.res update {} last valid {} seq -> {}", remote, toolAccess ? "tool access" : "p2p", remoteSeq -1);
        updateLastValidSequence(secCtrl.toolAccess, remote, remoteSeq - 1);
    }

    uint64_t next = nextSequenceNumber(secCtrl.toolAccess);
    if (localSeq > next) {
        //logger.debug("sync.res update local next {} seq -> {}", toolAccess ? "tool access" : "p2p", localSeq);
        updateSequenceNumber(secCtrl.toolAccess, localSeq);
    }

    Addr remoteAddr = _syncReqBroadcastOutgoing ? (Addr)GrpAddr(0) : (Addr)IndAddr(remote);
    _pendingOutgoingSyncRequests.erase(remoteAddr);
}

bool SecureApplicationLayer::decrypt(uint8_t* plainApdu, uint16_t plainApduLength, uint16_t srcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, uint8_t tpci, uint8_t* secureAsdu, SecurityControl& secCtrl, bool systemBcast, bool fromBus, Priority priority)
{
    // Own IA as source from the bus: an address duplicate or a copy of an own frame (03_05_01 4.2.14.6 p.35), ignored
    if (fromBus && srcAddr == _deviceObj.individualAddress())
        return false;

    const uint8_t* pBuf;
    uint8_t scf;

    pBuf = popByte(scf, secureAsdu);

    bool toolAccess = ((scf & 0x80) == 0x80);
    bool systemBroadcast = ((scf & 0x08) == 0x08);
    uint8_t sai = (scf >> 4) & 0x07; // sai can only be 0x0 (CCM auth only) or 0x1 (CCM with auth+conf), other values are reserved
    bool authOnly = ( sai == 0);
    uint8_t service = (scf & 0x07); // only 0x0 (S-A_Data-PDU), 0x2 (S-A_Sync_Req-PDU) or 0x3 (S-A_Sync_Rsp-PDU) are valid values

    if (systemBroadcast != systemBcast)
    {
        println("SBC flag in SCF does not match actual communication mode!");
    }

    // Secured system broadcast without the Tool Access flag, S-A_Data and S-A_Sync: only the Tool Key secures it (03_03_07 5.5.6.1 p.175);
    // ignored, not logged (5.5.6.2 item 1.1 and footnote 37 p.175); with the SBC flag cleared ignored totally (5.2.1.3 p.154)
    if (fromBus && systemBcast && !(toolAccess && systemBroadcast))
        return false;

    secCtrl.toolAccess = toolAccess;
    secCtrl.dataSecurity = authOnly ? DataSecurity::Auth : DataSecurity::AuthConf;

    bool syncReq = service == kSecureSyncRequest;
    bool syncRes = service == kSecureSyncResponse;

    // Plain part: serial number and challenge (sync.req) or the two SeqNr (sync.res) = 12 octets; S-A_Data >= 2.
    if ((syncReq || syncRes) ? (plainApduLength != 12) : (plainApduLength < 2))
        return false;

    // Only the SCF combinations of Figure 106 p.152; others are ignored, nothing counted (5.1.3.5.2 step 1 p.150)
    if (sai > 1 || (service != kSecureDataPdu && !syncReq && !syncRes) || ((syncReq || syncRes) && authOnly))
        return false;

#ifdef KNX_SECURITY_PROXY
    // a Security Proxy call has a group or zone TSAP, zone address 0000h included (5.5.4.2 p.169, AN192 2.3.2.2.4 p.48)
    const bool groupTsap = dstAddrIsGroupAddr && (dstAddr != 0 || _proxyKey != nullptr);
#else
    const bool groupTsap = dstAddrIsGroupAddr && dstAddr != 0;
#endif
    // S-A_Sync on T_Data_Group is ignored (5.5.2 item 4 p.166); broadcast (GA 0) stays allowed.
    if ((syncReq || syncRes) && groupTsap)
        return false;

    // Tool Access flag on a group address: thrown away; with the address in the Group Key Table an attack, Error Type 04h
    // (5.5.3.2 items 1.1.1 and 1.2 p.167, on a zone TSAP 5.5.4.2 item 1.1.1 p.169)
    if (toolAccess && groupTsap)
    {
        if (fromBus && securityKey(dstAddr, true) != nullptr)
            _secIfObj.securityFailure(SecurityInterfaceObject::AccessFailure, srcAddr, sixBytesToUInt64((uint8_t*)pBuf));
        return false;
    }

    // S-A_Data with Tool Access in (system) broadcast is secured for one target device: the others do not log it (footnote
    // 37 p.175), so its SeqNr is checked once the MAC verified under the own Tool Key; an S-A_Sync names its target by serial
    const bool toolBroadcast = fromBus && toolAccess && dstAddrIsGroupAddr && service == kSecureDataPdu;

    // From the bus without the Tool Access flag the sender must be in the Security IA Table (5.2.1.1 step 1 p.151)
    if (fromBus && !toolAccess && _secIfObj.indAddressIndex(srcAddr) == 0)
        return false;

    //const uint8_t* key = dstAddrIsGroupAddr ? securityKey(dstAddr, dstAddrIsGroupAddr) : toolAccess ? toolKey() : securityKey(srcAddr, false);
    // P2P key of the partner: the sender of a received frame, the destination of the confirmation of an own frame
    const uint8_t* key = groupTsap ? securityKey(dstAddr, dstAddrIsGroupAddr) : toolAccess ? _secIfObj.toolKey() : securityKey(fromBus ? srcAddr : dstAddr, false);
    if (key == nullptr)
    {
        print("Error: No key found. toolAccess: ");
        println(toolAccess ? "true" : "false");
        return false;
    }

    // Roles of the P2P link, point-to-point and broadcast (03_03_07 5.5.5.2 1.2.1.1 p.172, 5.5.7.2 1.1.1.1 p.176);
    // the AIL reads them only when decrypt() returns true (03_05_01 6.3.6.2 p.332)
    if (fromBus && !toolAccess && !groupTsap)
        secCtrl.roles = _secIfObj.p2pRoles(_secIfObj.indAddressIndex(srcAddr));

    // Without the stored counters a frame taken before a power loss could be taken again (03_03_07 5.3.1 p.156)
    if (!_secIfObj.countersReady())
        return false;

    uint8_t seqNum[6];
    pBuf = popByteArray(seqNum, 6, pBuf);
    uint64_t receivedSeqNumber = sixBytesToUInt64(seqNum);

    // equal: a repetition, ignored and not counted; lower: counted as SeqNr error (5.3.1 p.156)
    auto refusedSeqNr = [&]() -> bool {
        const uint64_t lastValid = lastValidSequenceNumber(toolAccess, srcAddr);
        if (receivedSeqNumber <= lastValid)
        {
            print("security failure: received seqNum: ");
            print(receivedSeqNumber, HEX);
            print(" <= last valid seqNum: ");
            print(lastValid, HEX);
            if (receivedSeqNumber < lastValid)
                _secIfObj.securityFailure(SecurityInterfaceObject::SeqNrFailure, srcAddr, receivedSeqNumber);
            return true;
        }
        return false;
    };

    // Provide array for KNX serial number if it is a SyncRequest
    // DataService and SyncResponse do not use this variable.
    uint8_t knxSerialNumber[6];

    uint16_t remainingPlainApduLength = plainApduLength;

    if (service == kSecureDataPdu)
    {
        if (fromBus && !toolBroadcast && refusedSeqNr())
            return false;
    }
    else if(syncReq)
    {
        pBuf = popByteArray(knxSerialNumber, 6, pBuf);
        remainingPlainApduLength -= 6;

        // ignore sync.reqs not addressed to us (03_03_07 5.3.2 step 2 p.160)
        uint8_t emptySerialNumber[6] = {0};
        bool serialIsEmpty = memcmp(knxSerialNumber, emptySerialNumber, 6) == 0;
        bool serialIsOurs = memcmp(knxSerialNumber, _deviceObj.propertyData(PID_SERIAL_NUMBER), 6) == 0;
        // On TP1 there is no SBC bit in the frame, so a system broadcast arrives as broadcast.
        bool receivedOnBroadcast = systemBcast || (dstAddrIsGroupAddr && dstAddr == 0);

        // (system) broadcast: the serial number must be set (and therefore must be ours)
        if (receivedOnBroadcast && serialIsEmpty)
            return false;

        // only process further if the serial number is ours or 0 (point-to-point)
        if (!serialIsOurs && !serialIsEmpty)
            return false;

        // Deviates from 5.3.2 step 1 p.160 (all modes): point to point is exempt, as ETS sends a second sync.req within 1 s
        // and waits for its answer; the 1 s rule stays for (system) broadcast
        if (receivedOnBroadcast && _syncResSent && (millis() - _lastSyncRes) < 1000)
        {
            return false;
        }
    }
    else if (syncRes)
    {
        // fetch challenge depending on srcAddr to handle multiple requests
        uint64_t *challenge = _pendingOutgoingSyncRequests.get(IndAddr(srcAddr));
        if (challenge == nullptr)
        {
            println("Cannot find matching challenge for source address!");
            return false;
        }

        uint8_t _challengeSixBytes[6];
        sixBytesFromUInt64(*challenge, _challengeSixBytes);
        // in a sync.res, seq actually contains our challenge from sync.req xored with a random value
        // extract the random value and store it in seqNum to use it for block0 and ctr0
        for (uint8_t i = 0; i < sizeof(seqNum); i++)
        {
            seqNum[i] ^= _challengeSixBytes[i];
        }
    }

    pBuf = popByteArray(plainApdu, remainingPlainApduLength, pBuf);

#ifdef KNX_SECURITY_PROXY
    const uint8_t extendedFrameFormat = _proxyEff; // EFF of a frame the Security Proxy translates, else 0 (03_03_07 Figure 100 p.146)
#else
    // No LTE-HEE for now
    // Data Secure always uses extended frame format with APDU length > 15 octets (long messages), no standard frames
    uint8_t extendedFrameFormat = 0;
#endif
    // Clear IV buffer
    uint8_t iv[16] = {0x00};
    // Create first block B0 for AES CBC MAC calculation, used as IV later
  /*
    printHex("seq: ", seqNum, 6);
    printHex("src: ", (uint8_t*) &srcAddr, 2);
    printHex("dst: ", (uint8_t*) &dstAddr, 2);
    print("dstAddrisGroup: ");println(dstAddrIsGroupAddr ? "true" : "false");
*/
    // q = length of P: the plain APDU for A+C, 0 for A-only where the APDU is part of A (5.1.3.4.2 p.148, A.3 p.181)
    block0(iv, seqNum, srcAddr, dstAddr, dstAddrIsGroupAddr, extendedFrameFormat, tpci | (SecureService >> 8), SecureService & 0x00FF, authOnly ? 0 : remainingPlainApduLength);

    // Clear block counter0 buffer
    uint8_t ctr0[16] = {0x00};
    // Create first block for block counter 0
    blockCtr0(ctr0, seqNum, srcAddr, dstAddr);

    uint32_t mac;
    pBuf = popInt(mac, pBuf);

    if (authOnly)
    {
        // APDU is already plain, no decryption needed

        // Only check the MAC
        uint32_t calculatedMac = authOnlyWireMac(calcAuthOnlyMac(scf, plainApdu, remainingPlainApduLength, key, iv), ctr0, key);
        if (calculatedMac != mac)
        {
            // security failure
            print("security failure(auth): calculated MAC: ");
            print(calculatedMac, HEX);
            print(" != received MAC: ");
            print(mac, HEX);
            println("\n");

            if (fromBus && !toolBroadcast)
                _secIfObj.securityFailure(SecurityInterfaceObject::CryptoFailure, srcAddr, receivedSeqNumber); // 5.4 p.164
            return false;
        }

        // plainApdu already holds the octets after the SeqNr (popByteArray above); nothing to copy.
    }
    else
    {
        // APDU is encrypted and needs decryption

        uint16_t bufLen = 4 + remainingPlainApduLength;
        // AES-128 operates on blocks of 16 bytes, add padding
        uint16_t bufLenPadded = (bufLen + 15) / 16 * 16;
        uint8_t buffer[bufLenPadded];
        //uint8_t buffer[bufLen];
        // Make sure to have zeroes everywhere, because of the padding
        memset(buffer, 0x00, bufLenPadded);

        pushInt(mac, &buffer[0]);
        pushByteArray(plainApdu, remainingPlainApduLength, &buffer[4]); // apdu is still encrypted

        xcryptAesCtr(buffer, bufLenPadded, ctr0, key);
        //xcryptAesCtr(buffer, bufLen, ctr0, key);

        uint32_t decryptedMac;
        popInt(decryptedMac, &buffer[0]);
        popByteArray(plainApdu, remainingPlainApduLength, &buffer[4]); // apdu is now decrypted (overwritten)
        // the plain APDU, keys included, stays in the caller's buffer only; volatile stores the compiler keeps
        for (volatile uint8_t* p = buffer; p < buffer + bufLenPadded; p++)
            *p = 0;

        // Do calculations for Auth+Conf
        uint8_t associatedData[syncReq ? 7 : 1];
        associatedData[0] = scf;
        if (syncReq)
        {
            memcpy(&associatedData[1], knxSerialNumber, 6);
        }
/*
        printHex("APDU--------->", plainApdu, remainingPlainApduLength);
        printHex("Key---------->", key, 16);
        printHex("ASSOC-------->", associatedData, sizeof(associatedData));
*/
        uint32_t calculatedMac = calcConfAuthMac(associatedData, sizeof(associatedData), plainApdu, remainingPlainApduLength, key, iv);
        if (calculatedMac != decryptedMac)
        {
            // security failure
            print("security failure(conf+auth): calculated MAC: ");
            print(calculatedMac, HEX);
            print(" != decrypted MAC: ");
            print(decryptedMac, HEX);
            println("\n");

            if (fromBus && !toolBroadcast)
                _secIfObj.securityFailure(SecurityInterfaceObject::CryptoFailure, srcAddr, receivedSeqNumber); // 5.4 p.164
            return false;
        }

        // prevent a sync.req sent by us to trigger sync notification, this happens if we provide our own tool key
        // for decryption above
        if (syncReq && (srcAddr == _deviceObj.individualAddress()))
            return false;

        if (syncReq)
        {
            uint64_t challenge = sixBytesToUInt64(&plainApdu[0]);
            // The sync.res takes the comm_mode of the sync.req (5.3.2 p.161): SBC from the SCF or from the frame
            receivedSyncRequest(srcAddr, dstAddr, dstAddrIsGroupAddr, secCtrl, seqNum, challenge, systemBcast || systemBroadcast, (tpci & 0x40) != 0, priority);
            return false;
        }
        else if (syncRes)
        {
            receivedSyncResponse(srcAddr, secCtrl, plainApdu);
            return false;
        }
    }

    // S-A_Data: after the security checks passed, the SeqNr becomes the Last Valid SeqNr of the sender (5.3.1 p.156);
    // the confirmation of an own frame changes nothing, createSecureApdu() already advanced Sequence Number Sending
    if (fromBus)
    {
        if (toolBroadcast && refusedSeqNr())
            return false;
        updateLastValidSequence(toolAccess, srcAddr, receivedSeqNumber);
    }

    // 03_03_07 5.2.1.4 p.154: in a verified S-A_Data the SeqNr is followed by 000000b (Figure 99 p.145); otherwise the frame
    // does not reach the P-AL, its SeqNr stays taken as above and nothing goes into the Security Failures Log
    if ((plainApdu[0] & 0xFC) != 0)
        return false;

    return true;
}

bool SecureApplicationLayer::decodeSecureApdu(APDU& secureApdu, APDU& plainApdu, SecurityControl& secCtrl, bool fromBus)
{
    // Runtime entropy: the arrival time of secure frames (03_08_09 2.2.4.1 p.36)
    if (fromBus)
        KnxRandom::frameEvent(millis());

    // Decode secure APDU

    println("decodeSecureApdu: Secure APDU: ");
    secureApdu.printPDU();

    uint16_t srcAddress = secureApdu.frame().sourceAddress();
    uint16_t dstAddress = secureApdu.frame().destinationAddress();
    bool isDstAddrGroupAddr = secureApdu.frame().addressType() == GroupAddress;
    // systemBroadcast() returns the ctrl1 flag itself, and the flag is 0 on a system broadcast
    // (SysBroadcast = 0, Broadcast = 0x10), so the value has to be compared, not converted to bool.
    // A system broadcast has SB 0 and destination GA 0 (03_02_06 4.1.3 p.8; SB bit 03_06_03 4.1.5.3.2 p.76). An individual frame may carry 0 there:
    // a frame of the local cEMI Transport Layer (reserved octets), a received KNX IP frame; a tunnelled L_Data.req on TP1 or IP has the
    // flag set to broadcast (DataLinkLayer::dataRequestFromTunnel).
    bool isSystemBroadcast = isDstAddrGroupAddr && dstAddress == 0 && secureApdu.frame().systemBroadcast() == SysBroadcast;
    uint8_t tpci = secureApdu.frame().data()[TPDU_LPDU_DIFF]; // FIXME: when cEMI class is refactored, there might be additional info fields in cEMI [fixed TPDU_LPDU_DIFF]
    // Over a local TL connection SA, DA and the TL sequence number are 0 in B0 and Ctrj (03_03_07 5.1.3.2 p.146)
    if (fromBus && localTransport())
    {
        srcAddress = 0;
        dstAddress = 0;
        isDstAddrGroupAddr = false;
        isSystemBroadcast = false;
        tpci = 0;
    }
    print("decodeSecureApdu: TPCI: ");
    println(tpci, HEX);
    // Note:
    // The TPCI is also included in the MAC calculation to provide authenticity for this field.
    // However, a secure APDU (with a MAC) is only included in transport layer PDUs T_DATA_GROUP, T_DATA_TAG_GROUP, T_DATA_INDIVIDUAL, T_DATA_CONNECTED
    // and not in T_CONNECT, T_DISCONNECT, T_ACK, T_NACK.
    // This means the DATA/CONTROL flag is always 0(=DATA). The flag "NUMBERED" differentiates between T_DATA_INDIVIDUAL and T_DATA_CONNECTED.
    // The seqNumber is only used in T_DATA_CONNECTED and 0 in case of T_DATA_GROUP and T_DATA_GROUP (leaving out T_DATA_TAG_GROUP).
    // Summary: effectively only the "NUMBERED" flag (bit6) and the SeqNumber (bit5-2) are used from transport layer.
    //          In T_DATA_* services the bits1-0 of TPCI octet are used as bits9-8 for APCI type which is fixed to 0x03. SecureService APCI is 0x03F1.

    // FIXME: when cEMI class is refactored, there might be additional info fields in cEMI (fixed APDU_LPDU_DIFF)
    // We are starting from TPCI octet (including): plainApdu.frame().data()+APDU_LPDU_DIFF
    if (decrypt(plainApdu.frame().data()+APDU_LPDU_DIFF, plainApdu.length()+1, srcAddress, dstAddress, isDstAddrGroupAddr, tpci, secureApdu.data()+1, secCtrl, isSystemBroadcast, fromBus,
                secureApdu.frame().priority()))
    {
        // The plain APDU is not logged: it can carry keys (tool key, key tables written by the tool).
        println("decodeSecureApdu: decrypted");
        return true;
    }

    return false;
}

bool SecureApplicationLayer::secure(uint8_t* buffer, uint16_t service, uint16_t srcAddr, uint16_t dstAddr, bool dstAddrIsGroupAddr, uint8_t tpci,
                                    uint8_t* apdu, uint16_t apduLength, const SecurityControl& secCtrl, bool systemBcast)
{
    bool toolAccess = secCtrl.toolAccess;
    bool confidentiality = secCtrl.dataSecurity == DataSecurity::AuthConf;

    // Tool Access combines with SAI 000b and 001b (Figure 106 p.152); an A-only tool request is answered A-only
    if (toolAccess)
    {
        if (dstAddrIsGroupAddr && dstAddr != 0)
        {
            println("Error: tool access requires individual address");
            return false;
        }
    }

    const uint8_t* key = toolAccess ? _secIfObj.toolKey() : securityKey(dstAddr, dstAddrIsGroupAddr);
    if (key == nullptr)
    {
        print("Error: No key found. toolAccess: ");
        println(toolAccess ? "true" : "false");
        return false;
    }

    bool syncReq = service == kSecureSyncRequest;
    bool syncRes = service == kSecureSyncResponse;

    tpci |= SecureService >> 8; // OR'ing upper two APCI bits
    uint8_t apci = SecureService & 0x00FF;
    uint8_t* pBuf = buffer;
    pBuf = pushByte(tpci, pBuf);                      // TPCI
    pBuf = pushByte(apci, pBuf);                      // APCI

    uint8_t scf;
    scf = service;
    scf |= toolAccess ? 0x80 : 0;
    scf |= confidentiality ? 0x10 : 0;
    scf |= systemBcast ? 0x8 : 0;

    pBuf = pushByte(scf, pBuf);                       // SCF

    uint64_t seqSend = nextSequenceNumber(toolAccess);
    if (seqSend == 0)
        println("0 is not a valid sequence number");

    uint8_t seq[6];
    sixBytesFromUInt64(seqSend, seq);
    if (!syncRes)
        pBuf = pushByteArray(seq, 6, pBuf);          // Sequence Number

    // Prepare associated data depending on service (SyncRequest, SyncResponse or just DataService)
    uint8_t associatedData[syncReq ? 7 : 1];
    associatedData[0] = scf;
    if (syncReq)
    {
        // TODO: NYI lookup serial number of target device for SBC sync.req
        uint8_t remoteSerialNo[6] = {0};

        uint8_t emptySerialNo[6] = {0};
        pBuf = pushByteArray(systemBcast ? remoteSerialNo : emptySerialNo, 6, pBuf);
        pushByteArray(_deviceObj.propertyData(PID_SERIAL_NUMBER), 6, &associatedData[1]);
    }
    else if (syncRes)
    {
        Addr remote = _syncReqBroadcastIncoming ? (Addr)GrpAddr(0) : (Addr)IndAddr(dstAddr);

        // Challenge of the sync.req, taken out before the random number is drawn: a missing one leaves no entry
        uint64_t *pending = _pendingIncomingSyncRequests.get(remote);
        if (pending == nullptr)
        {
            println("Cannot send sync.res without corresponding sync.req");
            return false;
        }
        const uint64_t challenge = *pending;
        _pendingIncomingSyncRequests.erase(remote);

        // Random from the DRBG (5.3.2 p.161); without one there is no sync.res, never a fixed value
        uint64_t randomNumber;
        if (!getRandomNumber(randomNumber))
        {
            println("Cannot send sync.res without a random number");
            return false;
        }
        sixBytesFromUInt64(randomNumber, seq);

        uint8_t challengeSixBytes[6];
        sixBytesFromUInt64(challenge, challengeSixBytes);
        //printHex("Decrypted challenge: ", challengeSixBytes, 6);

        // Now XOR the new random SeqNum with the challenge from the SyncRequest
        uint8_t rndXorChallenge[6];
        pushByteArray(seq, 6, rndXorChallenge);
        for (uint8_t i = 0; i < sizeof(rndXorChallenge); i++)
        {
            rndXorChallenge[i] ^= challengeSixBytes[i];
        }
        pBuf = pushByteArray(rndXorChallenge, 6, pBuf);
    }

#ifdef KNX_SECURITY_PROXY
    const uint8_t extendedFrameFormat = _proxyEff; // EFF of a frame the Security Proxy translates, else 0 (03_03_07 Figure 100 p.146)
#else
    // No LTE-HEE for now
    // Data Secure always uses extended frame format with APDU length > 15 octets (long messages), no standard frames
    uint8_t extendedFrameFormat = 0;
#endif
    // Clear IV buffer
    uint8_t iv[16] = {0x00};
    // Create first block B0 for AES CBC MAC calculation, used as IV later
/*
    printHex("seq: ", seq, 6);
    printHex("src: ", (uint8_t*) &srcAddr, 2);
    printHex("dst: ", (uint8_t*) &dstAddr, 2);
    print("dstAddrisGroup: ");println(dstAddrIsGroupAddr ? "true" : "false");
*/
    block0(iv, seq, srcAddr, dstAddr, dstAddrIsGroupAddr, extendedFrameFormat, tpci, apci, confidentiality ? apduLength : 0);

    // Clear block counter0 buffer
    uint8_t ctr0[16] = {0x00};
    // Create first block for block counter 0
    blockCtr0(ctr0, seq, srcAddr, dstAddr);

    if (confidentiality)
    {
        // Do calculations for Auth+Conf
/*
        printHex("APDU--------->", apdu, apduLength);
        printHex("Key---------->", key, 16);
        printHex("ASSOC-------->", associatedData, sizeof(associatedData));
*/
        uint32_t mac = calcConfAuthMac(associatedData, sizeof(associatedData), apdu, apduLength, key, iv);

        uint8_t tmpBuffer[4 + apduLength];
        pushInt(mac, tmpBuffer);
        pushByteArray(apdu, apduLength, &tmpBuffer[4]);

        xcryptAesCtr(tmpBuffer, apduLength + 4, ctr0, key); // APDU + MAC (4 bytes)

        pBuf = pushByteArray(tmpBuffer + 4, apduLength, pBuf); // Encrypted APDU
        pBuf = pushByteArray(tmpBuffer + 0, 4, pBuf);          // Encrypted MAC

        //print("MAC(encrypted): ");
        //println(*((uint32_t*)(tmpBuffer + 0)),HEX);
    }
    else
    {
        // Do calculations for AuthOnly
        uint32_t tmpMac = authOnlyWireMac(calcAuthOnlyMac(scf, apdu, apduLength, key, iv), ctr0, key);

        pBuf = pushByteArray(apdu, apduLength, pBuf);          // Plain APDU
        pBuf = pushInt(tmpMac, pBuf);                          // MAC

        print("MAC: ");
        println(tmpMac, HEX);
    }

    return true;
}

bool SecureApplicationLayer::localTransport()
{
#ifdef KNX_CEMI_TRANSPORT_LAYER
    return _transportLayer != nullptr && _transportLayer->localTransportActive();
#else
    return false;
#endif
}

bool SecureApplicationLayer::createSecureApdu(APDU& plainApdu, APDU& secureApdu, const SecurityControl& secCtrl, bool local, bool connected)
{
    // Create secure APDU; the plain APDU is not logged (it can carry keys, e.g. the answer to a key write)
    println("createSecureApdu");

    uint16_t srcAddress = plainApdu.frame().sourceAddress();
    uint16_t dstAddress = plainApdu.frame().destinationAddress();
    bool isDstAddrGroupAddr = plainApdu.frame().addressType() == GroupAddress;
    // Same as in decodeSecureApdu: the flag is 0 on a system broadcast, so compare it.
    bool isSystemBroadcast = isDstAddrGroupAddr && dstAddress == 0 && plainApdu.frame().systemBroadcast() == SysBroadcast;
    // Answer to the local cEMI client: SA, DA and TL sequence number 0 in B0 and Ctrj (03_03_07 5.1.3.2 p.146)
    if (local)
    {
        srcAddress = 0;
        dstAddress = 0;
        isDstAddrGroupAddr = false;
        isSystemBroadcast = false;
    }
    // TPCI 40h | SeqNo only in T_Data_Connected; group, broadcast and individual frames carry 0 (Figure 101 p.146)
    uint8_t tpci = connected ? 0x40 | _transportLayer->getTpciSeqNum() : 0x00;
    print("createSecureApdu: TPCI: ");
    println(tpci, HEX);
    // Note:
    // The TPCI is also included in the MAC calculation to provide authenticity for this field.
    // However, a secure APDU (with a MAC) is only included in transport layer PDUs T_DATA_GROUP, T_DATA_TAG_GROUP, T_DATA_INDIVIDUAL, T_DATA_CONNECTED
    // and not in T_CONNECT, T_DISCONNECT, T_ACK, T_NACK.
    // This means the DATA/CONTROL flag is always 0(=DATA). The flag "NUMBERED" differentiates between T_DATA_INDIVIDUAL and T_DATA_CONNECTED.
    // The seqNumber is only used in T_DATA_CONNECTED and 0 in case of T_DATA_GROUP and T_DATA_GROUP (leaving out T_DATA_TAG_GROUP).
    // Summary: effectively only the "NUMBERED" flag (bit6) and the SeqNumber (bit5-2) are used from transport layer.
    //          In T_DATA_* services the bits1-0 of TPCI octet are used as bits9-8 for APCI type which is fixed to 0x03. SecureService APCI is 0x03F1.

    // L + 13 above 254 octets does not fit the frame: negative confirm, no SeqNr consumed
    if (secureApdu.frame().oversized())
        return false;

    // Sequence Number Sending stored ahead of its use; else the frame is not sent (5.2.1.4 p.154)
    if (!_secIfObj.sendable())
    {
        println("createSecureApdu: Sequence Number Sending not stored yet");
        return false;
    }

    // FIXME: when cEMI class is refactored, there might be additional info fields in cEMI (fixed APDU_LPDU_DIFF)
    // We are starting from TPCI octet (including): plainApdu.frame().data()+APDU_LPDU_DIFF
    if(secure(secureApdu.frame().data()+APDU_LPDU_DIFF, kSecureDataPdu, srcAddress, dstAddress, isDstAddrGroupAddr, tpci, plainApdu.frame().data()+APDU_LPDU_DIFF, plainApdu.length()+1, secCtrl, isSystemBroadcast))
    {
        _secIfObj.sequenceNumberSent();

        println("createSecureApdu: Secure APDU: ");
        secureApdu.frame().apdu().printPDU();

        return true;
    }

    return false;
}
#ifdef KNX_SECURITY_PROXY

/** @brief Sets the key of a proxy call for its scope and clears it on every return path. */
class ProxyKeyScope
{
  public:
    ProxyKeyScope(SecureApplicationLayer& sal, const uint8_t* key, uint8_t eff) : _sal(sal)
    {
        _sal._proxyKey = key;
        _sal._proxyEff = eff;
    }
    ~ProxyKeyScope()
    {
        const uint8_t* volatile* p = &_sal._proxyKey; // a volatile store: the compiler keeps it
        *p = nullptr;
        _sal._proxyEff = 0;
    }

  private:
    SecureApplicationLayer& _sal;
};

bool SecureApplicationLayer::proxyOpenGroup(APDU& secured, const uint8_t* key, uint8_t* plain)
{
    // Decryption needs the Security IA Table, valid only when Loaded (08_TSSS 3.1.5.5.1-.3 p.67-68)
    if (!_secIfObj.isLoaded() || !receivedLengthValid(secured))
        return false;
    KnxRandom::frameEvent(millis());
    CemiFrame& f = secured.frame();
    SecurityControl secCtrl;
    ProxyKeyScope scope(*this, key, f.extendedFrameFormat());
    // plain from the TPCI octet: secured octet count - 12 (03_03_07 Figure 104 p.149); the TPCI octet ahead of the APCI octet
    return decrypt(plain, secured.length() - 12, f.sourceAddress(), f.destinationAddress(), true, *(secured.data() - 1),
                   secured.data() + 1, secCtrl, false, true);
}

bool SecureApplicationLayer::proxySealGroup(uint16_t groupAddress, uint8_t* plain, uint8_t plainLength, const uint8_t* key, DataSecurity security,
                                            uint8_t* secured, uint8_t eff)
{
    // Sequence Number Sending runs without the Security Object Loaded (08_TSSS 3.1.5.5.1 p.67, 03_05_01 NOTE 97)
    if (!_secIfObj.sendable())
        return false;
    SecurityControl secCtrl;
    secCtrl.toolAccess = false;
    secCtrl.dataSecurity = security;
    // TPCI of the frame (T_Data_Group 00h, T_Data_Tag_Group 04h) in the frame and B0 (03_03_07 Figure 101 p.146); 000000b behind the SeqNr (5.2.1.4 p.154)
    const uint8_t tpci = plain[0] & 0xFC;
    plain[0] &= 0x03;
    ProxyKeyScope scope(*this, key, eff);
    if (!secure(secured, kSecureDataPdu, _deviceObj.individualAddress(), groupAddress, true, tpci, plain, plainLength, secCtrl, false))
        return false;
    _secIfObj.sequenceNumberSent();
    return true;
}
#endif

bool SecureApplicationLayer::getRandomNumber(uint64_t& value)
{
    // Seeded on first use, when the device object carries the serial number used as personalization.
    if (!KnxRandom::instantiated() && !KnxRandom::instantiate(_deviceObj.propertyData(PID_SERIAL_NUMBER), 6))
        return false;

    uint8_t random[6];
    if (!knxRandom(random, sizeof(random)))
        return false;
    value = sixBytesToUInt64(random);
    return true;
}

void SecureApplicationLayer::loop()
{
    // a device loaded with Data Secure stores its start values at once, so its first frame need not wait;
    // an unloaded one only at its first secure frame: no flash write per start without secure traffic
    if (_secIfObj.isLoaded())
        _secIfObj.countersReady();

    // DMP_InterfaceObjectInfoReport_RCl (03_05_01 6.3.11.4 p.344; 03_05_02 3.29 p.130): A_NetworkParameter_InfoReport,
    // broadcast, hop count 6, priority urgent, OT 17, PID 57, test_info 00h, test_result = PID 57 (03_03_07 3.2.8 p.30)
    uint8_t report;
    if (_secIfObj.takeSecurityReport(report))
    {
        CemiFrame frame(1 + 5);
        APDU& apdu = frame.apdu();
        apdu.type(NetworkParameterResponse);
        uint8_t* data = apdu.data() + 1;
        pushWord(OT_SECURITY, data);
        data[2] = PID_SECURITY_REPORT;
        data[3] = 0x00;
        data[4] = report;
        _transportLayer->dataBroadcastRequest(AckDontCare, NetworkLayerParameter, UrgentPriority, apdu);
    }

    // TODO: handle timeout of outgoing sync requests
    //_pendingOutgoingSyncRequests
}

bool SecureApplicationLayer::secureApduLengthValid(APDU& secureApdu)
{
    // The length is checked before anything is subtracted from it; a secure APDU of the wrong size is ignored.
    const uint8_t length = secureApdu.length();
    if (length < 2)
        return false; // no SCF
    const uint8_t service = *(secureApdu.data() + 1) & 0x07;
    if (service == kSecureSyncRequest || service == kSecureSyncResponse)
        return length == kSecureSyncLength;
    return length >= kSecureDataMinLength;
}

bool SecureApplicationLayer::isSyncService(APDU& secureApdu)
{
    uint8_t scf = *(secureApdu.data()+1);
    uint8_t service = (scf & 0x07); // only 0x0 (S-A_Data-PDU), 0x2 (S-A_Sync_Req-PDU) or 0x3 (S-A_Sync_Rsp-PDU) are valid values

    if ((service == kSecureSyncRequest) || (service == kSecureSyncResponse))
    {
        return true;
    }

    return false;
}
#endif
