/**
 * @copyright   Copyright (c) 2018-2024, Thomas Kunze, nanosonde and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#pragma once

#include <stdint.h>
#include "config.h"
#include "knx_types.h"
#include "apdu.h"

class AssociationTableObject;
class BusAccessUnit;
class TransportLayer;
/**
 * This is an implementation of the application layer as specified in @cite knx:3/5/1.
 * It provides methods for the BusAccessUnit to do different things and translates this 
 * call to an APDU and calls the correct method of the TransportLayer. 
 * It also takes calls from TransportLayer, decodes the submitted APDU and calls the corresponding
 * methods of the BusAccessUnit class.
 */
class ApplicationLayer
{
  public:
    /**
     * The constructor.
     * @param assocTable The AssociationTable is used to translate between asap (i.e. group objects) and group addresses.
     * @param bau methods are called here depending of the content of the APDU
     */
    ApplicationLayer(BusAccessUnit& bau);
    /**
     * Assigns the TransportLayer to which encoded APDU are submitted to.
     */
    void transportLayer(TransportLayer& layer);

    void associationTableObject(AssociationTableObject& assocTable);
    /** @brief TSAP of asap for a group telegram; -1 without a link or without an address table entry for its TSAP. */
    int32_t groupTsap(uint16_t asap);

    // from transport layer
    // Note: without data secure feature, the application layer is just used with SecurityControl.dataSecurity = None
    // hooks that can be implemented by derived class (e.g. SecureApplicationLayer)

#pragma region Transport - Layer - Callbacks
    /**
     * Somebody send us an APDU via multicast communication. See 3.2 of @cite knx:3/3/4. 
     * See also ApplicationLayer::dataGroupConfirm and TransportLayer::dataGroupRequest.
     * This method is called by the TransportLayer.
     * 
     * @param tsap used the find the correct GroupObject with the help of the AssociationTableObject. 
     *        See 3.1.1 of @cite knx:3/3/7
     *        
     * @param apdu The submitted APDU.
     *
     * @param priority The ::Priority of the received request.
     * 
     * @param hopType Should routing be endless or should the NetworkLayer::hopCount be used? See also ::HopCountType.
     */
    virtual void dataGroupIndication(HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu);
    /**
     * Report the status of an APDU that we sent via multicast communication back to us. See 3.2 of @cite knx:3/3/4. 
     * See also ApplicationLayer::dataGroupConfirm and TransportLayer::dataGroupRequest. This method is called by 
     * the TransportLayer.
     * 
     * @param tsap used the find the correct GroupObject with the help of the AssociationTableObject. 
     *        See 3.1.1 of @cite knx:3/3/7
     *        
     * @param apdu The submitted APDU.
     * 
     * @param priority The ::Priority of the received request.
     * 
     * @param hopType Should routing be endless or should the NetworkLayer::hopCount be used? See also ::HopCountType.
     * 
     * @param status Was the request successful?
     * 
     * @param ack Did we want a DataLinkLayer acknowledgement? See ::AckType.
     */
    virtual void dataGroupConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, bool status);
    virtual void dataBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu);
    virtual void dataBroadcastConfirm(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, bool status);
    virtual void dataSystemBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu);
    virtual void dataSystemBroadcastConfirm(HopCountType hopType, Priority priority, APDU& apdu, bool status);
    virtual void dataIndividualIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu);
    virtual void dataIndividualConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, bool status);
    virtual void dataConnectedIndication(Priority priority, uint16_t tsap, APDU& apdu);
    virtual void dataConnectedConfirm(uint16_t tsap);
    void connectIndication(uint16_t tsap);
    void connectConfirm(uint16_t destination, uint16_t tsap, bool status);
    void disconnectIndication(uint16_t tsap);
#ifdef KNX_CEMI_TRANSPORT_LAYER
    /** @brief The device management connection closed: the BAU sees it as a closed connection. */
    void cemiTransportModeEnded();
#endif
    void disconnectConfirm(Priority priority, uint16_t tsap, bool status);
#pragma endregion

#pragma region from bau
    void groupValueReadRequest(AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl);
    void groupValueReadResponse(AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl& secCtrl, uint8_t* data, uint8_t dataLength);
    void groupValueWriteRequest(AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl &secCtrl, uint8_t* data, uint8_t dataLength);
#ifdef KNX_GO_DIAGNOSTICS
    /**
     * @brief A_GroupValue_Write (data != nullptr) or A_GroupValue_Read to a TSAP: to the bus, or with indication to the own group
     *        objects (03_05_01 4.8.1.3.3 p.135, 4.8.1.3.5 p.139). dataLength 0: the value is the six bits behind the APCI.
     */
    void groupValueTsapRequest(uint16_t tsap, Priority priority, const SecurityControl& secCtrl, const uint8_t* data, uint8_t dataLength,
                               bool indication);
#endif
    /** @brief Entries or telegrams without one wait for their L_Data.con. */
    bool savedAsapPending() const { return _savedAsapCount != 0 || _savedAsapLost != 0; }
    /**
     * @brief Drops the entries and the count of telegrams without one. Only when no L_Data.con can come any more: what is left
     *        belongs to cons lost below (individual address changed, an S-AL con that does not decode, a TPUart echo that
     *        does not match or that a reset drops).
     */
    void resyncSavedAsap();
    void individualAddressWriteRequest(AckType ack, HopCountType hopType, const SecurityControl &secCtrl, uint16_t newaddress);
    void individualAddressReadRequest(AckType ack, HopCountType hopType, const SecurityControl& secCtrl);
    void individualAddressReadResponse(AckType ack, HopCountType hopType, const SecurityControl& secCtrl);
    void individualAddressSerialNumberReadRequest(AckType ack, HopCountType hopType, const SecurityControl& secCtrl, uint8_t* serialNumber);
    void individualAddressSerialNumberReadResponse(AckType ack, HopCountType hopType, const SecurityControl& secCtrl, uint8_t* serialNumber,
                                                   uint16_t domainAddress);
    void individualAddressSerialNumberWriteRequest(AckType ack, HopCountType hopType, const SecurityControl& secCtrl, uint8_t* serialNumber,
                                                   uint16_t newaddress);
    void deviceDescriptorReadRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                     uint8_t descriptorType);
    void deviceDescriptorReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                      uint8_t descriptorType, uint8_t* deviceDescriptor);
    void connectRequest(uint16_t destination, Priority priority);
    void disconnectRequest(Priority priority);
    bool isConnected();
    bool isConnectedTo(uint16_t tsap) { return _connectedTsap == tsap; } // a transport connection to tsap is open
    void restartRequest(AckType ack, Priority priority, HopCountType hopType, const SecurityControl& secCtrl);
    void restartResponse(AckType ack, Priority priority, HopCountType hopType, const SecurityControl& secCtrl, uint8_t errorCode, uint16_t processTime, uint16_t asap);
    void propertyValueReadRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                  uint8_t objectIndex, uint8_t propertyId, uint8_t numberOfElements, uint16_t startIndex);
    void propertyValueReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t objectIndex,
                                   uint8_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data, uint8_t length);
    void propertyValueExtReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                      uint16_t objectType, uint16_t objectInstance, uint16_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data, uint8_t length);
    void propertyValueExtWriteConResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                          uint16_t objectType, uint16_t objectInstance, uint16_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t returnCode);
    void propertyValueWriteRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t objectIndex,
                                   uint8_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data, uint8_t length);
    void adcReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                                     uint8_t channelNr, uint8_t readCount, int16_t value);
    // A_ADC_Read request (client side): read ADC channel @p channelNr, averaging @p readCount samples.
    void adcReadRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                        uint8_t channelNr, uint8_t readCount);
    void functionPropertyStateResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                       uint8_t objectIndex, uint8_t propertyId, uint8_t *resultData, uint8_t resultLength);
#ifdef OPENKNX_FTC_CLIENT
    // OPENKNX_FTC_CLIENT: client side of FunctionProperty (the stack could answer but not send) -- drives
    // KnxFileTransfer (ObjectIndex 159) on another device, PA -> PA, no PC.
    void functionPropertyCommandRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                                        uint8_t objectIndex, uint8_t propertyId, uint8_t *data, uint8_t length);
    // CO scan (`ftc scan ... ets`): DeviceDescriptor_Read (type 0) to the CURRENTLY CONNECTED peer.
    // asap == _connectedTsap (private here) makes individualSend() take the connection-oriented path (called
    // from loop context, never while a connectionless request is handled), the only way to reach old BCU1/BCU2 masks.
    // Modeled on restartRequest().
    void ftcDeviceDescriptorReadConnected(const SecurityControl& secCtrl);
#endif
    void functionPropertyExtStateResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                          uint16_t objectType, uint16_t objectInstance, uint16_t propertyId, uint8_t* resultData, uint8_t resultLength);
    void propertyDescriptionReadRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                        uint8_t objectIndex, uint8_t propertyId, uint8_t propertyIndex);
    void propertyDescriptionReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                         uint8_t objectIndex, uint8_t propertyId, uint8_t propertyIndex, bool writeEnable, uint8_t type,
                                         uint16_t maxNumberOfElements, uint8_t access);
    void propertyExtDescriptionReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                         uint16_t objectType, uint16_t objectInstance, uint16_t propertyId, uint16_t propertyIndex, uint8_t descriptionType, bool writeEnable, uint8_t type,
                                         uint16_t maxNumberOfElements, uint8_t access);
    void memoryReadRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                           uint16_t memoryAddress);
    void memoryReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                            uint16_t memoryAddress, uint8_t* data);
#ifdef KNX_IS_ROUTER
    void memoryRouterReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                            uint16_t memoryAddress, uint8_t* data);
    /** @brief A_RouterStatus_Response with the route table state (09_03 4.1.1.3 p.61). */
    void routerStatusReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t status);
#endif
#ifdef KNX_NETPARAM_P2P_NEGATIVE
    /** @brief Negative A_NetworkParameter_Response to a point to point request (03_03_07 3.2.6 Table 2 p.26). */
    void networkParameterReadIndividualResponse(Priority priority, uint16_t asap, const SecurityControl& secCtrl, uint16_t objectType, uint8_t propertyId);
#endif
#ifdef KNX_IS_ROUTER
    void memoryRoutingTableReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                            uint16_t memoryAddress, uint8_t* data);
#endif
    void memoryExtReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, ReturnCodes code, uint8_t number,
                            uint32_t memoryAddress, uint8_t* data);
    void memoryExtWriteResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, ReturnCodes code, uint8_t number,
                                uint32_t memoryAddress, uint8_t *memoryData);
    void memoryWriteRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                            uint16_t memoryAddress, uint8_t* data);
    void userMemoryReadRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                               uint32_t memoryAddress);
    void userMemoryReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl, uint8_t number,
                                uint32_t memoryAddress, uint8_t* memoryData);
    void userMemoryWriteRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                                uint32_t memoryAddress, uint8_t* memoryData);
    void userManufacturerInfoReadRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl);
    void userManufacturerInfoReadResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                                          uint8_t* info);
    void authorizeRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint32_t key);
    void authorizeResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t level)
    {
        levelSend(AuthorizeResponse, ack, priority, hopType, asap, secCtrl, level);
    }
    void keyWriteRequest(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t level, uint32_t key);
    void keyWriteResponse(AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t level)
    {
        levelSend(KeyResponse, ack, priority, hopType, asap, secCtrl, level);
    }

    void networkParameterReadResponse(Priority priority, HopCountType hopType, const SecurityControl& secCtrl, uint16_t objectType,
                                      uint8_t propertyId, const uint8_t* testInfo, uint16_t testInfoLength,
                                      const uint8_t* testResult, uint16_t testResultLength);
#ifdef KNX_IS_ROUTER
    /** @brief A_NetworkParameter_Write.req in broadcast mode, system priority (03_03_07 3.2.7 p.29). */
    void networkParameterWriteRequest(HopCountType hopType, const SecurityControl& secCtrl, uint16_t objectType, uint8_t propertyId,
                                      const uint8_t* value, uint8_t valueLength);
#endif
    void systemNetworkParameterReadResponse(Priority priority, HopCountType hopType, const SecurityControl& secCtrl, uint16_t objectType,
                                            uint16_t propertyId, uint8_t* testInfo, uint16_t testInfoLength,
                                            uint8_t* testResult, uint16_t testResultLength);
    void domainAddressSerialNumberReadResponse(Priority priority, HopCountType hopType, const SecurityControl& secCtrl, const uint8_t* rfDoA,
                                               const uint8_t* knxSerialNumber);                                       
    void IndividualAddressSerialNumberReadResponse(Priority priority, HopCountType hopType, const SecurityControl& secCtrl, const uint8_t* domainAddress,
                                               const uint8_t* knxSerialNumber);                                       
#pragma endregion

  protected:
#pragma region hooks
    void dataGroupIndication(HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl &secCtrl);
    void dataGroupConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap,
                          APDU& apdu, const SecurityControl& secCtrl, bool status);
    void dataBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu, const SecurityControl& secCtrl);
    void dataBroadcastConfirm(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl, bool status);
    void dataSystemBroadcastIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu, const SecurityControl& secCtrl);
    void dataSystemBroadcastConfirm(HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl, bool status);
    void dataIndividualIndication(HopCountType hopType, Priority priority, uint16_t source, APDU& apdu, const SecurityControl& secCtrl);
    void dataIndividualConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl& secCtrl, bool status);
    void dataConnectedIndication(Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl& secCtrl);
    void dataConnectedConfirm(uint16_t tsap, const SecurityControl& secCtrl);
#pragma endregion

    // to transport layer
    virtual void dataGroupRequest(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl &secCtrl);
    virtual void dataBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl);
    virtual void dataSystemBroadcastRequest(AckType ack, HopCountType hopType, Priority priority, APDU& apdu, const SecurityControl& secCtrl);
    virtual void dataIndividualRequest(AckType ack, HopCountType hopType, Priority priority, uint16_t destination, APDU& apdu, const SecurityControl& secCtrl);
    virtual void dataConnectedRequest(uint16_t tsap, Priority priority, APDU& apdu, const SecurityControl& secCtrl); // apdu must be valid until it was confirmed

    uint16_t getConnectedTsasp() {return _connectedTsap;}

    // Protected: we need to access it in derived class SecureApplicationLayer
    TransportLayer* _transportLayer = 0;

    static const SecurityControl noSecurity;

  private:
    /** @brief A_DomainAddressSerialNumber_Write with a KNX IP domain address (4 or 21 octets) to the BAU; false for any other length. */
    bool ipDomainAddressSerialNumberWrite(Priority priority, HopCountType hopType, const SecurityControl& secCtrl, APDU& apdu);
    void propertyDataSend(ApduType type, AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl &secCtrl,
                          uint8_t objectIndex, uint8_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data,
                          uint8_t length);
    void propertyExtDataSend(ApduType type, AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                             uint16_t objectType, uint16_t objectInstance, uint16_t propertyId, uint8_t numberOfElements, uint16_t startIndex, uint8_t* data, uint8_t length);
    void memorySend(ApduType type, AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                    uint16_t memoryAddress, uint8_t* memoryData);
    // Added EC
#ifdef KNX_IS_ROUTER
    void memoryRouterSend(ApduType type, AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                    uint16_t memoryAddress, uint8_t* memoryData);
    void memoryRoutingTableSend(ApduType type, AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t number,
                                uint16_t memoryAddress, uint8_t* memoryData);
#endif
    //
    void userMemorySend(ApduType type, AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl,
                        uint8_t number, uint32_t memoryAddress, uint8_t* memoryData);
    void groupValueSend(ApduType type, AckType ack, uint16_t asap, Priority priority, HopCountType hopType, const SecurityControl& secCtrl, uint8_t* data, uint8_t& dataLength);
    void individualIndication(HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl &secCtrl);
    void individualConfirm(AckType ack, HopCountType hopType, Priority priority, uint16_t tsap, APDU& apdu, const SecurityControl& secCtrl, bool status);
    void individualSend(AckType ack, HopCountType hopType, Priority priority, uint16_t asap, APDU& apdu, const SecurityControl& secCtrl);
    /** @brief A_Authorize_Response or A_Key_Response: the APCI and the access level octet (03_03_07 3.5.7/3.5.8). */
    void levelSend(ApduType type, AckType ack, Priority priority, HopCountType hopType, uint16_t asap, const SecurityControl& secCtrl, uint8_t level);

    uint16_t _savedAsapResponse = 0;

    // Outstanding local group reads and writes, oldest first; bit i of _savedAsapRead marks entry i as a read,
    // bits 2i+1..2i of _savedAsapPrio hold its priority. One slot lost the older object's confirmation when two
    // group objects sent in the same period, leaving the first in Transmitting for good. Matched by group
    // address, service and priority, not arrival order: the transmitter serves four priority buckets, each in
    // arrival order, so a later telegram of a higher priority leaves first.
    static constexpr uint8_t kSavedAsapMax = 16; // a burst deeper than this keeps no entry for the newer telegrams: those GOs stay Transmitting
    uint16_t _savedAsap[kSavedAsapMax] = {0};
    uint16_t _savedAsapRead = 0;
#ifdef KNX_GO_DIAGNOSTICS
    uint16_t _savedAsapTsap = 0; // bit i: entry i holds the TSAP of a GO Diagnostics 01h/03h telegram, not an ASAP
    static constexpr uint16_t kLostTsap = 0xFFFF; // _groupRequestLost of a GO Diagnostics telegram: above every GO count, no GO takes it
#endif
    uint32_t _savedAsapPrio = 0;
    uint8_t _savedAsapCount = 0;
    uint8_t _savedAsapLost = 0; // telegrams handed down without an entry whose con is still to come
    bool _groupRequest = false; // within dataGroupRequest() of a local group read or write
    uint16_t _groupRequestLost = 0; // the ASAP of the telegram last pushed if it got no entry, else 0
    void pushSavedAsap(uint16_t asap, bool read, Priority priority);
    void removeSavedAsap(uint8_t index);
    uint16_t takeSavedAsap(uint16_t groupAddress, bool read, Priority priority);
    AssociationTableObject* _assocTable = nullptr;
    BusAccessUnit& _bau;

    int32_t _connectedTsap = -1;
    int32_t _rxIndividualTsap = -1; // source of the T_Data_Individual.ind being handled: its response goes connectionless too (03_03_07 1.2 p.6)
};
