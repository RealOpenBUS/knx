/**
 * @copyright   Copyright (c) 2019-2024, nanosonde, Ing-Dom and contributors
 *              Copyright (c) 2026, Erkan Çolak (erkan@colak.de)
 *              (Licensed under GNU GPL v3.0, additional terms for the parts by Erkan Çolak in NOTICE)
 */
#include "config.h"

#include <cstring>
#include "router_object.h"
#include "bits.h"
#include "memory.h"
#include "data_property.h"
#include "callback_property.h"
#include "function_property.h"


// Filter Table Realization Type 3
// The Filter Table Realisation Type 3 shall be organised as a memory mapped bit-field of
// 65536 bits and thus 8 192 octets. Each bit shall uniquely correspond to one Group Address.
// The full 16 bit KNX GA encoding range shall be supported.
//
// octet_address = GA_value div 8
// bit_position = GA_value mod 8
static constexpr uint16_t kFilterTableSize = 65536 / 8; //  Each group address is represented by one bit

enum RouteTableServices
{
    ClearRoutingTable = 0x01, // no info bytes
    SetRoutingTable = 0x02,   // no info bytes
    ClearGroupAddress = 0x03, // 4 bytes: start address and end address
    SetGroupAddress = 0x04,   // 4 bytes: start address and end address
};

// The fixed filter table of mask 091A (coupler model 1.x) starts Loaded and cleared (03_05_01 4.5.3 p.91)
RouterObject::RouterObject(Memory& memory, uint32_t staticTableAdr, uint32_t staticTableSize)
    : TableObject(memory, staticTableAdr, staticTableSize)
{
    if (staticTableAdr)
        startLoaded();
}

void RouterObject::masterReset(EraseCode eraseCode, uint8_t channel)
{
    TableObject::masterReset(eraseCode, channel);
    // 02h/07h: ex-factory state (03_05_02 Table 4 p.82) = Loaded, table cleared (03_05_01 4.5.3 p.91); octets 00h, placed or not (03_05_02 p.84)
    if (staticTable() && (eraseCode == EraseCode::FactoryReset || eraseCode == EraseCode::FactoryResetWithoutIA))
    {
        clearStaticTable();
        loadedEmpty();
    }
}

void RouterObject::loadEvent(const uint8_t* data)
{
    // Start Loading from Unloaded or from Loaded without a table: the table starts cleared, old or FFh octets are not taken (03_05_01 4.5.3 p.91)
    const bool fresh = loadState() == LS_UNLOADED || !filterTableReadable();
    TableObject::loadEvent(data);
    if (fresh && loadState() == LS_LOADING && staticTable())
        clearStaticTable();
}

void RouterObject::initialize1x(DptMedium mediumType, uint16_t maxApduSize)
{
    // Object index property is not included for coupler model 1.x, so value is "don't care".
    initialize(CouplerModel::Model_1x, 200, mediumType, RouterObjectType::Single, maxApduSize);
}

void RouterObject::initialize20(uint8_t objIndex, DptMedium mediumType, RouterObjectType rtType, uint16_t maxApduSize)
{
    initialize(CouplerModel::Model_20, objIndex, mediumType, rtType, maxApduSize);
}

#ifdef KNX_IS_ROUTER
namespace
{
/**
 * @brief PID_COUPL_SERV_CONTROL: one octet kept in NVM, saved after a change; a write that sets a bit this router does not
 *        implement is refused (nr_of_elem 0), so the value always tells what the router does.
 */
class CouplServControlProperty : public DataProperty
{
  public:
    explicit CouplServControlProperty(Memory& memory)
        : DataProperty(PID_COUPLER_SERVICES_CONTROL, true, PDT_GENERIC_01, 1, ReadLv3 | WriteLv0, (uint8_t)RouterObject::kSnaRead),
          _memory(memory)
    {}
    uint8_t write(uint16_t start, uint8_t count, const uint8_t* data) override
    {
        if (start != 0 && count >= 1 && (data[0] & ~RouterObject::kCouplServSupported) != 0)
            return 0;
        uint8_t before = 0;
        Property::read(before);
        const uint8_t written = DataProperty::write(start, count, data);
        uint8_t after = 0;
        Property::read(after);
        if (after != before)
            _memory.scheduleSave(); // a change survives a power cycle without a restart (09_03 4.7.5.3 step 5 p.135)
        return written;
    }
    const uint8_t* restore(const uint8_t* buffer) override
    {
        return absentInImage ? buffer : DataProperty::restore(buffer); // an image without PID 57: the default stays
    }
    bool absentInImage = false;

  private:
    Memory& _memory;
};
} // namespace
#endif

void RouterObject::initialize(CouplerModel model, uint8_t objIndex, DptMedium mediumType, RouterObjectType rtType, uint16_t maxApduSize)
{
    bool useHopCount = false;
    bool useTable = true;
    _model = model;

    if (model == CouplerModel::Model_20)
    {
        useHopCount = (rtType == RouterObjectType::Primary);
        useTable = (rtType == RouterObjectType::Secondary);
    }

    // These properties are always present
    Property* fixedProperties[] =
    {
        new DataProperty( PID_OBJECT_TYPE, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t) OT_ROUTER ),
        new DataProperty( PID_MEDIUM_STATUS, false, PDT_GENERIC_01, 1, ReadLv3 | WriteLv0, (uint8_t) 0 ), // 0 means communication is possible, could be set by datalink layer or bau to 1 (comm impossible)
        new DataProperty( PID_MAX_APDU_LENGTH_ROUTER, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, maxApduSize ),
    };
    uint8_t fixedPropertiesCount = sizeof(fixedProperties) / sizeof(Property*);

    // Only present if coupler model is 1.x
    Property* model1xProperties[] =
    {
        // default values from Spec, see 03_05_01 4.4.4 and 4.4.5
        new DataProperty( PID_MAIN_LCCONFIG, true, PDT_BITSET8, 1, ReadLv3 | WriteLv0, (uint8_t) (LCCONFIG::PHYS_FRAME_ROUT | LCCONFIG::PHYS_REPEAT | LCCONFIG::BROADCAST_REPEAT | LCCONFIG::GROUP_IACK_ROUT | LCCONFIG::PHYS_IACK_NORMAL) ), // Primary: data individual (connless and connorient) + broadcast
        new DataProperty( PID_SUB_LCCONFIG, true, PDT_BITSET8, 1, ReadLv3 | WriteLv0, (uint8_t) (LCCONFIG::PHYS_FRAME_ROUT | LCCONFIG::PHYS_REPEAT | LCCONFIG::BROADCAST_REPEAT | LCCONFIG::GROUP_IACK_ROUT | LCCONFIG::PHYS_IACK_NORMAL) ), // Secondary: data individual (connless and connorient) + broadcast
        new DataProperty( PID_MAIN_LCGRPCONFIG, true, PDT_BITSET8, 1, ReadLv3 | WriteLv0, (uint8_t) (LCGRPCONFIG::GROUP_6FFFROUTE | LCGRPCONFIG::GROUP_7000UNLOCK | LCGRPCONFIG::GROUP_REPEAT)) , // Primary: data group
        new DataProperty( PID_SUB_LCGRPCONFIG, true, PDT_BITSET8, 1, ReadLv3 | WriteLv0, (uint8_t) (LCGRPCONFIG::GROUP_6FFFROUTE | LCGRPCONFIG::GROUP_7000UNLOCK | LCGRPCONFIG::GROUP_REPEAT)), // Secondary: data group
#ifdef KNX_IS_ROUTER
        // PID_COUPL_SERV_CONTROL (06 Profiles A.3.3 p.159 3/0, 03_05_01 4.5.8 p.99): default 08h, kept in NVM like the LCCONFIG
        new CouplServControlProperty(_memory),
#endif
    };
    uint8_t model1xPropertiesCount = sizeof(model1xProperties) / sizeof(Property*);
#ifdef KNX_IS_ROUTER
    _couplServ = (model == CouplerModel::Model_1x) ? model1xProperties[model1xPropertiesCount - 1] : nullptr;
#endif

    // Only present if coupler model is 2.0
    // One router object per interface, currently only TP1/RF coupler specified
    Property* model20Properties[] =
    {
        new DataProperty( PID_OBJECT_INDEX, false, PDT_UNSIGNED_CHAR, 1, ReadLv3 | WriteLv0, objIndex ), // Must be set by concrete BAUxxxx!
        new DataProperty( PID_MEDIUM, false, PDT_ENUM8, 1, ReadLv3 | WriteLv0, (uint8_t) mediumType ),
    };
    uint8_t model20PropertiesCount = sizeof(model20Properties) / sizeof(Property*);

    Property* tableProperties[] =
    {
        new FunctionProperty<RouterObject>(this, PID_ROUTETABLE_CONTROL,
                // Command Callback of PID_ROUTETABLE_CONTROL
                [](RouterObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                    obj->functionRouteTableControl(true, data, length, resultData, resultLength);
                },
                // State Callback of PID_ROUTETABLE_CONTROL
                [](RouterObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                    obj->functionRouteTableControl(false, data, length, resultData, resultLength);
                })
    };

    Property* tableProperties20[] =
    {
        new DataProperty( PID_COUPLER_SERVICES_CONTROL, true, PDT_GENERIC_01, 1, ReadLv3 | WriteLv0, (uint8_t) 0), // written by ETS TODO: implement
        new DataProperty( PID_FILTER_TABLE_USE, true, PDT_BINARY_INFORMATION, 1, ReadLv3 | WriteLv0, (uint8_t) 0 ) // default: invalid filter table, do not use, written by ETS
    };

    uint8_t tablePropertiesCount = sizeof(tableProperties) / sizeof(Property*);
    uint8_t tableProperties20Count = sizeof(tableProperties20) / sizeof(Property*);

    size_t allPropertiesCount = fixedPropertiesCount;
    allPropertiesCount += (model == CouplerModel::Model_1x) ? model1xPropertiesCount : model20PropertiesCount;
    allPropertiesCount += useHopCount ? 1 : 0;
    allPropertiesCount += useTable ? tablePropertiesCount : 0;
    allPropertiesCount += useTable && (model == CouplerModel::Model_20)  ? tableProperties20Count : 0;
    allPropertiesCount += ((mediumType == DptMedium::KNX_RF) || (mediumType == DptMedium::KNX_IP)) ? 1 : 0; // PID_RF_ENABLE_SBC and PID_IP_ENABLE_SBC

    Property* allProperties[allPropertiesCount];

    memcpy(&allProperties[0], &fixedProperties[0], sizeof(fixedProperties));

    uint8_t i = fixedPropertiesCount;

    if (model == CouplerModel::Model_1x)
    {
        memcpy(&allProperties[i], model1xProperties, sizeof(model1xProperties));
        i += model1xPropertiesCount;
    }
    else
    {
        memcpy(&allProperties[i], model20Properties, sizeof(model20Properties));
        i += model20PropertiesCount;
    }

    if (useHopCount)
    {
        // TODO: Primary side: 5 for line coupler, 4 for backbone coupler, only exists if secondary is open medium without hop count
        // Do we need to set a default value here or is it written by ETS?
        allProperties[i++] = new DataProperty( PID_HOP_COUNT, true, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t) 5);
    }

    if (useTable)
    {
        memcpy(&allProperties[i], tableProperties, sizeof(tableProperties));
        i += tablePropertiesCount;
        if((model == CouplerModel::Model_20))
        {
            memcpy(&allProperties[i], tableProperties20, sizeof(tableProperties20));
            i += tableProperties20Count;
        }
    }

    if (mediumType == DptMedium::KNX_RF)
    {
        allProperties[i++] = new FunctionProperty<RouterObject>(this, PID_RF_ENABLE_SBC,
                                    // Command Callback of PID_RF_ENABLE_SBC
                                    [](RouterObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                                       obj->functionRfEnableSbc(true, data, length, resultData, resultLength);
                                    },
                                    // State Callback of PID_RF_ENABLE_SBC
                                    [](RouterObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                                       obj->functionRfEnableSbc(false, data, length, resultData, resultLength);
                                    });
    }
    else if (mediumType == DptMedium::KNX_IP)
    {
        allProperties[i++] = new FunctionProperty<RouterObject>(this, PID_IP_ENABLE_SBC,
                                    // Command Callback of PID_IP_ENABLE_SBC
                                    [](RouterObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                                       obj->functionIpEnableSbc(true, data, length, resultData, resultLength);
                                    },
                                    // State Callback of PID_IP_ENABLE_SBC
                                    [](RouterObject* obj, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength) -> void {
                                       obj->functionIpEnableSbc(false, data, length, resultData, resultLength);
                                    });
    }

    if (useTable)
        TableObject::initializeProperties(sizeof(allProperties), allProperties);
    else
        InterfaceObject::initializeProperties(sizeof(allProperties), allProperties);
}

#ifdef KNX_ROUTER_OBJECT_SECONDARY
RouterObjectSecondary::RouterObjectSecondary()
{
    Property* properties[] =
    {
        new DataProperty( PID_OBJECT_TYPE, false, PDT_UNSIGNED_INT, 1, ReadLv3 | WriteLv0, (uint16_t) OT_ROUTER ),
    };
    initializeProperties(sizeof(properties), properties);
}

#if defined(KNX_ACCESS_POLICY) && (defined(KNX_SECURITY_PROXY) || defined(KNX_SEGMENT_COUPLER))
AccessPolicy RouterObjectSecondary::accessPolicy(PropertyID id) const
{
#ifdef KNX_SECURITY_PROXY
    // As instance 1 (AN192 2.3.1.1 p.22, 2.3.1.2 p.24)
    if (id == PID_PTP_CONFIG || id == PID_BC_CONFIG)
        return Policy::ToolOnSec;
#endif
#ifdef KNX_SEGMENT_COUPLER
    // AN195 2.4.2.1 p.15, 2.4.2.2 p.18: 3FF/00C; 2.4.2.4 p.26: 3FF/1FF
    if (id == PID_DA_FILTER_TABLE || id == PID_TEMP_DA_FILTER_CONTROL)
        return Policy::ToolOnSec;
    if (id == PID_SEGMENT_STATUS)
        return Policy::Info;
#endif
    return Policy::Default; // every other property 3FF/0CC (AN193 2.2.4.6 p.12)
}
#endif
#endif

const uint8_t* RouterObject::restore(const uint8_t* buffer)
{
    return TableObject::restore(buffer);
}

bool RouterObject::commandClearSetRoutingTable(bool bitIsSet)
{
    // 03_05_01 p.95: FFh when the clearing or setting did not happen. Reporting success for work that was
    // refused is worse than the out-of-bounds access it prevents.
    if (!filterTableReadable())
        return false;

#ifdef KNX_LOG_COUPLER
    print("RouterObject::commandClearSetRoutingTable ");
    println(bitIsSet);
#endif
    _memory.fillMemory(_memory.toRelative(data()), bitIsSet ? 0xFF : 0x00, filterTableOctets());

    return true;
}

// The filter table is null until ETS loads it, and tableSize() is what the allocation really holds.
// The services are bounded by that, not by the full 64k-group-address span: demanding all 8192 octets
// refused a legitimate download on a coupler whose ETS allocates a shorter table.
uint32_t RouterObject::filterTableOctets()
{
    // Loaded without a table (ex-works) has none: no group address is passed by the table
    if (data() == nullptr)
        return 0;

    const uint32_t size = tableSize();
    return size < kFilterTableSize ? size : kFilterTableSize;
}

bool RouterObject::filterTableReadable()
{
    return filterTableOctets() > 0;
}

bool RouterObject::statusClearSetRoutingTable(bool bitIsSet)
{
    if (!filterTableReadable())
        return !bitIsSet && loadState() == LS_LOADED; // Loaded without a table: cleared

#ifdef KNX_LOG_COUPLER
    print("RouterObject::statusClearSetRoutingTable ");
    println(bitIsSet);
#endif
    const uint32_t octets = filterTableOctets();
    for (uint32_t i = 0; i < octets; i++)
    {
        if (data()[i] != (bitIsSet ? 0xFF : 0x00))
            return false;
    }
    return true;
}

bool RouterObject::commandClearSetGroupAddress(uint16_t startAddress, uint16_t endAddress, bool bitIsSet)
{
    if (!filterTableReadable())
        return false;

#ifdef KNX_LOG_COUPLER
    print("RouterObject::commandClearSetGroupAddress ");
    print(startAddress);
    print(" ");
    print(endAddress);
    print(" ");
    println(bitIsSet);
#endif

    uint16_t startOctet = startAddress / 8;
    uint8_t startBitPosition = startAddress % 8;
    uint16_t endOctet = endAddress / 8;
    uint8_t endBitPosition = endAddress % 8;

    // Only the octets of the requested range have to exist, so a table loaded shorter than the full
    // 8192-octet span still serves a request that falls inside what it holds.
    if (endAddress < startAddress || endOctet >= filterTableOctets())
        return false;

    if (startOctet == endOctet)
    {
        uint32_t relptr = _memory.toRelative(data()) + startOctet;
        uint8_t octetData =  0; // = data()[startOctet];
        _memory.readMemory(relptr, 1, &octetData);

        for (uint8_t bitPos = startBitPosition; bitPos <= endBitPosition; bitPos++)
        {
            if (bitIsSet)
                octetData |= 1 << bitPos;
            else
                octetData &= ~(1 << bitPos);
        }
        _memory.writeMemory(relptr, 1, &octetData);
        return true;
    }

    for (uint16_t i = startOctet; i <= endOctet; i++)
    {
        uint32_t relptr = _memory.toRelative(data()) + i;
        uint8_t octetData = 0;
        _memory.readMemory(relptr, 1, &octetData);
        if (i == startOctet)
        {
            for (uint8_t bitPos = startBitPosition; bitPos <= 7; bitPos++)
            {
                if (bitIsSet)
                    octetData |= 1 << bitPos;
                else
                    octetData &= ~(1 << bitPos);
            }
        }
        else if (i == endOctet)
        {
            for (uint8_t bitPos = 0; bitPos <= endBitPosition; bitPos++)
            {
                if (bitIsSet)
                    octetData |= 1 << bitPos;
                else
                    octetData &= ~(1 << bitPos);
            }
        }
        else
        {
            if (bitIsSet)
                octetData = 0xFF;
            else
                octetData = 0x00;
        }
        _memory.writeMemory(relptr, 1, &octetData);
    }

    return true;
}

bool RouterObject::statusClearSetGroupAddress(uint16_t startAddress, uint16_t endAddress, bool bitIsSet)
{
    if (!filterTableReadable())
        return !bitIsSet && startAddress <= endAddress && loadState() == LS_LOADED; // Loaded without a table: cleared

#ifdef KNX_LOG_COUPLER
    print("RouterObject::statusClearSetGroupAddress ");
    print(startAddress);
    print(" ");
    print(endAddress);
    print(" ");
    println(bitIsSet);
#endif

    uint16_t startOctet = startAddress / 8;
    uint8_t startBitPosition = startAddress % 8;
    uint16_t endOctet = endAddress / 8;
    uint8_t endBitPosition = endAddress % 8;

    // As in commandClearSetGroupAddress: judge only octets the allocation really holds.
    if (endAddress < startAddress || endOctet >= filterTableOctets())
        return false;

    if (startOctet == endOctet)
    {
        for (uint8_t bitPos = startBitPosition; bitPos <= endBitPosition; bitPos++)
        {
            if (bitIsSet)
            {
                if ((data()[startOctet] & (1 << bitPos)) == 0)
                    return false;
            }
            else
            {
                if ((data()[startOctet] & (1 << bitPos)) != 0)
                    return false;
            }
        }
        return true;
    }

    for (uint16_t i = startOctet; i <= endOctet; i++)
    {
        if (i == startOctet)
        {
            for (uint8_t bitPos = startBitPosition; bitPos <= 7; bitPos++)
            {
                if (bitIsSet)
                {
                    if ((data()[i] & (1 << bitPos)) == 0)
                        return false;
                }
                else
                {
                    if ((data()[i] & (1 << bitPos)) != 0)
                        return false;
                }
            }
        }
        else if (i == endOctet)
        {
            for (uint8_t bitPos = 0; bitPos <= endBitPosition; bitPos++)
            {
                if (bitIsSet)
                {
                    if ((data()[i] & (1 << bitPos)) == 0)
                        return false;
                }
                else
                {
                    if ((data()[i] & (1 << bitPos)) != 0)
                        return false;
                }
            }
        }
        else
        {
            if (data()[i] != (bitIsSet ? 0xFF : 0x00))
                return false;
        }
    }

    return true;
}

void RouterObject::functionRouteTableControl(bool isCommand, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
#ifdef KNX_LOG_COUPLER
    print("RouterObject::functionRouteTableControl ");
    print(isCommand);
    print(" ");
    printHex("", data, length);
#endif

    if (length < 2) { resultData[0] = ReturnCodes::GenericError; resultData[1] = 0; resultLength = 2; return; } // need data[1] (service id)
    const uint8_t srvId = data[1]; // any octet: a cast of a value outside 1..4 to RouteTableServices is undefined
    // ClearGroupAddress/SetGroupAddress carry start+end at data[2..5]
    if ((srvId == ClearGroupAddress || srvId == SetGroupAddress) && length < 6)
        { resultData[0] = ReturnCodes::GenericError; resultData[1] = srvId; resultLength = 2; return; }

    if (isCommand)
    {
        if (loadState() != LS_LOADING)
        {
            println("access violation. filter table can only be modified in LS_LOADING");
            resultData[0] = ReturnCodes::AccessReadOnly;
            resultData[1] = srvId;
            resultLength = 2;
            return;
        }
        switch(srvId)
        {
            case ClearRoutingTable:
                resultData[0] = commandClearSetRoutingTable(false) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                resultLength = 2;
                return;
            case SetRoutingTable:
                resultData[0] = commandClearSetRoutingTable(true) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                resultLength = 2;
                return;
            case ClearGroupAddress:
            {
                uint16_t startAddress;
                uint16_t endAddress;
                popWord(startAddress, &data[2]);
                popWord(endAddress, &data[4]);
                resultData[0] = commandClearSetGroupAddress(startAddress, endAddress, false) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                pushWord(startAddress, &resultData[2]);
                pushWord(endAddress, &resultData[4]);
                resultLength = 6;
                return;
            }
            case SetGroupAddress:
            {
                uint16_t startAddress;
                uint16_t endAddress;
                popWord(startAddress, &data[2]);
                popWord(endAddress, &data[4]);
                resultData[0] = commandClearSetGroupAddress(startAddress, endAddress, true) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                pushWord(startAddress, &resultData[2]);
                pushWord(endAddress, &resultData[4]);
                resultLength = 6;
                return;
            }
        }
    }
    else
    {
        _memory.flushBeforeRead(); // the states read the table through the flash mapping; a clear or set may still be in the sector buffer
        switch(srvId)
        {
            case ClearRoutingTable:
                resultData[0] = statusClearSetRoutingTable(false) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                resultLength = 2;
                return;
            case SetRoutingTable:
                resultData[0] = statusClearSetRoutingTable(true) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                resultLength = 2;
                return;
            case ClearGroupAddress:
            {
                uint16_t startAddress;
                uint16_t endAddress;
                popWord(startAddress, &data[2]);
                popWord(endAddress, &data[4]);
                resultData[0] = statusClearSetGroupAddress(startAddress, endAddress, false) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                pushWord(startAddress, &resultData[2]);
                pushWord(endAddress, &resultData[4]);
                resultLength = 6;
                return;
            }
            case SetGroupAddress:
            {
                uint16_t startAddress;
                uint16_t endAddress;
                popWord(startAddress, &data[2]);
                popWord(endAddress, &data[4]);
                resultData[0] = statusClearSetGroupAddress(startAddress, endAddress, true) ? ReturnCodes::Success : ReturnCodes::GenericError;
                resultData[1] = srvId;
                pushWord(startAddress, &resultData[2]);
                pushWord(endAddress, &resultData[4]);
                resultLength = 6;
                return;
            }
        }
    }

    // We should not get here
    resultData[0] = ReturnCodes::GenericError;
    resultData[1] = srvId;
    resultLength = 2;
}

void RouterObject::functionRfEnableSbc(bool isCommand, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
    if (isCommand)
    {
        _rfSbcRoutingEnabled = (data[0] == 1) ? true : false;
    }

    resultData[0] = ReturnCodes::Success;
    resultData[1] = _rfSbcRoutingEnabled ? 1 : 0;
    resultLength = 2;
}

bool RouterObject::isRfSbcRoutingEnabled()
{
#ifdef KNX_LOG_COUPLER
    print("RouterObject::isRfSbcRoutingEnabled ");
    println(_rfSbcRoutingEnabled);
#endif
    return _rfSbcRoutingEnabled;
}

// 03_05_01 4.5.16.1.2/4.5.16.1.3: octet 10 is reserved, octet 11 carries the ServiceID and octet 12 the
// ServiceInfo, so data[0] is the reserved octet and the mode sits in data[2]. The write response repeats
// the ServiceID and does NOT report the resulting mode (NOTE 22); only the read response appends it.
void RouterObject::functionIpEnableSbc(bool isCommand, uint8_t* data, uint8_t length, uint8_t* resultData, uint8_t& resultLength)
{
#ifdef KNX_LOG_COUPLER
    print("RouterObject::functionIpEnableSbc ");
    print(isCommand);
    printHex(" ", data, length);
#endif

    if (length < 2) // no ServiceID to echo back
    {
        resultData[0] = ReturnCodes::DataVoid;
        resultData[1] = 0;
        resultLength = 2;
        return;
    }

    const uint8_t serviceId = data[1];

    if (serviceId != 0) // the only defined Read- and WriteServiceID
    {
        resultData[0] = ReturnCodes::InvalidCommand;
        resultData[1] = serviceId;
        resultLength = 2;
        return;
    }

    if (isCommand)
    {
        // Table 30: an unsupported ServiceInfo value is E_DATA_VOID
        if (length < 3 || data[2] > 1)
        {
            resultData[0] = ReturnCodes::DataVoid;
            resultData[1] = serviceId;
            resultLength = 2;
            return;
        }

        // Broadcast routing locked in either direction: the mode cannot take effect.
        if (data[2] == 1)
        {
            uint8_t mainLc = 0;
            uint8_t subLc = 0;
            const Property* mainProp = property(PID_MAIN_LCCONFIG);
            const Property* subProp = property(PID_SUB_LCCONFIG);
            if (mainProp != nullptr)
                mainProp->read(mainLc);
            if (subProp != nullptr)
                subProp->read(subLc);
            if ((mainLc | subLc) & LCCONFIG::BROADCAST_LOCK)
            {
                resultData[0] = ReturnCodes::ImpossibleCommand;
                resultData[1] = serviceId;
                resultLength = 2;
                return;
            }
        }

        setIpSbcRouting(data[2] == 1);
        resultData[0] = ReturnCodes::Success;
        resultData[1] = serviceId;
        resultLength = 2;
        return;
    }

    resultData[0] = ReturnCodes::Success;
    resultData[1] = serviceId;
    resultData[2] = isIpSbcRoutingEnabled() ? 1 : 0;
    resultLength = 3;
}

// A deadline of 0 means disabled; millis() + timeout can legitimately be 0 after a wrap, so that one
// value is pushed by a millisecond instead of turning the mode off.
void RouterObject::setIpSbcRouting(bool enable)
{
    if (!enable)
    {
        _ipSbcRoutingUntil = 0;
        return;
    }

    _ipSbcRoutingUntil = millis() + kIpSbcRoutingTimeoutMs;

    if (_ipSbcRoutingUntil == 0)
        _ipSbcRoutingUntil = 1;
}

bool RouterObject::isIpSbcRoutingEnabled()
{
    if (_ipSbcRoutingUntil == 0)
        return false;

    if ((int32_t)(millis() - _ipSbcRoutingUntil) >= 0)
    {
        _ipSbcRoutingUntil = 0;
        return false;
    }

    return true;
}

void RouterObject::beforeStateChange(LoadState& newState)
{
#ifdef KNX_LOG_COUPLER
    println("RouterObject::beforeStateChange");
#endif
    if (newState != LS_LOADED)
        return;
}

// Same rule the per-address check uses: without PID_FILTER_TABLE_USE (coupler models other than 20)
// the table is always in use; with it, bit 0 decides.
bool RouterObject::filterTableInUse()
{
    if (loadState() != LS_LOADED)
        return false;

    uint8_t filterTableUse = 0x01;
    Property* propFilterTableUse = property(PID_FILTER_TABLE_USE);
    if (propFilterTableUse)
        if (propFilterTableUse->read(filterTableUse) == 0)
            return false;
    return (filterTableUse & 0x01) == 1;
}

bool RouterObject::isGroupAddressInFilterTable(uint16_t groupAddress)
{
    if (loadState() != LS_LOADED)
        return false;

    uint8_t filterTableUse = 0x01;
    Property* propFilterTableUse = property(PID_FILTER_TABLE_USE);
    if(propFilterTableUse) // check if property PID_FILTER_TABLE_USE exists (only coupler 20), if not, ignore this
        if (propFilterTableUse->read(filterTableUse) == 0)  // check if property PID_FILTER_TABLE_USE is empty, if so, return false
            return false;

    if ((filterTableUse&0x01) == 1)
    {
        uint8_t* filterTable = data();
        // octet_address = GA_value div 8
        // bit_position = GA_value mod 8
        uint16_t octetAddress = groupAddress / 8;
        uint8_t bitPosition = groupAddress % 8;

        // The group address span needs 8192 octets, which a 091A build allocates in full; a table loaded
        // shorter than that (Coupler 2.0) would be read past its block, like the status services were
        // before filterTableOctets() capped them.
        if (octetAddress >= filterTableOctets())
            return false;

        if(filterTable)
            return (filterTable[octetAddress] & (1 << bitPosition)) == (1 << bitPosition);
        else
        {
            println("RouterObject::isGroupAddressInFilterTable filterTable is NULL");
            return false;
        }
    }

    return false;
}

#ifdef KNX_ACCESS_POLICY
AccessPolicy RouterObject::accessPolicy(PropertyID id) const
{
    // AN193 2.2.4.6 p.12, Object Type 6; every other property 3FF/0CC
    if (id == PID_MEDIUM_STATUS || id == PID_MAX_APDU_LENGTH_ROUTER)
        return Policy::Info;
#ifdef KNX_SEGMENT_COUPLER
    if (id == PID_SEGMENT_STATUS)
        return Policy::Info; // AN195 2.4.2.4 p.26: 3FF/1FF
#endif
#ifdef KNX_SECURITY_PROXY
    // AN192 2.3.1.1 p.22, 2.3.1.2 p.24: 3FF/00C; PID 83 and 84 keep 3FF/0CC (2.3.1.3 p.26, 2.3.1.4 p.35)
    if (id == PID_PTP_CONFIG || id == PID_BC_CONFIG)
        return Policy::ToolOnSec;
    // AN193 2.2.4.6 p.12: 00C/00C, the table holds keys
    if (id == PID_SECURITY_PROXY_GRP_KEY_TABLE)
        return Policy::ToolOnly;
#endif
    return Policy::Default;
}
#endif

#ifdef KNX_IS_ROUTER
uint8_t RouterObject::couplServControl()
{
    uint8_t value = 0;
    Property* prop = property(PID_COUPLER_SERVICES_CONTROL);
    if (prop != nullptr)
        prop->read(value);
    return value;
}

void RouterObject::resetCouplServControl()
{
    Property* prop = property(PID_COUPLER_SERVICES_CONTROL);
    if (prop != nullptr)
        prop->write((uint8_t)kSnaRead);
}

const uint8_t* RouterObject::restoreLegacy(const uint8_t* buffer)
{
    if (_couplServ == nullptr)
        return restore(buffer);
    CouplServControlProperty* prop = static_cast<CouplServControlProperty*>(_couplServ);
    prop->absentInImage = true;
    buffer = restore(buffer);
    prop->absentInImage = false;
    return buffer;
}

uint16_t RouterObject::saveSizeBefore57()
{
    return saveSize() - (_couplServ != nullptr ? _couplServ->saveSize() : 0);
}

/** @brief InterfaceObject::layoutTag() without the PID 57 record. */
uint32_t RouterObject::layoutTagBefore57()
{
    uint32_t tag = 2166136261u; // FNV-1a offset basis
    for (int i = 0; i < _propertyCount; i++)
    {
        Property* prop = _properties[i];
        if (prop == _couplServ || !prop->WriteEnable() || prop->saveSize() == 0)
            continue;
        tag = fnv1aWord(tag, (uint16_t)prop->Id());
        tag = fnv1aWord(tag, prop->MaxElements());
        tag = fnv1aWord(tag, prop->ElementSize());
    }
    return tag;
}
#endif
