// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <IOKit/IOCommand.h>
#include <IOKit/IOEventSource.h>
#include <IOKit/IOService.h>
#include <net/kpi_interface.h>

// 25G332 x86_64. Underscored slots preserve inheritance order. KC method names alone do not establish callable signatures.
struct ifnet_init_eparams;
struct sockaddr_dl;
class IOSkywalkPacketBufferPool;
class IOSkywalkPacketDescriptor;
class IOSkywalkPacketQueue;
class IOSkywalkPacket;
class IOSkywalkNetworkPacket;

class IOSkywalkInterface : public IOService {
    OSDeclareAbstractStructors(IOSkywalkInterface)
    [[maybe_unused]] uint8_t reservedIOSkywalkInterface[0xb0 - sizeof(IOService)];
public:
    void free() override;
    bool init(OSDictionary *) override;
    bool willTerminate(IOService *, IOOptionBits) override;
    bool didTerminate(IOService *, IOOptionBits, bool *) override;
    bool handleOpen(IOService *, IOOptionBits, void *) override;
    void handleClose(IOService *, IOOptionBits) override;
    bool handleIsOpen(const IOService *) const override;
    virtual IOReturn enable(unsigned int) = 0;
    virtual IOReturn disable(unsigned int) = 0;
private:
    virtual void _abi_0860() __asm__("__ZN18IOSkywalkInterface21clientConnectWithTaskEP4taskP9IOServicej");
    virtual void _abi_0868() __asm__("__ZN18IOSkywalkInterface16clientDisconnectEP9IOServicej");
    virtual void _abi_0870() __asm__("__ZN18IOSkywalkInterface13isTerminatingEv");
    virtual void _abi_0878() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface0Ev");
    virtual void _abi_0880() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface1Ev");
    virtual void _abi_0888() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface2Ev");
    virtual void _abi_0890() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface3Ev");
    virtual void _abi_0898() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface4Ev");
    virtual void _abi_08a0() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface5Ev");
    virtual void _abi_08a8() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface6Ev");
    virtual void _abi_08b0() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface7Ev");
    virtual void _abi_08b8() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface8Ev");
    virtual void _abi_08c0() __asm__("__ZN18IOSkywalkInterface28_RESERVEDIOSkywalkInterface9Ev");
    virtual void _abi_08c8() __asm__("__ZN18IOSkywalkInterface29_RESERVEDIOSkywalkInterface10Ev");
};
static_assert(sizeof(IOSkywalkInterface)==0xb0);

class IOSkywalkNetworkInterface : public IOSkywalkInterface {
    OSDeclareAbstractStructors(IOSkywalkNetworkInterface)
public:
    // Registration fills this record and deregistration clears it. Borrow it only until the command gate exits.
    struct Expansion { const void *fRegistrationInfo; };
private:
    [[maybe_unused]] uint8_t reservedNetwork[16];
public:
    Expansion *mExpansionData;
private:
    [[maybe_unused]] uint8_t networkTail[24];
public:
    void setFastlaneCapable(bool);
    void reportLinkStatus(unsigned, unsigned);
    void free() override;
    bool init(OSDictionary *) override;
    bool willTerminate(IOService *, IOOptionBits) override;
    void stop(IOService *) override;
    void joinPMtree(IOService *) override;
    IOReturn setAggressiveness(unsigned long, unsigned long) override;
    IOReturn enable(unsigned int) override;
    IOReturn disable(unsigned int) override;
private:
    virtual void _abi_08d0() __asm__("__ZN25IOSkywalkNetworkInterface39registerNetworkInterfaceWithLogicalLinkEPKNS_16RegistrationInfoEP20IOSkywalkLogicalLinkP25IOSkywalkPacketBufferPoolS6_j");
    virtual void _abi_08d8() __asm__("__ZN25IOSkywalkNetworkInterface21deregisterLogicalLinkEv");
public:
    virtual IOReturn initBSDInterfaceParameters(ifnet_init_eparams*, sockaddr_dl**) = 0;
    virtual IOReturn prepareBSDInterface(__ifnet*, unsigned int);
    virtual void finalizeBSDInterface(__ifnet*, unsigned int);
    virtual ifnet_t getBSDInterface() const;
private:
    virtual void _abi_0900() __asm__("__ZN25IOSkywalkNetworkInterface10setBSDNameEPKc");
    virtual void _abi_0908() __asm__("__ZNK25IOSkywalkNetworkInterface10getBSDNameEv");
    virtual void _abi_0910() __asm__("__ZN25IOSkywalkNetworkInterface17processBSDCommandEP7__ifnetjPv");
    virtual void _abi_0918() __asm__("__ZN25IOSkywalkNetworkInterface23processInterfaceCommandEP5ifdrv");
    virtual void _abi_0920() __asm__("__ZN25IOSkywalkNetworkInterface23interfaceAdvisoryEnableEb");
    virtual void _abi_0928() __asm__("__ZN25IOSkywalkNetworkInterface17setRxFlowSteeringEjP31ifnet_traffic_descriptor_commonj");
    virtual void _abi_0930() __asm__("__ZN25IOSkywalkNetworkInterface18setInterfaceEnableEb");
public:
    virtual void setRunningState(bool);
private:
    virtual void _abi_0940() __asm__("__ZN25IOSkywalkNetworkInterface17handleChosenMediaEj");
    virtual void _abi_0948() __asm__("__ZN25IOSkywalkNetworkInterface22getSupportedMediaArrayEPjS0_");
    virtual void _abi_0950() __asm__("__ZN25IOSkywalkNetworkInterface16getPacketTapInfoEPjS0_");
    virtual void _abi_0958() __asm__("__ZNK25IOSkywalkNetworkInterface22getUnsentDataByteCountEPjS0_j");
    virtual void _abi_0960() __asm__("__ZN25IOSkywalkNetworkInterface21getSupportedWakeFlagsEPj");
    virtual void _abi_0968() __asm__("__ZN25IOSkywalkNetworkInterface17enableNetworkWakeEj");
    virtual void _abi_0970() __asm__("__ZNK25IOSkywalkNetworkInterface25calculateRingSizeForQueueEPK20IOSkywalkPacketQueuePj");
    virtual void _abi_0978() __asm__("__ZN25IOSkywalkNetworkInterface18getMaxTransferUnitEv");
    virtual void _abi_0980() __asm__("__ZN25IOSkywalkNetworkInterface18setMaxTransferUnitEj");
    virtual void _abi_0988() __asm__("__ZN25IOSkywalkNetworkInterface16getMinPacketSizeEv");
    virtual void _abi_0990() __asm__("__ZN25IOSkywalkNetworkInterface18getHardwareAssistsEv");
    virtual void _abi_0998() __asm__("__ZN25IOSkywalkNetworkInterface18setHardwareAssistsEjj");
    virtual void _abi_09a0() __asm__("__ZN25IOSkywalkNetworkInterface18getInterfaceFamilyEv");
    virtual void _abi_09a8() __asm__("__ZN25IOSkywalkNetworkInterface21getInterfaceSubFamilyEv");
    virtual void _abi_09b0() __asm__("__ZN25IOSkywalkNetworkInterface15getInitialMediaEv");
    virtual void _abi_09b8() __asm__("__ZN25IOSkywalkNetworkInterface15getFeatureFlagsEv");
    virtual void _abi_09c0() __asm__("__ZN25IOSkywalkNetworkInterface15getTxDataOffsetEv");
    virtual void _abi_09c8() __asm__("__ZN25IOSkywalkNetworkInterface21captureInterfaceStateEj");
    virtual void _abi_09d0() __asm__("__ZN25IOSkywalkNetworkInterface21restoreInterfaceStateEj");
    virtual void _abi_09d8() __asm__("__ZN25IOSkywalkNetworkInterface6setMTUEj");
    virtual void _abi_09e0() __asm__("__ZN25IOSkywalkNetworkInterface6bpfTapEjj");
    virtual void _abi_09e8() __asm__("__ZN25IOSkywalkNetworkInterface16getBSDNamePrefixEv");
    virtual void _abi_09f0() __asm__("__ZN25IOSkywalkNetworkInterface16getBSDUnitNumberEv");
    virtual void _abi_09f8() __asm__("__ZN25IOSkywalkNetworkInterface17classNameOverrideEv");
public:
    virtual void deferBSDAttach(bool);
private:
    virtual void _abi_0a08() __asm__("__ZN25IOSkywalkNetworkInterface24reportDetailedLinkStatusEPK14if_link_status");
    virtual void _abi_0a10() __asm__("__ZN25IOSkywalkNetworkInterface13getTSOOptionsEPNS_19IOSkywalkTSOOptionsE");
    virtual void _abi_0a18() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface0Ev");
    virtual void _abi_0a20() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface1Ev");
    virtual void _abi_0a28() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface2Ev");
    virtual void _abi_0a30() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface3Ev");
    virtual void _abi_0a38() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface4Ev");
    virtual void _abi_0a40() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface5Ev");
    virtual void _abi_0a48() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface6Ev");
    virtual void _abi_0a50() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface7Ev");
    virtual void _abi_0a58() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface8Ev");
    virtual void _abi_0a60() __asm__("__ZN25IOSkywalkNetworkInterface35_RESERVEDIOSkywalkNetworkInterface9Ev");
};
static_assert(sizeof(IOSkywalkNetworkInterface)==0xe0);

class IOSkywalkEthernetInterface : public IOSkywalkNetworkInterface {
    OSDeclareAbstractStructors(IOSkywalkEthernetInterface)
public:
    struct RegistrationInfo { alignas(8) uint8_t bytes[0x130]; };
private:
    [[maybe_unused]] uint8_t reservedEthernet[56];
public:
    Expansion *mExpansionData2;
    bool initRegistrationInfo(RegistrationInfo *, unsigned, unsigned long);
    IOReturn registerEthernetInterface(const RegistrationInfo *, IOSkywalkPacketQueue **, unsigned,
                                       IOSkywalkPacketBufferPool *, IOSkywalkPacketBufferPool *, unsigned);
    IOReturn deregisterEthernetInterface(unsigned);
    void free() override;
    bool init(OSDictionary *) override;
    IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) override;
    IOReturn setPowerState(unsigned long, IOService *) override;
    IOReturn enable(unsigned int) override;
    IOReturn initBSDInterfaceParameters(ifnet_init_eparams*, sockaddr_dl**) override;
    IOReturn prepareBSDInterface(__ifnet*, unsigned int) override;
private:
    virtual void _abi_0910() __asm__("__ZN26IOSkywalkEthernetInterface17processBSDCommandEP7__ifnetjPv") override;
    virtual void _abi_0950() __asm__("__ZN26IOSkywalkEthernetInterface16getPacketTapInfoEPjS0_") override;
    virtual void _abi_0968() __asm__("__ZN26IOSkywalkEthernetInterface17enableNetworkWakeEj") override;
    virtual void _abi_0978() __asm__("__ZN26IOSkywalkEthernetInterface18getMaxTransferUnitEv") override;
    virtual void _abi_0988() __asm__("__ZN26IOSkywalkEthernetInterface16getMinPacketSizeEv") override;
    virtual void _abi_09a0() __asm__("__ZN26IOSkywalkEthernetInterface18getInterfaceFamilyEv") override;
    virtual void _abi_09a8() __asm__("__ZN26IOSkywalkEthernetInterface21getInterfaceSubFamilyEv") override;
    virtual void _abi_09b0() __asm__("__ZN26IOSkywalkEthernetInterface15getInitialMediaEv") override;
    virtual void _abi_09e8() __asm__("__ZN26IOSkywalkEthernetInterface16getBSDNamePrefixEv") override;
    virtual void _abi_0a68() __asm__("__ZN26IOSkywalkEthernetInterface18getHardwareAddressEP10ether_addr");
    virtual void _abi_0a70() __asm__("__ZN26IOSkywalkEthernetInterface18setHardwareAddressEP10ether_addr");
    virtual void _abi_0a78() __asm__("__ZN26IOSkywalkEthernetInterface19setLinkLayerAddressEP10ether_addr");
    virtual void _abi_0a80() __asm__("__ZN26IOSkywalkEthernetInterface24configureMulticastFilterEjPK10ether_addrj");
    virtual void _abi_0a88() __asm__("__ZN26IOSkywalkEthernetInterface21setMulticastAddressesEPK10ether_addrj");
    virtual void _abi_0a90() __asm__("__ZN26IOSkywalkEthernetInterface25setAllMulticastModeEnableEb");
    virtual void _abi_0a98() __asm__("__ZN26IOSkywalkEthernetInterface24setPromiscuousModeEnableEbj");
    virtual void _abi_0aa0() __asm__("__ZN26IOSkywalkEthernetInterface20reportNicProxyLimitsE22nicproxy_limits_info_s");
    virtual void _abi_0aa8() __asm__("__ZN26IOSkywalkEthernetInterface20hwConfigNicProxyDataEP15nicproxy_info_s");
    virtual void _abi_0ab0() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface0Ev");
    virtual void _abi_0ab8() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface1Ev");
    virtual void _abi_0ac0() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface2Ev");
    virtual void _abi_0ac8() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface3Ev");
    virtual void _abi_0ad0() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface4Ev");
    virtual void _abi_0ad8() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface5Ev");
    virtual void _abi_0ae0() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface6Ev");
    virtual void _abi_0ae8() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface7Ev");
    virtual void _abi_0af0() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface8Ev");
    virtual void _abi_0af8() __asm__("__ZN26IOSkywalkEthernetInterface36_RESERVEDIOSkywalkEthernetInterface9Ev");
    virtual void _abi_0b00() __asm__("__ZN26IOSkywalkEthernetInterface37_RESERVEDIOSkywalkEthernetInterface10Ev");
};
static_assert(sizeof(IOSkywalkEthernetInterface)==0x120);

class IOSkywalkPacketBufferPool : public OSObject {
    OSDeclareAbstractStructors(IOSkywalkPacketBufferPool)
    [[maybe_unused]] uint8_t reservedIOSkywalkPacketBufferPool[0xc0 - sizeof(OSObject)];
public:
    // The pool owns descriptors. Return allocations to the same pool.
    struct PoolOptions {
        unsigned packets, buffers, bytesPerBuffer, buffersPerPacket, bytesPerSegment, flags;
        uint64_t reserved;
    };
    static_assert(sizeof(PoolOptions)==32);
    static IOSkywalkPacketBufferPool *withName(const char *, OSObject *, unsigned, const PoolOptions *);
    using OSObject::taggedRelease;
    void taggedRelease(const void *) const override;
    void free() override;
private:
    virtual void _abi_0118() __asm__("__ZN25IOSkywalkPacketBufferPool12initWithNameEPKcPvjPKNS_11PoolOptionsE");
public:
    virtual bool initWithName(char const*, OSObject*, unsigned int, const PoolOptions *);
private:
    virtual void _abi_0128() __asm__("__ZN25IOSkywalkPacketBufferPool14allocatePacketEPP15IOSkywalkPacketj");
public:
    virtual IOReturn allocatePacket(unsigned int, IOSkywalkPacket**, unsigned int);
private:
    virtual void _abi_0138() __asm__("__ZN25IOSkywalkPacketBufferPool15allocatePacketsEjPjPP15IOSkywalkPacketj");
public:
    virtual void deallocatePacket(IOSkywalkPacket*);
private:
    virtual void _abi_0148() __asm__("__ZN25IOSkywalkPacketBufferPool17deallocatePacketsEPP15IOSkywalkPacketj");
    virtual void _abi_0150() __asm__("__ZN25IOSkywalkPacketBufferPool20deallocatePacketListEP15IOSkywalkPacket");
    virtual void _abi_0158() __asm__("__ZN25IOSkywalkPacketBufferPool21deallocatePacketChainEy");
    virtual void _abi_0160() __asm__("__ZN25IOSkywalkPacketBufferPool20allocatePacketBufferEPP21IOSkywalkPacketBufferj");
    virtual void _abi_0168() __asm__("__ZN25IOSkywalkPacketBufferPool21allocatePacketBuffersEPjPP21IOSkywalkPacketBufferj");
    virtual void _abi_0170() __asm__("__ZN25IOSkywalkPacketBufferPool22deallocatePacketBufferEP21IOSkywalkPacketBuffer");
    virtual void _abi_0178() __asm__("__ZN25IOSkywalkPacketBufferPool23deallocatePacketBuffersEPP21IOSkywalkPacketBufferj");
public:
    virtual IOReturn newPacket(IOSkywalkPacketDescriptor*, IOSkywalkPacket**);
private:
    virtual void _abi_0188() __asm__("__ZN25IOSkywalkPacketBufferPool15newPacketBufferEP31IOSkywalkPacketBufferDescriptorPP21IOSkywalkPacketBuffer");
    virtual void _abi_0190() __asm__("__ZN25IOSkywalkPacketBufferPool16newMemorySegmentEP32IOSkywalkMemorySegmentDescriptorPP22IOSkywalkMemorySegment");
};
static_assert(sizeof(IOSkywalkPacketBufferPool)==0xc0);

class IOSkywalkPacket : public IOCommand {
    OSDeclareAbstractStructors(IOSkywalkPacket)
    [[maybe_unused]] uint8_t reservedIOSkywalkPacket[0x70 - sizeof(IOCommand)];
public:
    void free() override;
    virtual bool initWithPool(IOSkywalkPacketBufferPool*, IOSkywalkPacketDescriptor*, unsigned int);
private:
    virtual void _abi_0120() __asm__("__ZNK15IOSkywalkPacket16getPacketBuffersEPP21IOSkywalkPacketBufferj");
public:
    virtual unsigned getPacketBufferCount() const;
private:
    virtual void _abi_0130() __asm__("__ZNK15IOSkywalkPacket19getMemoryDescriptorEv");
public:
    virtual IOReturn setDataLength(unsigned int);
    virtual unsigned getDataLength() const;
private:
    virtual void _abi_0148() __asm__("__ZN15IOSkywalkPacket13setDataOffsetEt");
public:
    virtual unsigned short getDataOffset() const;
private:
    virtual void _abi_0158() __asm__("__ZN15IOSkywalkPacket22setDataOffsetAndLengthEtj");
    virtual void _abi_0160() __asm__("__ZN15IOSkywalkPacket10setDataOffEx");
    virtual void _abi_0168() __asm__("__ZNK15IOSkywalkPacket10getDataOffEv");
    virtual void _abi_0170() __asm__("__ZN15IOSkywalkPacket16setDataOffAndLenExm");
public:
    virtual uintptr_t getDataVirtualAddress() const;
private:
    virtual void _abi_0180() __asm__("__ZNK15IOSkywalkPacket23getDataIOVirtualAddressEv");
public:
    virtual IOReturn prepareWithQueue(IOSkywalkPacketQueue*, unsigned int, unsigned int);
private:
    virtual void _abi_0190() __asm__("__ZN15IOSkywalkPacket7prepareEP20IOSkywalkPacketQueueyj");
public:
    virtual IOReturn completeWithQueue(IOSkywalkPacketQueue*, unsigned int, unsigned int);
private:
    virtual void _abi_01a0() __asm__("__ZN15IOSkywalkPacket8completeEP20IOSkywalkPacketQueuej");
    virtual void _abi_01a8() __asm__("__ZNK15IOSkywalkPacket13getPacketTypeEv");
    virtual void _abi_01b0() __asm__("__ZN15IOSkywalkPacket11setWakeFlagEv");
    virtual void _abi_01b8() __asm__("__ZNK15IOSkywalkPacket10getTraceIDEv");
    virtual void _abi_01c0() __asm__("__ZN15IOSkywalkPacket10setTraceIDEj");
    virtual void _abi_01c8() __asm__("__ZN15IOSkywalkPacket10traceEventEj");
    virtual void _abi_01d0() __asm__("__ZNK15IOSkywalkPacket16generateTraceTagEP20IOSkywalkPacketQueue");
    virtual void _abi_01d8() __asm__("__ZN15IOSkywalkPacket23acquireWithPacketHandleEyj");
    virtual void _abi_01e0() __asm__("__ZN15IOSkywalkPacket13disposePacketEv");
};
static_assert(sizeof(IOSkywalkPacket)==0x70);

class IOSkywalkNetworkPacket : public IOSkywalkPacket {
    OSDeclareAbstractStructors(IOSkywalkNetworkPacket)
    [[maybe_unused]] uint8_t reservedIOSkywalkNetworkPacket[0x78 - sizeof(IOSkywalkPacket)];
public:
    IOReturn setHeadroom(unsigned char);
    IOReturn setLinkHeaderLength(unsigned char);
private:
    virtual void _abi_01a8() __asm__("__ZNK22IOSkywalkNetworkPacket13getPacketTypeEv") override;
    virtual void _abi_01b0() __asm__("__ZN22IOSkywalkNetworkPacket11setWakeFlagEv") override;
    virtual void _abi_01b8() __asm__("__ZNK22IOSkywalkNetworkPacket10getTraceIDEv") override;
    virtual void _abi_01c0() __asm__("__ZN22IOSkywalkNetworkPacket10setTraceIDEj") override;
    virtual void _abi_01c8() __asm__("__ZN22IOSkywalkNetworkPacket10traceEventEj") override;
};
static_assert(sizeof(IOSkywalkNetworkPacket)==0x78);

// The factory returns a retained event source. Remove it from the work loop before releasing the queue and pool.
class IOSkywalkPacketQueue : public IOEventSource {
    OSDeclareAbstractStructors(IOSkywalkPacketQueue)
    [[maybe_unused]] uint8_t reservedPacket[0xd8 - sizeof(IOEventSource)];
private:
    virtual void _abi_01b8() __asm__("__ZN20IOSkywalkPacketQueue10initializeEPv");
    virtual void _abi_01c0() __asm__("__ZN20IOSkywalkPacketQueue8finalizeEv");
    virtual void _abi_01c8() __asm__("__ZN20IOSkywalkPacketQueue11synchronizeEj");
    virtual void _abi_01d0() __asm__("__ZN20IOSkywalkPacketQueue16packetSubmissionEPyPjS1_");
    virtual void _abi_01d8() __asm__("__ZN20IOSkywalkPacketQueue16packetSubmissionEb");
    virtual void _abi_01e0() __asm__("__ZN20IOSkywalkPacketQueue16sendNotificationEj");
    virtual void _abi_01e8() __asm__("__ZNK20IOSkywalkPacketQueue19getPacketBufferPoolEv");
    virtual void _abi_01f0() __asm__("__ZN20IOSkywalkPacketQueue19setPacketBufferPoolEP25IOSkywalkPacketBufferPool");
    virtual void _abi_01f8() = 0;
    virtual void _abi_0200() __asm__("__ZNK20IOSkywalkPacketQueue20getPacketBufferCountEv");
    virtual void _abi_0208() __asm__("__ZNK20IOSkywalkPacketQueue12getFreeSpaceEv");
    virtual void _abi_0210() __asm__("__ZN20IOSkywalkPacketQueue15setPacketPollerEP21IOSkywalkPacketPoller");
    virtual void _abi_0218() __asm__("__ZN20IOSkywalkPacketQueue14performCommandEjPvm");
    virtual void _abi_0220() __asm__("__ZN20IOSkywalkPacketQueue16packetCompletionEP15IOSkywalkPacketPS_j");
    virtual void _abi_0228() __asm__("__ZN20IOSkywalkPacketQueue16bufferCompletionEP21IOSkywalkPacketBufferPS_j");
    virtual void _abi_0230() __asm__("__ZN20IOSkywalkPacketQueue12initWithPoolEP25IOSkywalkPacketBufferPooljjjjP8OSObjectPFvS3_zEPv");
    virtual void _abi_0238() __asm__("__ZN20IOSkywalkPacketQueue16packetCompletionEjjb");
    virtual void _abi_0240() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue0Ev");
    virtual void _abi_0248() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue1Ev");
    virtual void _abi_0250() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue2Ev");
    virtual void _abi_0258() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue3Ev");
    virtual void _abi_0260() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue4Ev");
    virtual void _abi_0268() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue5Ev");
    virtual void _abi_0270() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue6Ev");
    virtual void _abi_0278() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue7Ev");
    virtual void _abi_0280() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue8Ev");
    virtual void _abi_0288() __asm__("__ZN20IOSkywalkPacketQueue30_RESERVEDIOSkywalkPacketQueue9Ev");
    virtual void _abi_0290() __asm__("__ZN20IOSkywalkPacketQueue31_RESERVEDIOSkywalkPacketQueue10Ev");
public:
    OSObject *getQueueSet();
    IOSkywalkInterface *getInterface() const;
};
static_assert(sizeof(IOSkywalkPacketQueue)==0xd8);
class IOSkywalkTxSubmissionQueue : public IOSkywalkPacketQueue {
    OSDeclareAbstractStructors(IOSkywalkTxSubmissionQueue)
    [[maybe_unused]] uint8_t reservedTxSubmission[0x168 - sizeof(IOSkywalkPacketQueue)];
public:
    using Callback = unsigned (*)(OSObject *, IOSkywalkTxSubmissionQueue *, IOSkywalkPacket *const *, unsigned, void *);
    static IOSkywalkTxSubmissionQueue *withPool(IOSkywalkPacketBufferPool *, unsigned, unsigned,
                                      OSObject *, Callback, void *, unsigned);
    virtual IOReturn requestDequeue(void *, unsigned);
};
static_assert(sizeof(IOSkywalkTxSubmissionQueue)==0x168);
class IOSkywalkTxCompletionQueue : public IOSkywalkPacketQueue {
    OSDeclareAbstractStructors(IOSkywalkTxCompletionQueue)
    [[maybe_unused]] uint8_t reservedTxCompletion[0x138 - sizeof(IOSkywalkPacketQueue)];
private:
    virtual void _abi_0298() __asm__("__ZN26IOSkywalkTxCompletionQueue14requestEnqueueEPvj");
public:
    using Callback = unsigned (*)(OSObject *, IOSkywalkTxCompletionQueue *, IOSkywalkPacket **, unsigned, void *);
    static IOSkywalkTxCompletionQueue *withPool(IOSkywalkPacketBufferPool *, unsigned, unsigned,
                                      OSObject *, Callback, void *, unsigned);
    virtual IOReturn enqueuePackets(IOSkywalkPacket *const *, unsigned, unsigned);
};
static_assert(sizeof(IOSkywalkTxCompletionQueue)==0x138);
class IOSkywalkRxSubmissionQueue : public IOSkywalkPacketQueue {
    OSDeclareAbstractStructors(IOSkywalkRxSubmissionQueue)
    [[maybe_unused]] uint8_t reservedRxSubmission[0x150 - sizeof(IOSkywalkPacketQueue)];
public:
    using Callback = unsigned (*)(OSObject *, IOSkywalkRxSubmissionQueue *, IOSkywalkPacket *const *, unsigned, void *);
    static IOSkywalkRxSubmissionQueue *withPool(IOSkywalkPacketBufferPool *, unsigned, unsigned, unsigned,
                                      OSObject *, Callback, void *, unsigned);
};
static_assert(sizeof(IOSkywalkRxSubmissionQueue)==0x150);
class IOSkywalkRxCompletionQueue : public IOSkywalkPacketQueue {
    OSDeclareAbstractStructors(IOSkywalkRxCompletionQueue)
    [[maybe_unused]] uint8_t reservedRxCompletion[0x138 - sizeof(IOSkywalkPacketQueue)];
private:
    virtual void _abi_0298() __asm__("__ZN26IOSkywalkRxCompletionQueue14requestEnqueueEPvj");
public:
    using Callback = unsigned (*)(OSObject *, IOSkywalkRxCompletionQueue *, IOSkywalkPacket **, unsigned, void *);
    static IOSkywalkRxCompletionQueue *withPool(IOSkywalkPacketBufferPool *, unsigned, unsigned,
                                      OSObject *, Callback, void *, unsigned);
    virtual IOReturn enqueuePackets(IOSkywalkPacket *const *, unsigned, unsigned);
};
static_assert(sizeof(IOSkywalkRxCompletionQueue)==0x138);
