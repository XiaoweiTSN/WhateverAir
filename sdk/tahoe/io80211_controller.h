// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "apple80211_wire.h"
#include "corecapture.h"
#include "skywalk.h"
#include <IOKit/network/IOEthernetController.h>
#include <net/ethernet.h>

class IO80211VirtualInterface;
class IO80211SkywalkInterface;
class IO80211BufferPool;
class IO80211PeerManager;

// The controller lends these objects. The gate calls actions synchronously and PostOffice copies accepted messages.
class IO80211CommandGate : public OSObject {
    OSDeclareAbstractStructors(IO80211CommandGate)
    [[maybe_unused]] void *state;
private:
    virtual void _abi_0118() __asm__("__ZN18IO80211CommandGate9runActionEPFiP8OSObjectPvS2_S2_S2_ES2_S2_S2_S2_");
public:
    using Action = IOReturn (*)(OSObject *, void *, void *, void *, void *);
    virtual IOReturn runAction(OSObject *, Action, void *, void *, void *, void *);
};
class IO80211PostOffice : public OSObject {
    OSDeclareAbstractStructors(IO80211PostOffice)
    [[maybe_unused]] void *state;
private:
    virtual void _abi_0118() __asm__("__ZN17IO80211PostOffice14initWithParamsEP16IO80211WorkQueue");
public:
    virtual IOReturn sendMail(IO80211SkywalkInterface *, unsigned, void *, unsigned long, bool);
};

// Monitor snapshots are read-only. Do not retain pointers into monitor state.
class IO80211InterfaceMonitor : public OSObject {
    OSDeclareAbstractStructors(IO80211InterfaceMonitor)
    [[maybe_unused]] void *state;
public:
    uint64_t getOutputBEPackets();
    uint64_t getOutputBKPackets();
    uint64_t getOutputVIPackets();
    uint64_t getOutputVOPackets();
    uint64_t getInputPackets();
    uint64_t getOutputBEBytes();
    uint64_t getOutputBKBytes();
    uint64_t getOutputVIBytes();
    uint64_t getOutputVOBytes();
    uint64_t getInputBytes();
    uint64_t getLinkRate();
    uint64_t getEffectiveLinkRate();
    uint64_t getEffectiveDataTransferRate();
};

class IO80211NetworkPacket;

// The factory initializes the object. Gated callbacks run on system queues without private threads.
class IO80211WorkQueue : public IOWorkLoop {
    OSDeclareAbstractStructors(IO80211WorkQueue)
    [[maybe_unused]] uint8_t state[0x50-sizeof(IOWorkLoop)];
public:
    static IO80211WorkQueue *workQueue();
};
static_assert(sizeof(IO80211WorkQueue)==0x50);

class IO80211Controller : public IOEthernetController {
    OSDeclareAbstractStructors(IO80211Controller)
    // 25G332 implements two reserved base slots. These placeholders anchor the layout and must never be called.
    void _RESERVEDIONetworkController6() __asm__("__ZN19IONetworkController20allocatePacketNoWaitEj") override;
    void _RESERVEDIONetworkController7() __asm__("__ZN19IONetworkController18setHardwareAssistsEjj") override;
    [[maybe_unused]] uint8_t reservedIO80211Controller[0x128 - sizeof(IOEthernetController)];
public:
    // The controller owns the pool and work queue references.
    IOReturn postMessage(IO80211SkywalkInterface *, unsigned, void *, unsigned long, bool);
    IO80211BufferPool *getMgmtFramePool();
    IO80211VirtualInterface *getAwdlInterface();
    IO80211InterfaceMonitor *getInterfaceMonitor();
    using IOEthernetController::setMulticastList;
    void free() override;
    bool init(OSDictionary *) override;
    IOReturn configureReport(IOReportChannelList *, IOReportConfigureAction, void *, void *) override;
    IOReturn updateReport(IOReportChannelList *, IOReportUpdateAction, void *, void *) override;
    bool start(IOService *) override;
    void stop(IOService *) override;
    IOWorkLoop *getWorkLoop() const override;
    const char *stringFromReturn(IOReturn) override;
    int errnoFromReturn(IOReturn) override;
    UInt32 getFeatures() const override;
    const OSString *newVendorString() const override;
    const OSString *newModelString() const override;
    bool createWorkLoop() override;
    IOReturn getHardwareAddress(IOEthernetAddress *) override;
    IOReturn setMulticastMode(bool) override;
    IOReturn setPromiscuousMode(bool) override;
    virtual IOReturn isCommandProhibited(int) = 0;
    virtual bool createWorkQueue();
private:
    virtual void _abi_0c60() __asm__("__ZN17IO80211Controller14debugStateInitEv");
public:
    virtual IO80211WorkQueue * getWorkQueue() const;
private:
    virtual void _abi_0c70() __asm__("__ZN17IO80211Controller15requestPacketTxEPvj");
public:
    virtual IO80211CommandGate *getIO80211CommandGate() const;
    virtual IO80211SkywalkInterface * getPrimarySkywalkInterface();
private:
    virtual void _abi_0c88() __asm__("__ZN17IO80211Controller15bpfOutputPacketEP8OSObjectjP6__mbuf");
    virtual void _abi_0c90() __asm__("__ZN17IO80211Controller21monitorModeSetEnabledEbj");
public:
    virtual SInt32 handleCardSpecific(IO80211SkywalkInterface*, unsigned long, void*, bool) = 0;
private:
    virtual void _abi_0ca0() __asm__("__ZN17IO80211Controller24hardwareOutputQueueDepthEv");
    virtual void _abi_0ca8() __asm__("__ZN17IO80211Controller27performCountryCodeOperationE20IO80211CountryCodeOp");
    virtual void _abi_0cb0() __asm__("__ZN17IO80211Controller27dataLinkLayerAttachCompleteEv");
    virtual void _abi_0cb8() __asm__("__ZN17IO80211Controller13enableFeatureE18IO80211FeatureCodePv");
public:
    virtual IOReturn getDRIVER_VERSION(IO80211SkywalkInterface*, apple80211_version_data*) = 0;
    virtual IOReturn getHARDWARE_VERSION(IO80211SkywalkInterface*, apple80211_version_data*) = 0;
    virtual IOReturn getCARD_CAPABILITIES(IO80211SkywalkInterface*, apple80211_capability_data*) = 0;
    virtual IOReturn getPOWER(IO80211SkywalkInterface*, apple80211_power_data*) = 0;
    virtual IOReturn setPOWER(IO80211SkywalkInterface*, apple80211_power_data*) = 0;
    virtual IOReturn getCOUNTRY_CODE(IO80211SkywalkInterface*, apple80211_country_code_data*) = 0;
    virtual IOReturn setCOUNTRY_CODE(IO80211SkywalkInterface*, apple80211_country_code_data*) = 0;
    virtual IOReturn setGET_DEBUG_INFO(IO80211SkywalkInterface*, apple80211_debug_command*) = 0;
private:
    virtual void _abi_0d00() __asm__("__ZN17IO80211Controller18getPLATFORM_CONFIGEP23IO80211SkywalkInterfaceP26apple80211_platform_config");
    virtual void _abi_0d08() __asm__("__ZN17IO80211Controller22enableVirtualInterfaceEP23IO80211VirtualInterface");
    virtual void _abi_0d10() __asm__("__ZN17IO80211Controller23disableVirtualInterfaceEP23IO80211VirtualInterface");
    virtual void _abi_0d18() __asm__("__ZN17IO80211Controller27requiresExplicitMBufReleaseEv");
    virtual void _abi_0d20() __asm__("__ZN17IO80211Controller15flowIdSupportedEv");
    virtual void _abi_0d28() __asm__("__ZN17IO80211Controller16requestFlowQueueEPK14FlowIdMetadata");
    virtual void _abi_0d30() __asm__("__ZN17IO80211Controller16releaseFlowQueueEP16IO80211FlowQueue");
    virtual void _abi_0d38() __asm__("__ZN17IO80211Controller11getLogPipesEPP6CCPipeS2_S2_");
public:
    virtual CCLogStream * getLogger() const = 0;
private:
    virtual void _abi_0d48() __asm__("__ZN17IO80211Controller28enableFeatureForLoggingFlagsEy");
    virtual void _abi_0d50() __asm__("__ZN17IO80211Controller26requestQueueSizeAndTimeoutEPtS0_");
    virtual void _abi_0d58() __asm__("__ZN17IO80211Controller24enablePacketTimestampingEv");
    virtual void _abi_0d60() __asm__("__ZN17IO80211Controller25disablePacketTimestampingEv");
    virtual void _abi_0d68() __asm__("__ZN17IO80211Controller18getPacketTSCounterEv");
    virtual void _abi_0d70() __asm__("__ZN17IO80211Controller16getDriverTextLogEv");
    virtual void _abi_0d78() __asm__("__ZN17IO80211Controller21selfDiagnosticsReportEiPKcj");
public:
    virtual CommonFaultReporter * getFaultReporterFromDriver() = 0;
private:
    virtual void _abi_0d88() __asm__("__ZN17IO80211Controller25allocIO80211RecursiveLockEv");
    virtual void _abi_0d90() __asm__("__ZN17IO80211Controller17getDataQueueDepthEP8OSObject");
    virtual void _abi_0d98() __asm__("__ZN17IO80211Controller23wasDynSARInFailSafeModeEv");
    virtual void _abi_0da0() __asm__("__ZN17IO80211Controller26updateAdvisoryScoresIfNeedEv");
    virtual void _abi_0da8() __asm__("__ZN17IO80211Controller18getAVCAdvisoryInfoEP27IO80211InterfaceAVCAdvisory");
    virtual void _abi_0db0() __asm__("__ZN17IO80211Controller26getActionFramePoolCapacityEv");
public:
    virtual IO80211PostOffice *getPostOffice();
private:
    virtual void _abi_0dc0() __asm__("__ZN17IO80211Controller16CreatePostOfficeEv");
public:
    virtual bool attachInterface(OSObject*, IOService*);
private:
    virtual void _abi_0dd0() __asm__("__ZN17IO80211Controller15detachInterfaceEP8OSObjectb");
public:
    virtual IO80211VirtualInterface * createVirtualInterface(ether_addr*, unsigned int);
    virtual bool attachVirtualInterface(IO80211VirtualInterface**, ether_addr*, unsigned int, bool);
    virtual bool detachVirtualInterface(IO80211VirtualInterface*, bool);
private:
    virtual void _abi_0df0() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller0Ev");
    virtual void _abi_0df8() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller1Ev");
    virtual void _abi_0e00() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller2Ev");
    virtual void _abi_0e08() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller3Ev");
    virtual void _abi_0e10() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller4Ev");
    virtual void _abi_0e18() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller5Ev");
    virtual void _abi_0e20() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller6Ev");
    virtual void _abi_0e28() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller7Ev");
    virtual void _abi_0e30() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller8Ev");
    virtual void _abi_0e38() __asm__("__ZN17IO80211Controller27_RESERVEDIO80211Controller9Ev");
    virtual void _abi_0e40() __asm__("__ZN17IO80211Controller28_RESERVEDIO80211Controller10Ev");
    virtual void _abi_0e48() __asm__("__ZN17IO80211Controller28_RESERVEDIO80211Controller11Ev");
    virtual void _abi_0e50() __asm__("__ZN17IO80211Controller28_RESERVEDIO80211Controller12Ev");
    virtual void _abi_0e58() __asm__("__ZN17IO80211Controller28_RESERVEDIO80211Controller13Ev");
    virtual void _abi_0e60() __asm__("__ZN17IO80211Controller28_RESERVEDIO80211Controller14Ev");
    virtual void _abi_0e68() __asm__("__ZN17IO80211Controller28_RESERVEDIO80211Controller15Ev");
public:
    virtual IOReturn setMulticastList(ether_addr const*, unsigned int);
};
static_assert(sizeof(IO80211Controller)==0x128);

class IO80211SkywalkInterface : public IOSkywalkEthernetInterface {
    OSDeclareAbstractStructors(IO80211SkywalkInterface)
    [[maybe_unused]] uint8_t reservedIO80211SkywalkInterface[0x128 - sizeof(IOSkywalkEthernetInterface)];
public:
    void setInterfaceRole(unsigned);
    void setInterfaceId(unsigned);
    unsigned getInterfaceRole();
    IO80211PeerManager *getPeerManager();
    IOReturn recordInputPacket(int, int);
    bool init() override;
    void free() override;
    IOReturn configureReport(IOReportChannelList *, IOReportConfigureAction, void *, void *) override;
    IOReturn updateReport(IOReportChannelList *, IOReportUpdateAction, void *, void *) override;
    bool start(IOService *) override;
    void stop(IOService *) override;
    IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) override;
    const char *stringFromReturn(IOReturn) override;
    int errnoFromReturn(IOReturn) override;
    IOReturn setPowerState(unsigned long, IOService *) override;
    unsigned long maxCapabilityForDomainState(IOPMPowerFlags) override;
    unsigned long initialPowerStateForDomainState(IOPMPowerFlags) override;
    IOReturn enable(unsigned int) override;
    IOReturn disable(unsigned int) override;
    IOReturn initBSDInterfaceParameters(ifnet_init_eparams*, sockaddr_dl**) override;
    IOReturn prepareBSDInterface(__ifnet*, unsigned int) override;
private:
    virtual void _abi_0910() __asm__("__ZN23IO80211SkywalkInterface17processBSDCommandEP7__ifnetjPv") override;
    virtual void _abi_0930() __asm__("__ZN23IO80211SkywalkInterface18setInterfaceEnableEb") override;
public:
    void setRunningState(bool) override;
private:
    virtual void _abi_0940() __asm__("__ZN23IO80211SkywalkInterface17handleChosenMediaEj") override;
    virtual void _abi_0948() __asm__("__ZN23IO80211SkywalkInterface22getSupportedMediaArrayEPjS0_") override;
    virtual void _abi_09b8() __asm__("__ZN23IO80211SkywalkInterface15getFeatureFlagsEv") override;
    virtual void _abi_09f8() __asm__("__ZN23IO80211SkywalkInterface17classNameOverrideEv") override;
    virtual void _abi_0a68() __asm__("__ZN23IO80211SkywalkInterface18getHardwareAddressEP10ether_addr") override;
    virtual void _abi_0a70() __asm__("__ZN23IO80211SkywalkInterface18setHardwareAddressEP10ether_addr") override;
    virtual void _abi_0a98() __asm__("__ZN23IO80211SkywalkInterface24setPromiscuousModeEnableEbj") override;
    virtual void _abi_0b08() __asm__("__ZN23IO80211SkywalkInterface17createPeerManagerEv");
    virtual void _abi_0b10() __asm__("__ZN23IO80211SkywalkInterface10createPeerEPKhP18IO80211PeerManager");
public:
    virtual void postMessage(unsigned int, void*, unsigned long, bool);
private:
    virtual void _abi_0b20() __asm__("__ZN23IO80211SkywalkInterface20reportDataPathEventsEjPvmb");
    virtual void _abi_0b28() __asm__("__ZN23IO80211SkywalkInterface19recordOutputPacketsEP24TxSubmissionDequeueStatsS1_");
public:
    virtual IOReturn recordOutputPacket(apple80211_wme_ac, int, int);
private:
    virtual void _abi_0b38() __asm__("__ZN23IO80211SkywalkInterface11logTxPacketEP20IO80211NetworkPacketP20PacketSkywalkScratch17apple80211_wme_acb");
public:
    virtual void logTxCompletionPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, unsigned char*, apple80211_wme_ac, int, unsigned int, bool, bool);
private:
    virtual void _abi_0b48() __asm__("__ZN23IO80211SkywalkInterface23recordCompletionPacketsEP24TxCompletionEnqueueStatsS1_");
public:
    virtual unsigned inputPacket(IO80211NetworkPacket*, packet_info_tag*, ether_header*, bool*, bool);
private:
    virtual void _abi_0b58() __asm__("__ZN23IO80211SkywalkInterface24forwardInfraRelayPacketsEP20IO80211NetworkPacketP12ether_header");
public:
    virtual void logSkywalkTxReqPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, unsigned char*, apple80211_wme_ac, bool);
private:
    virtual void _abi_0b68() __asm__("__ZN23IO80211SkywalkInterface14pendingPacketsEh");
    virtual void _abi_0b70() __asm__("__ZN23IO80211SkywalkInterface11packetSpaceEh");
    virtual void _abi_0b78() __asm__("__ZN23IO80211SkywalkInterface20isChipInterfaceReadyEv");
    virtual void _abi_0b80() __asm__("__ZN23IO80211SkywalkInterface17isDebounceOnGoingEv");
    virtual void _abi_0b88() __asm__("__ZN23IO80211SkywalkInterface9linkStateEv");
    virtual void _abi_0b90() __asm__("__ZN23IO80211SkywalkInterface16setScanningStateEjbP20apple80211_scan_datai");
    virtual void _abi_0b98() __asm__("__ZN23IO80211SkywalkInterface16setDataPathStateEb");
    virtual void _abi_0ba0() __asm__("__ZN23IO80211SkywalkInterface14getScanManagerEv");
public:
    virtual IO80211Controller * getController();
private:
    virtual void _abi_0bb0() __asm__("__ZN23IO80211SkywalkInterface20updateLinkParametersEP33apple80211_interface_availability");
    virtual void _abi_0bb8() __asm__("__ZN23IO80211SkywalkInterface26updateInterfaceCoexRiskPctEy");
public:
    virtual void setLQM(unsigned long long);
private:
    virtual void _abi_0bc8() __asm__("__ZN23IO80211SkywalkInterface16updateLinkStatusEv");
    virtual void _abi_0bd0() __asm__("__ZN23IO80211SkywalkInterface21updateLinkStatusGatedEv");
    virtual void _abi_0bd8() __asm__("__ZN23IO80211SkywalkInterface23setInterfaceExtendedCCAE18apple80211_channelP21apple80211_cca_report");
    virtual void _abi_0be0() __asm__("__ZN23IO80211SkywalkInterface15setInterfaceCCAE18apple80211_channeli");
    virtual void _abi_0be8() __asm__("__ZN23IO80211SkywalkInterface14setInterfaceNFE18apple80211_channelx");
    virtual void _abi_0bf0() __asm__("__ZN23IO80211SkywalkInterface23setInterfaceOFDMDesenseE18apple80211_channelx");
    virtual void _abi_0bf8() __asm__("__ZN23IO80211SkywalkInterface17removePacketQueueEP20IO80211FlowQueueHash");
    virtual void _abi_0c00() __asm__("__ZN23IO80211SkywalkInterface13setDebugFlagsEyj");
    virtual void _abi_0c08() __asm__("__ZN23IO80211SkywalkInterface10debugFlagsEv");
    virtual void _abi_0c10() __asm__("__ZN23IO80211SkywalkInterface24setInterfaceChipCountersEP22apple80211_stat_reportP27apple80211_chip_counters_txP33apple80211_chip_error_counters_txP27apple80211_chip_counters_rx");
    virtual void _abi_0c18() __asm__("__ZN23IO80211SkywalkInterface20setInterfaceMIBdot11EP22apple80211_stat_reportP50apple80211_ManagementInformationBasedot11_counters");
    virtual void _abi_0c20() __asm__("__ZN23IO80211SkywalkInterface13setFrameStatsEP22apple80211_stat_reportP25apple80211_frame_counters");
    virtual void _abi_0c28() __asm__("__ZN23IO80211SkywalkInterface26setInfraSpecificFrameStatsEP22apple80211_stat_reportP31apple80211_infra_specific_stats");
    virtual void _abi_0c30() __asm__("__ZN23IO80211SkywalkInterface19setRxDataStallStatsEP22apple80211_stat_reportP31apple80211_rx_data_stall_report");
    virtual void _abi_0c38() __asm__("__ZN23IO80211SkywalkInterface16getWmeTxCountersEPy");
    virtual void _abi_0c40() __asm__("__ZN23IO80211SkywalkInterface21setPeerManagerLogFlagEjjj");
    virtual void _abi_0c48() __asm__("__ZN23IO80211SkywalkInterface13setWoWEnabledEb");
    virtual void _abi_0c50() __asm__("__ZN23IO80211SkywalkInterface10wowEnabledEv");
    virtual void _abi_0c58() __asm__("__ZN23IO80211SkywalkInterface13printDataPathEP12userPrintCtx");
    virtual void _abi_0c60() __asm__("__ZN23IO80211SkywalkInterface17getDataQueueDepthEv");
    virtual void _abi_0c68() __asm__("__ZN23IO80211SkywalkInterface21findOrCreateFlowQueueE20IO80211FlowQueueHash");
    virtual void _abi_0c70() __asm__("__ZN23IO80211SkywalkInterface30findOrCreateFlowQueueWithCacheE20IO80211FlowQueueHashPb");
    virtual void _abi_0c78() __asm__("__ZN23IO80211SkywalkInterface21findExistingFlowQueueE20IO80211FlowQueueHash");
    virtual void _abi_0c80() __asm__("__ZN23IO80211SkywalkInterface17removePacketQueueEPK20IO80211FlowQueueHash");
    virtual void _abi_0c88() __asm__("__ZN23IO80211SkywalkInterface17flushPacketQueuesEv");
    virtual void _abi_0c90() __asm__("__ZN23IO80211SkywalkInterface9cachePeerEP10ether_addrPj");
    virtual void _abi_0c98() __asm__("__ZN23IO80211SkywalkInterface9shouldLogEy");
    virtual void _abi_0ca0() __asm__("__ZN23IO80211SkywalkInterface9vlogDebugEyPKcP13__va_list_tag");
    virtual void _abi_0ca8() __asm__("__ZN23IO80211SkywalkInterface12vlogDebugBPFEyPKcP13__va_list_tag");
    virtual void _abi_0cb0() __asm__("__ZN23IO80211SkywalkInterface24createLinkQualityMonitorEP11IO80211Peerb");
    virtual void _abi_0cb8() __asm__("__ZN23IO80211SkywalkInterface25releaseLinkQualityMonitorEP11IO80211Peer");
    virtual void _abi_0cc0() __asm__("__ZN23IO80211SkywalkInterface20getP2PSkywalkPeerMgrEv");
public:
    virtual IOReturn isCommandProhibited(int);
private:
    virtual void _abi_0cd0() __asm__("__ZN23IO80211SkywalkInterface8findPeerER10ether_addr");
    virtual void _abi_0cd8() __asm__("__ZN23IO80211SkywalkInterface23setNotificationPropertyEPK8OSSymbolPK8OSObject");
    virtual void _abi_0ce0() __asm__("__ZN23IO80211SkywalkInterface21getWorkerMatchingDictEP8OSString");
public:
    virtual bool init(IOService*, ether_addr*);
private:
    virtual void _abi_0cf0() __asm__("__ZN23IO80211SkywalkInterface18isInterfaceEnabledEv");
    virtual void _abi_0cf8() __asm__("__ZN23IO80211SkywalkInterface14getSelfMacAddrEv");
    virtual void _abi_0d00() __asm__("__ZN23IO80211SkywalkInterface13getPacketPoolEP8OSString");
    virtual void _abi_0d08() __asm__("__ZNK23IO80211SkywalkInterface9getLoggerEv");
    virtual void _abi_0d10() __asm__("__ZN23IO80211SkywalkInterface17handleSIOCSIFADDREv");
    virtual void _abi_0d18() __asm__("__ZN23IO80211SkywalkInterface12debugHandlerEP24apple80211_debug_command");
    virtual void _abi_0d20() __asm__("__ZN23IO80211SkywalkInterface9statsDumpEv");
    virtual void _abi_0d28() __asm__("__ZN23IO80211SkywalkInterface19powerOnNotificationEv");
    virtual void _abi_0d30() __asm__("__ZN23IO80211SkywalkInterface20powerOffNotificationEv");
    virtual void _abi_0d38() __asm__("__ZN23IO80211SkywalkInterface15getTxQueueDepthEv");
    virtual void _abi_0d40() __asm__("__ZN23IO80211SkywalkInterface18getRxQueueCapacityEv");
    virtual void _abi_0d48() __asm__("__ZN23IO80211SkywalkInterface15updateRxCounterEy");
    virtual void _abi_0d50() __asm__("__ZN23IO80211SkywalkInterface17getMultiCastQueueEv");
    virtual void _abi_0d58() __asm__("__ZN23IO80211SkywalkInterface13getAssocStateEv");
    virtual void _abi_0d60() __asm__("__ZN23IO80211SkywalkInterface16notifyQueueStateE17apple80211_wme_act");
    virtual void _abi_0d68() __asm__("__ZN23IO80211SkywalkInterface13getTxHeadroomEv");
    virtual void _abi_0d70() __asm__("__ZN23IO80211SkywalkInterface14getRxCompQueueEv");
    virtual void _abi_0d78() __asm__("__ZN23IO80211SkywalkInterface14getTxCompQueueEv");
    virtual void _abi_0d80() __asm__("__ZN23IO80211SkywalkInterface13getTxSubQueueE17apple80211_wme_ac");
    virtual void _abi_0d88() __asm__("__ZN23IO80211SkywalkInterface15getTxPacketPoolEv");
    virtual void _abi_0d90() __asm__("__ZN23IO80211SkywalkInterface15getRxPacketPoolEv");
    virtual void _abi_0d98() __asm__("__ZN23IO80211SkywalkInterface14enableDatapathEv");
    virtual void _abi_0da0() __asm__("__ZN23IO80211SkywalkInterface15disableDatapathEv");
    virtual void _abi_0da8() __asm__("__ZN23IO80211SkywalkInterface14getNumTxQueuesEv");
    virtual void _abi_0db0() __asm__("__ZN23IO80211SkywalkInterface13getLQMSummaryEP22apple80211_lqm_summary");
    virtual void _abi_0db8() __asm__("__ZN23IO80211SkywalkInterface16getEventPipeSizeEv");
    virtual void _abi_0dc0() __asm__("__ZN23IO80211SkywalkInterface15createEventPipeEP20IO80211APIUserClient");
    virtual void _abi_0dc8() __asm__("__ZN23IO80211SkywalkInterface16destroyEventPipeEP20IO80211APIUserClient");
    virtual void _abi_0dd0() __asm__("__ZN23IO80211SkywalkInterface17setUserBufferInfoEP18IOMemoryDescriptory");
    virtual void _abi_0dd8() __asm__("__ZN23IO80211SkywalkInterface15postMessageIOUCEPKcjPvm");
    virtual void _abi_0de0() __asm__("__ZN23IO80211SkywalkInterface16isIOUCPipeOpenedEv");
    virtual void _abi_0de8() __asm__("__ZN23IO80211SkywalkInterface9getRingMDEP20IO80211APIUserClienty");
    virtual void _abi_0df0() __asm__("__ZN23IO80211SkywalkInterface10attachPeerEP10ether_addr");
    virtual void _abi_0df8() __asm__("__ZN23IO80211SkywalkInterface10detachPeerEP10ether_addr");
    virtual void _abi_0e00() __asm__("__ZN23IO80211SkywalkInterface21setDebugTrafficReportEb");
    virtual void _abi_0e08() __asm__("__ZN23IO80211SkywalkInterface25getDataPathInterfaceStatsEP36apple80211_data_path_interface_stats");
    virtual void _abi_0e10() __asm__("__ZN23IO80211SkywalkInterface20getDataPathPeerStatsEP31apple80211_data_path_peer_stats");
    virtual void _abi_0e18() __asm__("__ZN23IO80211SkywalkInterface22getLastQueuePacketTimeEP10ether_addr");
    virtual void _abi_0e20() __asm__("__ZN23IO80211SkywalkInterface32getLastRxUnicastLinkActivityTimeEP10ether_addr");
    virtual void _abi_0e28() __asm__("__ZN23IO80211SkywalkInterface24updateInterfaceDataStatsEP36apple80211_data_path_interface_stats");
    virtual void _abi_0e30() __asm__("__ZN23IO80211SkywalkInterface19updatePeerDataStatsEP31apple80211_data_path_peer_stats");
    virtual void _abi_0e38() __asm__("__ZN23IO80211SkywalkInterface12logTxLatencyEPhjy");
    virtual void _abi_0e40() __asm__("__ZN23IO80211SkywalkInterface12logRxLatencyEjy");
    virtual void _abi_0e48() __asm__("__ZN23IO80211SkywalkInterface20getNClearTxRxLatencyEP25apple80211_latency_all_acS1_");
    virtual void _abi_0e50() __asm__("__ZN23IO80211SkywalkInterface18getLastTxTimeStampERy");
    virtual void _abi_0e58() __asm__("__ZN23IO80211SkywalkInterface18getLastRxTimeStampERy");
    virtual void _abi_0e60() __asm__("__ZN23IO80211SkywalkInterface12syncDPSStatsEP26apple82011_postMessage_dps");
};
static_assert(sizeof(IO80211SkywalkInterface)==0x128);
