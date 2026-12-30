// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include "io80211_controller.h"

// Borrow these objects only inside the system gate. findPeer transfers no ownership. Look up peers again in async callbacks.
class IO80211QueueDescriptor : public OSObject {
    OSDeclareAbstractStructors(IO80211QueueDescriptor)
    [[maybe_unused]] void *queueState;
private:
    virtual void _abi_0118() __asm__("__ZN22IO80211QueueDescriptor5printEP12userPrintCtx");
};
class IO80211Peer : public IO80211QueueDescriptor {
    OSDeclareAbstractStructors(IO80211Peer)
    [[maybe_unused]] void *peerState;
public:
    bool isCachedInFw();
    bool isWaitingToBeCached();
};
class IO80211AWDLPeer : public IO80211Peer {
    OSDeclareAbstractStructors(IO80211AWDLPeer)
    [[maybe_unused]] void *awdlState;
public:
    uint8_t getChanSpecSeqCodedLen();
    const void *getChanSpecSeq();
    uint64_t getLastSyncReceived();
    uint32_t getFwAFReceiveTimeStamp();
    uint16_t getAWSequenceNumber();
    uint16_t getDownCounter();
    int32_t getLastSeenTimeDiff();
};
class IO80211P2PDataPathManager : public OSObject {
    OSDeclareAbstractStructors(IO80211P2PDataPathManager)
    [[maybe_unused]] void *state;
public:
    bool addPeerToFWCache(IO80211Peer *, bool);
};
class IO80211PeerManager : public IO80211QueueDescriptor {
    OSDeclareAbstractStructors(IO80211PeerManager)
    [[maybe_unused]] void *peerState;
private:
    virtual void _abi_0120() __asm__("__ZN18IO80211PeerManager14findCachedPeerEPh");
    virtual void _abi_0128() __asm__("__ZN18IO80211PeerManager12getClassTypeEv");
    virtual void _abi_0130() __asm__("__ZN18IO80211PeerManager14preQueuePacketEP6__mbuf");
    virtual void _abi_0138() __asm__("__ZN18IO80211PeerManager28skywalkLogTxCompletionPacketEP20IO80211NetworkPacketP20PacketSkywalkScratch17apple80211_wme_acP11IO80211Peerijbb");
    virtual void _abi_0140() __asm__("__ZN18IO80211PeerManager18formatOutputPacketEP20IO80211NetworkPacketPvP20PacketSkywalkScratchRb");
    virtual void _abi_0148() __asm__("__ZN18IO80211PeerManager17formatInputPacketEP20IO80211NetworkPacketPvP15packet_info_tag");
    virtual void _abi_0150() __asm__("__ZN18IO80211PeerManager23countryCodeStateChangedEv");
    virtual void _abi_0158() __asm__("__ZN18IO80211PeerManager31handleChannelSwitchAnnouncementEP38apple80211_channel_switch_announcement");
    virtual void _abi_0160() __asm__("__ZN18IO80211PeerManager16interfaceMonitorEv");
    virtual void _abi_0168() __asm__("__ZN18IO80211PeerManager19getMulticastPacketsEP15TxPacketRequest");
    virtual void _abi_0170() __asm__("__ZN18IO80211PeerManager17getUnicastPacketsEP15TxPacketRequest17apple80211_wme_ac");
    virtual void _abi_0178() __asm__("__ZN18IO80211PeerManager31createDefaultReportersAndLegendEP9IOService");
    virtual void _abi_0180() __asm__("__ZN18IO80211PeerManager19configureAllReportsEv");
    virtual void _abi_0188() __asm__("__ZN18IO80211PeerManager16updateAllReportsEv");
    virtual void _abi_0190() __asm__("__ZN18IO80211PeerManager16destroyReportersEv");
    virtual void _abi_0198() __asm__("__ZN18IO80211PeerManager5resetEv");
    virtual void _abi_01a0() __asm__("__ZN18IO80211PeerManager13awdlChipResetEv");
    virtual void _abi_01a8() __asm__("__ZN18IO80211PeerManager23waitForPeerManagerEventE22ApplePeerManagerEventsj");
    virtual void _abi_01b0() __asm__("__ZN18IO80211PeerManager22signalPeerManagerEventE22ApplePeerManagerEvents");
    virtual void _abi_01b8() __asm__("__ZN18IO80211PeerManager20interfaceStateChangeE18StateChangedSource");
    virtual void _abi_01c0() __asm__("__ZN18IO80211PeerManager10setAwdlCtlEP19apple80211_awdl_ctl");
    virtual void _abi_01c8() __asm__("__ZN18IO80211PeerManager16setScanningStateE10scanSourcebP20apple80211_scan_datai");
    virtual void _abi_01d0() __asm__("__ZN18IO80211PeerManager15setJoiningStateE10scanSource10joinStatusb");
    virtual void _abi_01d8() __asm__("__ZN18IO80211PeerManager15setScanOn2GOnlyEb");
    virtual void _abi_01e0() __asm__("__ZN18IO80211PeerManager30isAwdlAssistedDiscoveryEnabledEv");
    virtual void _abi_01e8() __asm__("__ZN18IO80211PeerManager15setInfraTxStateEb");
    virtual void _abi_01f0() __asm__("__ZN18IO80211PeerManager17notifyHostapStateEP23apple80211_hostap_state");
    virtual void _abi_01f8() __asm__("__ZN18IO80211PeerManager31isAWDLInterfaceRestoreInpendingEv");
    virtual void _abi_0200() __asm__("__ZN18IO80211PeerManager10getAwdlCtlEP19apple80211_awdl_ctl");
    virtual void _abi_0208() __asm__("__ZN18IO80211PeerManager25cachedPeerHasChangedInfraEP11IO80211Peer");
    virtual void _abi_0210() __asm__("__ZN18IO80211PeerManager17getHtCapabilityIEEP24apple80211_ht_capability");
    virtual void _abi_0218() __asm__("__ZN18IO80211PeerManager18getVHtCapabilityIEEP25apple80211_vht_capability");
    virtual void _abi_0220() __asm__("__ZN18IO80211PeerManager17getHeCapabilityIEEP24apple80211_he_capability");
    virtual void _abi_0228() __asm__("__ZN18IO80211PeerManager21isPeerCacheProhibitedEP11IO80211Peer");
    virtual void _abi_0230() __asm__("__ZN18IO80211PeerManager11inputPacketEP20IO80211NetworkPacketP15packet_info_tagP12ether_headerPb");
    virtual void _abi_0238() __asm__("__ZN18IO80211PeerManager16actionFrameInputEP13IO80211BufferjPvm");
    virtual void _abi_0240() __asm__("__ZN18IO80211PeerManager8doEnableEPKc");
    virtual void _abi_0248() __asm__("__ZN18IO80211PeerManager9doDisableEPKc");
    virtual void _abi_0250() __asm__("__ZN18IO80211PeerManager12failToEnableEv");
    virtual void _abi_0258() __asm__("__ZN18IO80211PeerManager23disableWorkQueueSourcesEv");
    virtual void _abi_0260() __asm__("__ZN18IO80211PeerManager22enableWorkQueueSourcesEv");
    virtual void _abi_0268() __asm__("__ZN18IO80211PeerManager7addPeerEPh");
    virtual void _abi_0270() __asm__("__ZN18IO80211PeerManager10removePeerEPh");
    virtual void _abi_0278() __asm__("__ZN18IO80211PeerManager10removePeerEP11IO80211Peer");
    virtual void _abi_0280() __asm__("__ZN18IO80211PeerManager14removeAllPeersEv");
    virtual void _abi_0288() __asm__("__ZN18IO80211PeerManager13freeResourcesEv");
    virtual void _abi_0290() __asm__("__ZN18IO80211PeerManager4stopEv");
    virtual void _abi_0298() __asm__("__ZN18IO80211PeerManager20reportDataPathEventsEjPvm");
    virtual void _abi_02a0() __asm__("__ZN18IO80211PeerManager30recordDataPathEventsProcessingEbbb");
    virtual void _abi_02a8() __asm__("__ZN18IO80211PeerManager15dequeueTxPacketEP15TxPacketRequest");
    virtual void _abi_02b0() __asm__("__ZN18IO80211PeerManager10printStateEP12userPrintCtx");
    virtual void _abi_02b8() __asm__("__ZNK18IO80211PeerManager13printP2PStateEP24apple80211_debug_commandP12userPrintCtx");
    virtual void _abi_02c0() __asm__("__ZN18IO80211PeerManager10printPeersEjj");
    virtual void _abi_02c8() __asm__("__ZN18IO80211PeerManager13printDataPathEP12userPrintCtx");
    virtual void _abi_02d0() __asm__("__ZN18IO80211PeerManager14printHashTableEv");
    virtual void _abi_02d8() __asm__("__ZN18IO80211PeerManager14handleDebugCmdEP24apple80211_debug_command");
    virtual void _abi_02e0() __asm__("__ZN18IO80211PeerManager15configureReportEP19IOReportChannelListjPvS2_");
    virtual void _abi_02e8() __asm__("__ZN18IO80211PeerManager12updateReportEP19IOReportChannelListjPvS2_");
    virtual void _abi_02f0() __asm__("__ZN18IO80211PeerManager16getCurrentAWSlotEv");
public:
    virtual uint32_t getCurrentAWSeqNum();
    IO80211Peer *findPeer(uint8_t *);
    IO80211P2PDataPathManager *getP2PDataPathManager();
};
class IO80211AWDLPeerManager : public IO80211PeerManager {
    OSDeclareAbstractStructors(IO80211AWDLPeerManager)
    [[maybe_unused]] void *awdlState;
public:
    uint32_t getCurrentAWSeqNum() override;
    uint32_t getAwStartFwTimeUsec();
};

// Return each buffer exactly once. The caller returns undelivered buffers. Data pointers expire on return.
class IO80211Buffer : public OSObject {
    OSDeclareAbstractStructors(IO80211Buffer)
    [[maybe_unused]] uint8_t state[0x18-sizeof(OSObject)];
public:
    virtual void returnBuffer();
private:
    virtual void _abi_0120() __asm__("__ZN13IO80211Buffer4zeroEv");
    virtual void _abi_0128() __asm__("__ZNK13IO80211Buffer6isZeroEv");
    virtual void _abi_0130() __asm__("__ZNK13IO80211Buffer9getLengthEv");
public:
    virtual void setLength(unsigned long);
    virtual unsigned long getCapacity() const;
private:
    virtual void _abi_0148() __asm__("__ZN13IO80211Buffer9getCursorEv");
    virtual void _abi_0150() __asm__("__ZNK13IO80211Buffer9getCursorEv");
public:
    virtual void *getBytesNoCopy();
};
class IO80211BufferPool : public OSObject {
    OSDeclareAbstractStructors(IO80211BufferPool)
public:
    // The base implementation panics on 25G332. Dispatch through the concrete pool instance.
    virtual IO80211Buffer *getBuffer();
};

class IO80211NetworkPacket : public IOSkywalkNetworkPacket {
    OSDeclareAbstractStructors(IO80211NetworkPacket)
public:
    using IOSkywalkNetworkPacket::prepareWithQueue;
    IOReturn prepareWithQueue(IOSkywalkPacketQueue*, unsigned int, unsigned int) override;
private:
    virtual void _abi_01e8() __asm__("__ZN20IO80211NetworkPacket16prepareWithQueueEP20IOSkywalkPacketQueuej");
public:
    virtual uint8_t * getVirtualAddress();
    virtual unsigned getBufferSize();
private:
    virtual void _abi_0200() __asm__("__ZN20IO80211NetworkPacket17setPktEnqueueTimeEy");
    virtual void _abi_0208() __asm__("__ZNK20IO80211NetworkPacket17getPktEnqueueTimeEv");
    virtual void _abi_0210() __asm__("__ZN20IO80211NetworkPacket19setFirmwareTxStatusE22IO80211NetworkTXStatus");
    virtual void _abi_0218() __asm__("__ZN20IO80211NetworkPacket19getFirmwareTxStatusEv");
    virtual void _abi_0220() __asm__("__ZN20IO80211NetworkPacket10setPTMModeEb");
    virtual void _abi_0228() __asm__("__ZNK20IO80211NetworkPacket9isPTMModeEv");
    virtual void _abi_0230() __asm__("__ZN20IO80211NetworkPacket25setIngressEgressTimestampEy");
    virtual void _abi_0238() __asm__("__ZNK20IO80211NetworkPacket25getIngressEgressTimestampEv");
};
static_assert(sizeof(IO80211NetworkPacket)==0x78);

class IO80211VirtualInterface : public IO80211SkywalkInterface {
    OSDeclareAbstractStructors(IO80211VirtualInterface)
    [[maybe_unused]] uint8_t reservedIO80211VirtualInterface[0x130 - sizeof(IO80211SkywalkInterface)];
public:
    // After handoff the system returns the management buffer even when the manager ignores the frame.
    void bpfTapInput(IO80211Buffer *, unsigned, void *, unsigned long);
    void free() override;
    IOReturn configureReport(IOReportChannelList *, IOReportConfigureAction, void *, void *) override;
    IOReturn updateReport(IOReportChannelList *, IOReportUpdateAction, void *, void *) override;
    bool start(IOService *) override;
    void stop(IOService *) override;
    bool terminate(IOOptionBits) override;
    bool attach(IOService *) override;
    void detach(IOService *) override;
    IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) override;
    const char *stringFromReturn(IOReturn) override;
    IOReturn enable(unsigned int) override;
    IOReturn prepareBSDInterface(__ifnet*, unsigned int) override;
private:
    virtual void _abi_0910() __asm__("__ZN23IO80211VirtualInterface17processBSDCommandEP7__ifnetjPv") override;
    virtual void _abi_0930() __asm__("__ZN23IO80211VirtualInterface18setInterfaceEnableEb") override;
    virtual void _abi_09b8() __asm__("__ZN23IO80211VirtualInterface15getFeatureFlagsEv") override;
    virtual void _abi_09e0() __asm__("__ZN23IO80211VirtualInterface6bpfTapEjj") override;
    virtual void _abi_0a88() __asm__("__ZN23IO80211VirtualInterface21setMulticastAddressesEPK10ether_addrj") override;
    virtual void _abi_0b08() __asm__("__ZN23IO80211VirtualInterface17createPeerManagerEv") override;
public:
    void postMessage(unsigned int, void*, unsigned long, bool) override;
private:
    virtual void _abi_0b38() __asm__("__ZN23IO80211VirtualInterface11logTxPacketEP20IO80211NetworkPacketP20PacketSkywalkScratch17apple80211_wme_acb") override;
public:
    void logTxCompletionPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, unsigned char*, apple80211_wme_ac, int, unsigned int, bool, bool) override;
    unsigned inputPacket(IO80211NetworkPacket*, packet_info_tag*, ether_header*, bool*, bool) override;
    void logSkywalkTxReqPacket(IO80211NetworkPacket*, PacketSkywalkScratch*, unsigned char*, apple80211_wme_ac, bool) override;
private:
    virtual void _abi_0b68() __asm__("__ZN23IO80211VirtualInterface14pendingPacketsEh") override;
    virtual void _abi_0b70() __asm__("__ZN23IO80211VirtualInterface11packetSpaceEh") override;
    virtual void _abi_0b88() __asm__("__ZN23IO80211VirtualInterface9linkStateEv") override;
    virtual void _abi_0b90() __asm__("__ZN23IO80211VirtualInterface16setScanningStateEjbP20apple80211_scan_datai") override;
    virtual void _abi_0bb0() __asm__("__ZN23IO80211VirtualInterface20updateLinkParametersEP33apple80211_interface_availability") override;
    virtual void _abi_0bb8() __asm__("__ZN23IO80211VirtualInterface26updateInterfaceCoexRiskPctEy") override;
    virtual void _abi_0be8() __asm__("__ZN23IO80211VirtualInterface14setInterfaceNFE18apple80211_channelx") override;
    virtual void _abi_0c00() __asm__("__ZN23IO80211VirtualInterface13setDebugFlagsEyj") override;
    virtual void _abi_0c08() __asm__("__ZN23IO80211VirtualInterface10debugFlagsEv") override;
    virtual void _abi_0c10() __asm__("__ZN23IO80211VirtualInterface24setInterfaceChipCountersEP22apple80211_stat_reportP27apple80211_chip_counters_txP33apple80211_chip_error_counters_txP27apple80211_chip_counters_rx") override;
    virtual void _abi_0c18() __asm__("__ZN23IO80211VirtualInterface20setInterfaceMIBdot11EP22apple80211_stat_reportP50apple80211_ManagementInformationBasedot11_counters") override;
    virtual void _abi_0c20() __asm__("__ZN23IO80211VirtualInterface13setFrameStatsEP22apple80211_stat_reportP25apple80211_frame_counters") override;
    virtual void _abi_0c28() __asm__("__ZN23IO80211VirtualInterface26setInfraSpecificFrameStatsEP22apple80211_stat_reportP31apple80211_infra_specific_stats") override;
    virtual void _abi_0c38() __asm__("__ZN23IO80211VirtualInterface16getWmeTxCountersEPy") override;
    virtual void _abi_0c48() __asm__("__ZN23IO80211VirtualInterface13setWoWEnabledEb") override;
    virtual void _abi_0c50() __asm__("__ZN23IO80211VirtualInterface10wowEnabledEv") override;
    virtual void _abi_0c58() __asm__("__ZN23IO80211VirtualInterface13printDataPathEP12userPrintCtx") override;
    virtual void _abi_0c68() __asm__("__ZN23IO80211VirtualInterface21findOrCreateFlowQueueE20IO80211FlowQueueHash") override;
    virtual void _abi_0c70() __asm__("__ZN23IO80211VirtualInterface30findOrCreateFlowQueueWithCacheE20IO80211FlowQueueHashPb") override;
    virtual void _abi_0c78() __asm__("__ZN23IO80211VirtualInterface21findExistingFlowQueueE20IO80211FlowQueueHash") override;
    virtual void _abi_0c80() __asm__("__ZN23IO80211VirtualInterface17removePacketQueueEPK20IO80211FlowQueueHash") override;
    virtual void _abi_0c88() __asm__("__ZN23IO80211VirtualInterface17flushPacketQueuesEv") override;
    virtual void _abi_0c90() __asm__("__ZN23IO80211VirtualInterface9cachePeerEP10ether_addrPj") override;
    virtual void _abi_0c98() __asm__("__ZN23IO80211VirtualInterface9shouldLogEy") override;
    virtual void _abi_0ca0() __asm__("__ZN23IO80211VirtualInterface9vlogDebugEyPKcP13__va_list_tag") override;
    virtual void _abi_0ca8() __asm__("__ZN23IO80211VirtualInterface12vlogDebugBPFEyPKcP13__va_list_tag") override;
    virtual void _abi_0cc0() __asm__("__ZN23IO80211VirtualInterface20getP2PSkywalkPeerMgrEv") override;
    virtual void _abi_0cd0() __asm__("__ZN23IO80211VirtualInterface8findPeerER10ether_addr") override;
    virtual void _abi_0db8() __asm__("__ZN23IO80211VirtualInterface16getEventPipeSizeEv") override;
    virtual void _abi_0dc0() __asm__("__ZN23IO80211VirtualInterface15createEventPipeEP20IO80211APIUserClient") override;
public:
    virtual bool init(IO80211Controller*, ether_addr*, unsigned int, char const*);
private:
    virtual void _abi_0e70() __asm__("__ZN23IO80211VirtualInterface12setLinkStateE16IO80211LinkStatej");
    virtual void _abi_0e78() __asm__("__ZN23IO80211VirtualInterface13forwardPacketEP20IO80211NetworkPacket");
    virtual void _abi_0e80() __asm__("__ZN23IO80211VirtualInterface11handleIoctlEP7__ifnetmPv");
    virtual void _abi_0e88() __asm__("__ZN23IO80211VirtualInterface14addPeerToCacheEPh");
    virtual void _abi_0e90() __asm__("__ZN23IO80211VirtualInterface19deletePeerFromCacheEPh");
    virtual void _abi_0e98() __asm__("__ZN23IO80211VirtualInterface14handleDebugCmdEP24apple80211_debug_command");
    virtual void _abi_0ea0() __asm__("__ZN23IO80211VirtualInterface20getPeerSlotDataStatsEP10ether_addrbP17peerSlotDataStats");
    virtual void _abi_0ea8() __asm__("__ZN23IO80211VirtualInterface16getPeerDataStatsEP10ether_addrbP16packetCounters_t");
    virtual void _abi_0eb0() __asm__("__ZN23IO80211VirtualInterface18clearPeerDataStatsEP10ether_addrb");
    virtual void _abi_0eb8() __asm__("__ZN23IO80211VirtualInterface34setAwdlCurrentChannelSequenceIndexEj");
    virtual void _abi_0ec0() __asm__("__ZN23IO80211VirtualInterface22isOutputFlowControlledEv");
    virtual void _abi_0ec8() __asm__("__ZN23IO80211VirtualInterface23setOutputFlowControlledEv");
    virtual void _abi_0ed0() __asm__("__ZN23IO80211VirtualInterface25clearOutputFlowControlledEv");
    virtual void _abi_0ed8() __asm__("__ZN23IO80211VirtualInterface15flushFlowQueuesEP10ether_addr");
    virtual void _abi_0ee0() __asm__("__ZN23IO80211VirtualInterface18configureAQMOutputEv");
    virtual void _abi_0ee8() __asm__("__ZN23IO80211VirtualInterface11attachToBpfEv");
    virtual void _abi_0ef0() __asm__("__ZN23IO80211VirtualInterface14configureIfnetEv");
    virtual void _abi_0ef8() __asm__("__ZN23IO80211VirtualInterface5resetEv");
    virtual void _abi_0f00() __asm__("__ZN23IO80211VirtualInterface25dupAndTransmitMcastPacketEP20IO80211NetworkPacketPhS2_");
    virtual void _abi_0f08() __asm__("__ZN23IO80211VirtualInterface19freeMulticastPacketEP20IO80211NetworkPacket");
    virtual void _abi_0f10() __asm__("__ZN23IO80211VirtualInterface22triggerAWDLMulticastTxEjh");
    virtual void _abi_0f18() __asm__("__ZN23IO80211VirtualInterface14p2pMulticastTxEPP20IO80211NetworkPacketj");
    virtual void _abi_0f20() __asm__("__ZN23IO80211VirtualInterface14p2pMulticastTxEjb");
    virtual void _abi_0f28() __asm__("__ZN23IO80211VirtualInterface22signalMulticastPacketsEjj");
public:
    virtual void sendPendingPacketsToStack(IO80211NetworkPacket**, unsigned int);
    virtual void freePendingPackets(IO80211NetworkPacket**, unsigned int);
    virtual IOReturn setMacAddress(ether_addr&) = 0;
private:
    virtual void _abi_0f48() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface0Ev");
    virtual void _abi_0f50() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface1Ev");
    virtual void _abi_0f58() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface2Ev");
    virtual void _abi_0f60() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface3Ev");
    virtual void _abi_0f68() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface4Ev");
    virtual void _abi_0f70() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface5Ev");
    virtual void _abi_0f78() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface6Ev");
    virtual void _abi_0f80() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface7Ev");
    virtual void _abi_0f88() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface8Ev");
    virtual void _abi_0f90() __asm__("__ZN23IO80211VirtualInterface33_RESERVEDIO80211VirtualInterface9Ev");
    virtual void _abi_0f98() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface10Ev");
    virtual void _abi_0fa0() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface11Ev");
    virtual void _abi_0fa8() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface12Ev");
    virtual void _abi_0fb0() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface13Ev");
    virtual void _abi_0fb8() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface14Ev");
    virtual void _abi_0fc0() __asm__("__ZN23IO80211VirtualInterface34_RESERVEDIO80211VirtualInterface15Ev");
};
static_assert(sizeof(IO80211VirtualInterface)==0x130);

class IO80211AWDLProtocol : public IO80211VirtualInterface {
    OSDeclareAbstractStructors(IO80211AWDLProtocol)
public:
    // Order follows system dispatch indices. System request buffers are valid only during callbacks.
    virtual IOReturn getSSID(apple80211_ssid_data*) = 0;
    virtual IOReturn getCHANNEL(apple80211_channel_data*) = 0;
    virtual IOReturn getBSSID(apple80211_bssid_data*) = 0;
    virtual IOReturn getSTATE(apple80211_state_data*) = 0;
    virtual IOReturn getAWDL_SYNC_PARAMS(apple80211_awdl_sync_params*) = 0;
    virtual IOReturn getAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled*) = 0;
    virtual IOReturn getAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter*) = 0;
    virtual IOReturn getAWDL_ELECTION_ID(apple80211_awdl_election_id*) = 0;
    virtual IOReturn getAWDL_ELECTION_METRIC(apple80211_awdl_election_metric*) = 0;
    virtual IOReturn getAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence*) = 0;
    virtual IOReturn getPEER_CACHE_MAXIMUM_SIZE(apple80211_peer_cache_maximum_size*) = 0;
    virtual IOReturn getAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel*) = 0;
    virtual IOReturn getAWDL_SYNC_STATE(apple80211_awdl_sync_state*) = 0;
    virtual IOReturn getAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds*) = 0;
    virtual IOReturn getAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode*) = 0;
    virtual IOReturn getAWDL_ELECTION_PARAMS(apple80211_awdl_election_params*) = 0;
    virtual IOReturn getAWDL_DEVICE_CAPABILITIES(apple80211_awdl_device_capabilities*) = 0;
    virtual IOReturn getAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel*) = 0;
    virtual IOReturn getAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode*) = 0;
    virtual IOReturn getAWDL_MIN_RATE(apple80211_awdl_min_rate*) = 0;
    virtual IOReturn getAWDL_ENCRYPTION_TYPE(apple80211_encrypt*) = 0;
    virtual IOReturn getAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period*) = 0;
    virtual IOReturn getAWDL_DEV_STATS(apple80211_awdl_dev_stats*) = 0;
    virtual IOReturn getAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config*) = 0;
    virtual IOReturn getAWDL_CCA(apple80211_awdl_cca*) = 0;
    virtual IOReturn getAWDL_AF_SECONDARY_PAYLOAD_CAPABILITIES(apple80211_awdl_cap*) = 0;
    virtual IOReturn getLLW_PARAMS(apple80211_llw_params*) = 0;
    virtual IOReturn setSSID(apple80211_ssid_data*) = 0;
    virtual IOReturn setCHANNEL(apple80211_channel_data*) = 0;
    virtual IOReturn setAWDL_SYNC_PARAMS(apple80211_awdl_sync_params*) = 0;
    virtual IOReturn setAWDL_SYNC_ENABLED(apple80211_awdl_sync_enabled*) = 0;
    virtual IOReturn setAWDL_EXTENSION_STATE_MACHINE_PARAMETERS(apple80211_awdl_extension_state_machine_parameter*) = 0;
    virtual IOReturn setAWDL_ELECTION_ID(apple80211_awdl_election_id*) = 0;
    virtual IOReturn setAWDL_BSSID(apple80211_awdl_bssid*) = 0;
    virtual IOReturn setAWDL_ELECTION_METRIC(apple80211_awdl_election_metric*) = 0;
    virtual IOReturn setAWDL_SYNCHRONIZATION_CHANNEL_SEQUENCE(apple80211_awdl_sync_channel_sequence*) = 0;
    virtual IOReturn setAWDL_MASTER_CHANNEL(apple80211_awdl_master_channel*) = 0;
    virtual IOReturn setAWDL_SYNC_STATE(apple80211_awdl_sync_state*) = 0;
    virtual IOReturn setAWDL_ELECTION_RSSI_THRESHOLDS(apple80211_awdl_election_rssi_thresholds*) = 0;
    virtual IOReturn setAWDL_PRESENCE_MODE(apple80211_awdl_presence_mode*) = 0;
    virtual IOReturn setPEER_CACHE_CONTROL(apple80211_peer_cache_control*) = 0;
    virtual IOReturn setAWDL_OOB_REQUEST(apple80211_awdl_oob_request*) = 0;
    virtual IOReturn setAWDL_SYNC_FRAME_TEMPLATE(apple80211_awdl_sync_frame_template*) = 0;
    virtual IOReturn setAWDL_ELECTION_PARAMS(apple80211_awdl_election_params*) = 0;
    virtual IOReturn setAWDL_PEER_TRAFFIC_REGISTRATION(apple80211_awdl_peer_traffic_registration*) = 0;
    virtual IOReturn setAWDL_SECONDARY_MASTER_CHANNEL(apple80211_awdl_secondary_master_channel*) = 0;
    virtual IOReturn setAWDL_AF_TX_MODE(apple80211_awdl_af_tx_mode*) = 0;
    virtual IOReturn setAWDL_MIN_RATE(apple80211_awdl_min_rate*) = 0;
    virtual IOReturn setAWDL_ENCRYPTION_KEYS(apple80211_key*) = 0;
    virtual IOReturn setAWDL_ENCRYPTION_TYPE(apple80211_encrypt*) = 0;
    virtual IOReturn setAWDL_OOB_AUTO_REQUEST(apple80211_awdl_oob_request*) = 0;
    virtual IOReturn setAWDL_TXCAL_PERIOD(apple80211_awdl_txcal_period*) = 0;
    virtual IOReturn setAWDL_AWDL_ADVERTISERS(awdl_peer_advert_add*) = 0;
    virtual IOReturn setAWDL_DFSP_CONFIG(apple80211_awdl_dfsp_config*) = 0;
    virtual IOReturn setAWDL_DFSP_UCSA_CONFIG(apple80211_awdl_dfsp_ucsa_config*) = 0;
    virtual IOReturn setCOMPANION_SKYWALK_IF_CREATE(apple80211_companion_skywalk_if_create*) = 0;
    virtual IOReturn setAWDL_OOB_SEC_PAYLOAD_REQUEST(apple80211_awdl_af_sec_payload_request*) = 0;
    virtual IOReturn setLLW_PARAMS(apple80211_llw_params*) = 0;
    virtual IOReturn setTX_RATE(apple80211_tx_rate*) = 0;
    virtual IOReturn setP2P_COEX_PROTECTION(apple80211_p2p_coex_protection*) = 0;
    virtual IOReturn setPSF_DWELL(apple80211_awdl_psf_dwell_params*) = 0;
    virtual IOReturn setAWDL_CONFIG(apple80211_awdl_config_request*) = 0;
    virtual IOReturn setAWDL_RTG_PEER_STATS_CONFIG(apple80211_rtg_peer_stats_cfg*) = 0;
};
static_assert(sizeof(IO80211AWDLProtocol)==0x130);
