#pragma once

#include <stdint.h>

// Import upstream only inside the vendor backend. tools/vendors/mediatek/mt76.py exports pinned originals from local
// storage.
#define BIT(n) (1u << (n))
#define GENMASK(hi, lo) ((~0u << (lo)) & (~0u >> (31 - (hi))))
#include <mt7921/regs.h>

namespace wa::mt792x::reg {

// Fixed CONN_INFRA mapping from mt7921/pci.c. Initial checks use only this range.
static_assert(MT_CONN_ON_LPCTL == 0x7c060010);
constexpr uint32_t power = 0xe0000 + (MT_CONN_ON_LPCTL - 0x7c060000);
constexpr uint32_t firmwareStatus = 0xe0000 + (MT_CONN_ON_MISC - 0x7c060000);
constexpr uint32_t firmwareMask = MT_TOP_MISC_FW_STATE;
constexpr uint32_t sync = PCIE_LPCR_HOST_OWN_SYNC;
constexpr uint32_t firmware = PCIE_LPCR_HOST_SET_OWN;
constexpr uint32_t host = PCIE_LPCR_HOST_CLR_OWN;
constexpr uint32_t selector = MT_HIF_REMAP_L1;
constexpr uint32_t mask = MT_HIF_REMAP_L1_MASK;
constexpr uint32_t page = MT_HW_CHIPID >> 16;
constexpr uint32_t chip = MT_HIF_REMAP_BASE_L1 + (MT_HW_CHIPID & MT_HIF_REMAP_L1_OFFSET);
constexpr uint32_t revision = MT_HIF_REMAP_BASE_L1 + (MT_HW_REV & MT_HIF_REMAP_L1_OFFSET);
constexpr uint32_t dma = MT_WFDMA0_GLO_CFG;
constexpr uint32_t active = MT_WFDMA0_GLO_CFG_TX_DMA_EN | MT_WFDMA0_GLO_CFG_TX_DMA_BUSY |
                            MT_WFDMA0_GLO_CFG_RX_DMA_EN | MT_WFDMA0_GLO_CFG_RX_DMA_BUSY;
static_assert((MT_HW_REV >> 16) == page && mask == 0xffff);
static_assert(power == 0xe0010 && selector == 0xfe24c && chip == 0x40200 &&
              revision == 0x40204 && page == 0x7001 && dma == 0xd4208 && active == 0xf);
static_assert(host == 2 && firmware == 1 && sync == 4);
static_assert(firmwareStatus == 0xe00f0 && firmwareMask == 7);

// Second phase only. Reset through the selected L1 page, then configure the host at fixed addresses.
constexpr uint32_t resetPage = MT_WFSYS_SW_RST_B >> 16;
constexpr uint32_t reset = MT_HIF_REMAP_BASE_L1 + (MT_WFSYS_SW_RST_B & 0xffff);
constexpr uint32_t resetBit = WFSYS_SW_RST_B;
constexpr uint32_t initDone = WFSYS_SW_INIT_DONE;
constexpr uint32_t topPage = MT_TOP_LPCR_HOST_BAND0 >> 16;
constexpr uint32_t lpcr = MT_HIF_REMAP_BASE_L1 + (MT_TOP_LPCR_HOST_BAND0 & 0xffff);
constexpr uint32_t driverOwn = MT_TOP_LPCR_HOST_DRV_OWN;
constexpr uint32_t firmwareOwn = MT_TOP_LPCR_HOST_FW_OWN;
constexpr uint32_t mode = MT_SWDEF_MODE - 0x410000 + 0x90000;
constexpr uint32_t pm = MT_PCIE_MAC_PM;
constexpr uint32_t disableL0s = MT_PCIE_MAC_PM_L0S_DIS;
constexpr uint32_t romReady = MT_TOP_MISC2_FW_PWR_ON;
constexpr uint32_t n9Ready = MT_TOP_MISC2_FW_N9_RDY;
constexpr uint32_t tx = MT_TX_RING_BASE;
constexpr uint32_t rx = MT_RX_EVENT_RING_BASE;
constexpr uint32_t txPrefetch = MT_WFDMA0_TX_RING0_EXT_CTRL;
constexpr uint32_t rxPrefetch = MT_WFDMA0_RX_RING0_EXT_CTRL;
constexpr uint32_t dmaReset = MT_WFDMA0_RST;
constexpr uint32_t dmaLogic = MT_WFDMA0_RST_DMASHDL_ALL_RST | MT_WFDMA0_RST_LOGIC_RST;
constexpr uint32_t dmaEnable = MT_WFDMA0_GLO_CFG_TX_DMA_EN | MT_WFDMA0_GLO_CFG_RX_DMA_EN;
constexpr uint32_t dmaDisable = dmaEnable | MT_WFDMA0_GLO_CFG_CSR_DISP_BASE_PTR_CHAIN_EN |
    MT_WFDMA0_GLO_CFG_OMIT_TX_INFO | MT_WFDMA0_GLO_CFG_OMIT_RX_INFO |
    MT_WFDMA0_GLO_CFG_OMIT_RX_INFO_PFET2;
constexpr uint32_t dmaOptions = MT_WFDMA0_GLO_CFG_TX_WB_DDONE |
    MT_WFDMA0_GLO_CFG_FIFO_LITTLE_ENDIAN | MT_WFDMA0_GLO_CFG_CLK_GAT_DIS |
    MT_WFDMA0_GLO_CFG_OMIT_TX_INFO | MT_WFDMA0_GLO_CFG_DMA_SIZE |
    MT_WFDMA0_GLO_CFG_FIFO_DIS_CHECK | MT_WFDMA0_GLO_CFG_RX_WB_DDONE |
    MT_WFDMA0_GLO_CFG_CSR_DISP_BASE_PTR_CHAIN_EN | MT_WFDMA0_GLO_CFG_OMIT_RX_INFO_PFET2;
constexpr uint32_t extended = MT_WFDMA0_GLO_CFG_ADDR_EXT_EN;
constexpr uint32_t cfgExtra = MT_WFDMA0_GLO_CFG_EXT0;
constexpr uint32_t scheduler = MT_WFDMA0_GLO_CFG_EXT0_CSR_TX_DMASHDL_EN;
constexpr uint32_t schedulerCtrl = MT_DMASHDL_SW_CONTROL - 0x7c020000 + 0xd0000;
constexpr uint32_t bypass = MT_DMASHDL_DMASHDL_BYPASS;
constexpr uint32_t resetTx = MT_WFDMA0_RST_DTX_PTR;
constexpr uint32_t delay = MT_WFDMA0_PRI_DLY_INT_CFG0;
constexpr uint32_t dummy = MT_WFDMA_DUMMY_CR - 0x54000000 + 0x2000;
constexpr uint32_t reinit = MT_WFDMA_NEED_REINIT;
constexpr uint32_t interruptStatus = MT_WFDMA0_HOST_INT_STA;
constexpr uint32_t interruptMask = MT_WFDMA0_HOST_INT_ENA;
constexpr uint32_t interruptPcie = MT_PCIE_MAC_INT_ENABLE;
constexpr uint32_t events = MT_INT_RX_DONE_WM | MT_INT_RX_DONE_WM2;
// RX0 carries firmware events, RX2 data and RX4 auxiliary events including TX_FREE. TX0 descriptor
// consumption cannot release data pages. Enable only these three RX interrupts at runtime.
constexpr uint32_t runtimeEvents = MT_INT_RX_DONE_ALL;
static_assert(runtimeEvents==0x400005);
constexpr uint32_t commandDone = MT_INT_TX_DONE_MCU_WM;
constexpr uint32_t scatterDone = MT_INT_TX_DONE_FWDL;
static_assert(resetPage == 0x1800 && reset == 0x40140 && topPage == 0x1806 && lpcr == 0x40010);
static_assert(mode == 0x9f23c && schedulerCtrl == 0xd6004 && dummy == 0x2120);
static_assert(tx == 0xd4300 && rx == 0xd4500 && dmaEnable == 5 && n9Ready == 3);
static_assert(events == 0x400001 && commandDone == 0x8000000 && scatterDone == 0x4000000);

// Use fixed mt7921/pci.c windows without L1 changes during RX. Enable only the first band's RX.
constexpr uint32_t mdp = MT_MDP_DCR0 - 0x820cd000 + 0x0f000;
constexpr uint32_t mdpSize = MT_MDP_DCR1 - 0x820cd000 + 0x0f000;
constexpr uint32_t tmacCtcr0 = MT_TMAC_CTCR0(0) - 0x820e4000 + 0x21000;
constexpr uint32_t ctcr0Mask = MT_TMAC_CTCR0_INS_DDLMT_REFTIME |
    MT_TMAC_CTCR0_INS_DDLMT_EN | MT_TMAC_CTCR0_INS_DDLMT_VHT_SMPDU_EN;
constexpr uint32_t ctcr0Bits = 0x3fu |
    MT_TMAC_CTCR0_INS_DDLMT_EN | MT_TMAC_CTCR0_INS_DDLMT_VHT_SMPDU_EN;
constexpr uint32_t wfDma = MT_DMA_DCR0(0) - 0x820e7000 + 0x21e00;
constexpr uint32_t wtblRscr = MT_WTBLOFF_TOP_RSCR(0) - 0x820e9000 + 0x23400;
constexpr uint32_t rscrMask = MT_WTBLOFF_TOP_RSCR_RCPI_MODE | MT_WTBLOFF_TOP_RSCR_RCPI_PARAM;
constexpr uint32_t rscrBits = 3u << 24;
constexpr uint32_t wtblUpdate = MT_WTBL_UPDATE - 0x820d0000 + 0x30000;
constexpr uint32_t wtblUpdateIdx = MT_WTBL_UPDATE_WLAN_IDX;
constexpr uint32_t wtblAdmClear = MT_WTBL_UPDATE_ADM_COUNT_CLEAR;
constexpr uint32_t wtblUpdateBusy = MT_WTBL_UPDATE_BUSY;
constexpr unsigned wtblSize = 20;
constexpr uint32_t filter = MT_WF_RFCR(0) - 0x820e5000 + 0x21400;
constexpr uint32_t translation = MT_MDP_DCR0_RX_HDR_TRANS_EN | MT_MDP_DCR0_DAMSDU_EN;
constexpr uint32_t rxLength = MT_DMA_DCR0_MAX_RX_LEN;
constexpr uint32_t group5 = MT_DMA_DCR0_RXD_G5_EN;
constexpr uint32_t multicast = MT_WF_RFCR_DROP_MCAST | MT_WF_RFCR_DROP_MCAST_FILTERED;
constexpr uint32_t admit = MT_WF_RFCR_DROP_BCAST | MT_WF_RFCR_DROP_OTHER_BEACON |
    MT_WF_RFCR_DROP_A3_BSSID | MT_WF_RFCR_DROP_A2_BSSID | MT_WF_RFCR_DROP_OTHER_BSS |
    MT_WF_RFCR_DROP_A3_MAC;
constexpr uint32_t reject = MT_WF_RFCR_DROP_FCSFAIL | MT_WF_RFCR_DROP_VERSION |
    MT_WF_RFCR_DROP_PROBEREQ | MT_WF_RFCR_DROP_CTL_RSV | MT_WF_RFCR_DROP_CTS |
    MT_WF_RFCR_DROP_RTS | MT_WF_RFCR_DROP_OTHER_UC | MT_WF_RFCR_DROP_NDPA |
    MT_WF_RFCR_DROP_UNWANTED_CTL;
static_assert(mdp == 0xf000 && mdpSize == 0xf004 && tmacCtcr0 == 0x210f4 &&
              wfDma == 0x21e00 && wtblRscr == 0x23408 && wtblUpdate == 0x34230 &&
              filter == 0x21400 && !(admit & reject));
static_assert(ctcr0Mask == 0x6003f && ctcr0Bits == 0x6003f &&
              rscrMask == 0xc3000000u && rscrBits == 0x03000000u);
static_assert(wtblUpdateIdx == 0x3ff && wtblAdmClear == 0x1000 && wtblUpdateBusy == 0x80000000u);
static_assert(rxLength == MT_MDP_DCR1_MAX_RX_LEN && rxLength == 0xfff8);

} // namespace wa::mt792x::reg

#undef BIT
#undef GENMASK
