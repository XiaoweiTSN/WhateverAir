#include "vendors/mediatek/mt792x/phy.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

using namespace wa;

int main() {
    const ChannelSpec channels[] = {
        {2, 1, 1, 20}, {2, 1, 3, 40}, {2, 6, 4, 40}, {2, 6, 8, 40}, {2, 13, 11, 40},
        {5, 36, 36, 20}, {5, 36, 38, 40}, {5, 40, 38, 40}, {5, 36, 42, 80}, {5, 48, 42, 80},
        {5, 149, 155, 80}, {5, 153, 155, 80}, {5, 157, 155, 80}, {5, 161, 155, 80},
        {5, 161, 159, 40}, {5, 165, 165, 20},
    };
    for (const auto &ch : channels) {
        uint8_t ref[76], got[76], refRlm[20], gotRlm[20];
        assert(fread(ref, 1, 76, stdin) == 76);
        assert(mt792x::encodeChanInfo(ch, false, got) && !memcmp(ref, got, 76));
        assert(fread(ref, 1, 76, stdin) == 76);
        assert(mt792x::encodeChanInfo(ch, true, got) && !memcmp(ref, got, 76));
        assert(fread(refRlm, 1, 20, stdin) == 20);
        assert(mt792x::encodeRlm(ch, true, gotRlm) && !memcmp(refRlm, gotRlm, 20));
        if (ch.band == 2) {
            assert(mt792x::encodeRlm(ch, false, gotRlm) && gotRlm[14] == 0);
        }
    }
    // Reject illegal widths and 6 GHz during encoding.
    uint8_t badInfo[76]{}, badRlm[20]{};
    assert(!mt792x::encodeChanInfo({6, 1, 1, 20}, true, badInfo));
    assert(!mt792x::encodeRlm({5, 161, 161, 80}, true, badRlm));

    const struct {
        ChannelSpec ch;
        PhyMode mode;
        uint8_t streams, peerRxNss, ampdu, mcs0, mcs1;
        uint16_t htCap, rates, basic;
        uint32_t vhtCap;
        uint16_t peerRxVht, peerTxVht;
        uint16_t localTxHe, peerRxHe, peerTxHe, heRts;
        uint8_t hePe, heColor, heMac[6], hePhy[11];
    } cases[] = {
        {{2, 1, 1, 20}, PhyMode::Legacy, 1, 1, 0, 0, 0, 0, 0x0fff, 0x000f, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{2, 6, 6, 20}, PhyMode::Ht, 1, 1, 0x12, 0xff, 0, 0x002c, 0x0fff, 0x000f, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{2, 6, 8, 40}, PhyMode::Ht, 2, 2, 0x17, 0xff, 0xff, 0x01e5, 0x0fff, 0x0015, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{5, 165, 165, 20}, PhyMode::Legacy, 1, 1, 0, 0, 0, 0, 0x0ff0, 0x0150, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{5, 161, 161, 20}, PhyMode::Ht, 1, 1, 0x12, 0xff, 0, 0x002c, 0x0ff0, 0x0150, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{5, 161, 159, 40}, PhyMode::Ht, 2, 2, 0x13, 0xff, 0xff, 0x01ef, 0x0ff0, 0x0150, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{5, 165, 165, 20}, PhyMode::Vht, 1, 1, 0x12, 0xff, 0, 0x012d, 0x0ff0, 0x0150, 0x33800110, 0xfffe, 0xfffe, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{5, 161, 159, 40}, PhyMode::Vht, 2, 2, 0x11, 0xff, 0xff, 0x01ef, 0x0ff0, 0x0150, 0x32800190, 0xfffa, 0xfffa, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{5, 161, 155, 80}, PhyMode::Vht, 2, 2, 0x12, 0xff, 0xff, 0x01ef, 0x0ff0, 0x0150, 0x338001b0, 0xfffa, 0xfffa, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{5, 36, 42, 80}, PhyMode::Vht, 2, 1, 0x13, 0xff, 0xff, 0x01e5, 0x0ff0, 0x0150, 0x308001a0, 0xfffe, 0xfffa, 0xffff, 0xffff, 0xffff, 0, 0, 0, {}, {}},
        {{2, 1, 1, 20}, PhyMode::He, 1, 1, 0x12, 0xff, 0, 0x012d, 0x0fff, 0x000f, 0, 0xffff, 0xffff, 0xfffe, 0xfffe, 0xfffe, 0, 0, 0x80,
         {0x01, 0x08, 0x00, 0x1a, 0x00, 0x00}, {0x20, 0x70, 0x0a, 0x12, 0x00, 0x00, 0x20, 0x06, 0x40, 0x3d, 0x00}},
        {{2, 6, 8, 40}, PhyMode::He, 2, 2, 0x17, 0xff, 0xff, 0x01ef, 0x0fff, 0x0015, 0, 0xffff, 0xffff, 0xfffa, 0xfffa, 0xfffa, 512, 2, 19,
         {0x01, 0x08, 0x08, 0x1a, 0x04, 0x00}, {0x22, 0x73, 0x0e, 0x36, 0x00, 0x00, 0x20, 0x06, 0x53, 0x3f, 0x00}},
        {{5, 161, 155, 80}, PhyMode::He, 2, 2, 0x12, 0xff, 0xff, 0x01ef, 0x0ff0, 0x0150, 0x338001b0, 0xfffa, 0xfffa, 0xfffa, 0xfffa, 0xfffa, 1023, 4, 27,
         {0x01, 0x08, 0x08, 0x1a, 0x04, 0x00}, {0x44, 0x70, 0x0e, 0x12, 0x00, 0x00, 0x20, 0x06, 0xd1, 0x3f, 0x00}},
        {{5, 36, 38, 40}, PhyMode::He, 2, 1, 0x13, 0xff, 0xff, 0x01e5, 0x0ff0, 0x0150, 0x30800190, 0xfffe, 0xfffa, 0xfffa, 0xfffe, 0xfffa, 0, 0, 41,
         {0x01, 0x04, 0x00, 0x12, 0x00, 0x00}, {0x44, 0x61, 0x0a, 0x09, 0x00, 0x00, 0x00, 0x04, 0x80, 0x0e, 0x00}},
    };
    for (const auto &c : cases) {
        LinkPhy phy{};
        phy.channel = c.ch.packed();
        phy.mode = c.mode;
        phy.streams = c.streams;
        phy.peerRxNss = c.peerRxNss;
        phy.htAmpdu = c.ampdu;
        phy.htMcs[0] = c.mcs0;
        phy.htMcs[1] = c.mcs1;
        phy.htCap = c.htCap;
        phy.vhtCap = c.vhtCap;
        // LinkPhy uses local perspective. *TxMcs = peer RX, *RxMcs = peer TX.
        phy.vhtTxMcs = c.peerRxVht;
        phy.vhtRxMcs = c.peerTxVht;
        phy.heTxMcs = c.peerRxHe;
        phy.heRxMcs = c.peerTxHe;
        phy.heRtsThres = c.heRts;
        phy.hePeDuration = c.hePe;
        phy.heBssColor = c.heColor;
        memcpy(phy.heMac, c.heMac, 6);
        memcpy(phy.hePhy, c.hePhy, 11);

        uint8_t refModes[2];
        assert(fread(refModes, 1, 2, stdin) == 2);
        const bool low = c.ch.band == 2;
        assert(mt792x::bssPhyMode(low, phy) == refModes[0]);
        assert(mt792x::phyTypeBits(low, phy) == refModes[1]);

        uint16_t lens[2];
        assert(fread(lens, sizeof lens, 1, stdin) == 1);
        uint8_t refSta[256]{}, refWtbl[256]{}, gotSta[256]{}, gotWtbl[256]{};
        assert(lens[0] <= sizeof refSta && lens[1] <= sizeof refWtbl);
        assert(fread(refSta, 1, lens[0], stdin) == lens[0]);
        assert(fread(refWtbl, 1, lens[1], stdin) == lens[1]);

        unsigned staCount = 0, wtblCount = 0;
        const auto staLen = mt792x::encodeStaPhyTlvs(phy, c.rates, c.basic, false, gotSta, staCount);
        const auto wtblLen = mt792x::encodeWtblPhyTlvs(phy, gotWtbl, wtblCount);
        assert(staLen == lens[0] && !memcmp(refSta, gotSta, staLen));
        assert(wtblLen == lens[1] && !memcmp(refWtbl, gotWtbl, wtblLen));
        assert(staCount == 3u + unsigned(phy.active()) + unsigned(phy.vht()) + 2u * unsigned(phy.he()));
        assert(wtblCount == 1u + unsigned(phy.active()) + unsigned(phy.vht()));
        if (phy.he()) {
            uint8_t refBssHe[28]{}, gotBssHe[28]{};
            assert(fread(refBssHe, 1, sizeof refBssHe, stdin) == sizeof refBssHe);
            assert(mt792x::encodeBssHe(phy, c.localTxHe, true, gotBssHe) &&
                   !memcmp(refBssHe, gotBssHe, sizeof refBssHe));
            // Clear BSS Color on link down.
            assert(mt792x::encodeBssHe(phy, c.localTxHe, false, gotBssHe) && !gotBssHe[24] && !gotBssHe[25]);
        }
    }
    assert(getchar() == EOF);
    puts("MT7922 wide-channel switching, BSS RLM/HE/Color, STA_REC and WTBL HT/VHT/HE matched Linux mt76 byte for byte");
    return 0;
}
