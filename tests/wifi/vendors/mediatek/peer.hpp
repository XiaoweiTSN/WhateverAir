#pragma once
#include "tests/wifi/vendors/mediatek/mt76/fixture.hpp"
#include "vendors/mediatek/mt792x/scan_run.hpp"
#include "mt76-ciphers.h"

namespace {
constexpr Region china =
#include "region_CN.inc"
;
struct Peer : Card::Peer {
    enum class Fault { None, Rejected, Mismatch, Silence, Short, Empty, WrongSequence, Crash };
    Fault fault = Fault::None;
    uint32_t rejection=1;
    bool omitExtId=false;
    unsigned switches = 0, paths = 0, commands = 0, scans = 0, power = 0;
    uint8_t firstChannel = 0, secondChannel=0, names = 0;
    uint8_t lastScan = 0, scanCount = 0, lastChannel = 0, lastCenter = 0, lastBw = 0;
    uint8_t pathChannel = 0, pathCenter = 0, pathBw = 0;
    bool powerChannels[256]{};
    char domainCode[2]{};
    unsigned domains=0;
    bool powerComplete = false, pathSet = false;
    bool autoDone = true, duplicate = false;
    static void done(Card &card, uint8_t token, unsigned count) {
        auto *p = card.radio.event(card,4,13,0,476);
        p[0] = token;
        p[4] = count;
        p[5] = 7;
        p[6] = 4;
    }
    void transmit(Card &, unsigned) override { assert(false); }
    virtual void payload(Card &, unsigned, const uint8_t *, unsigned) {}
    void command(Card &card, const uint8_t *p, unsigned n) override {
        ++commands;
        const bool uni = p[43] == 7;
        const unsigned cid = uni ? p[34] : p[36], head = uni ? 48 : 64;
        const unsigned seq = p[39];
        assert(n > head && seq && seq <= 15 && p[37] == 0xa0 && p[3] == 0x41);
        assert(p[0] + unsigned(p[1]) * 256 == n && p[32] + unsigned(p[33])*256 == n - 32);
        if (!uni && cid != 0xed) {
            assert(!p[43]);
            if (cid == 0x0f) {
                ++domains;
                memcpy(domainCode,p+64,2);
                memset(powerChannels, 0, sizeof powerChannels);
                powerComplete = false;
            }
            if (cid == 0x5d) {
                assert(n == 64u + 44 + p[68]*162u && p[68] && p[68] <= 8 && !powerComplete);
                assert(!memcmp(domainCode,p+72,2));
                const uint8_t band = p[69];
                assert(band == 1 || band == 2);
                for (unsigned j = 0; j < p[68]; ++j) {
                    const auto ch = p[64 + 44 + j * 162];
                    assert(ch && ((ch <= 14) == (band == 1)) && !powerChannels[ch]);
                    powerChannels[ch] = true;
                }
                powerComplete = p[70] != 0;
                power += p[68];
            }
            if (cid == 3) {
                assert(n == 64 + 1186 && p[64+158] == 4);
                lastScan = p[64];
                scanCount = p[64+159] + p[64+826];
                ++scans;
                assert(scanCount && scanCount <= 64);
                const auto channel = p[64+161];
                firstChannel=channel;
                secondChannel=p[64+163];
                names=p[64+4];
                card.radio.beacon(card,2,channel);
                if (autoDone) done(card,lastScan,scanCount);
            }
            return;
        }
        const auto ext = uni ? cid : p[41];
        if (!uni && ext == 0x4e) {
            ++paths;
            pathSet=true;
            assert(n == 64 + 76);
            pathChannel = p[64];
            pathCenter = p[65];
            pathBw = p[66];
            assert(powerComplete && powerChannels[pathChannel] && powerChannels[pathCenter]);
        }
        if (!uni && ext == 8) {
            ++switches;
            assert(n == 64 + 76);
            const auto previous=lastChannel;
            lastChannel = p[64];
            lastCenter = p[65];
            lastBw = p[66];
            assert(powerComplete && powerChannels[lastChannel] && powerChannels[lastCenter]);
            if (pathSet) assert(lastChannel==pathChannel && lastCenter==pathCenter && lastBw==pathBw);
            else assert(previous && (previous<=14)==(lastChannel<=14) && (pathChannel<=14)==(lastChannel<=14));
            pathSet=false;
        }
        if (fault == Fault::Silence) return;
        const uint8_t event = fault == Fault::Crash ? 0xf0 : uni ? 1 : 0xed;
        const unsigned actual = fault == Fault::WrongSequence ? (seq%15 + 1) : seq;
        if (fault==Fault::Empty) {
            card.radio.event(card,4,event,actual,0);
            return;
        }
        auto *r = card.radio.event(card,4,event,actual,fault == Fault::Short ? 2 : 8);
        r[0] = fault == Fault::Mismatch ? ext+1 : (!uni && omitExtId ? 0 : ext);
        if (fault == Fault::Rejected)
            for (unsigned i=0;i<4;++i) r[4+i]=uint8_t(rejection>>(8*i));
        if (duplicate) card.radio.event(card,4,event,actual,8)[0] = ext;
        if (fault == Fault::None) payload(card,uni ? cid : 256 + ext,p+head,n-head);
    }
};
}
