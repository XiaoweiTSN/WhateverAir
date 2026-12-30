#pragma once
#include "wlan.hpp"
#include "bridge/radio.hpp"
#include <functional>

namespace {
using namespace wlan;

// Identify each STA solely by the authentication frame's sender. Association and data must match.
struct WirelessAp {
#ifdef WA_AWDL
    // With an independent receiver, undelivered unicast must never get an ACK on the device.
    std::function<bool(ChannelSpec,const uint8_t *,unsigned)> handset;
    std::function<void(ChannelSpec,const uint8_t *,unsigned)> listener;
    struct Broadcast { unsigned channel; Bytes bytes; };
    std::vector<Broadcast> broadcasts,directFrames,directActions;
    void direct(unsigned tuned,const uint8_t *p,unsigned n) {
        if (n>=30 && p[0]==0xd0 && p[24]==3 && !(p[4]&1)) {
            assert(tuned);
            directActions.push_back({tuned,Bytes(p,p+n)});
            return;
        }
        assert(tuned && n>=40 && (p[0]==8 || p[0]==0x88 || (p[0]==0xd0 && p[30]==3 && !(p[4]&1))));
        directFrames.push_back({tuned,Bytes(p,p+n)});
    }
    void overhear(ChannelSpec tuned,const uint8_t *p,unsigned n) {
        assert(n>=40 && tuned.primary && p[0]==0xd0 && !p[1] && p[24]==127);
        for (unsigned i=4;i<10;++i) assert(p[i]==255);
        broadcasts.push_back({tuned.primary,Bytes(p,p+n)});
        if (listener) listener(tuned,p,n);
    }
#endif
    enum TxSample { NoSample, Ofdm54, Ht20Long, Vht80Short, He80Mid };
    TxSample report=NoSample;
    // Subscribe only for a single probe group. Record the radio's channel and probe mode and fail on repeats.
    struct ObservedScan {
        uint8_t mode[197]{};
        void visit(unsigned ch,bool active) {
            assert(ch && ch<sizeof mode && !mode[ch]);
            mode[ch]=active ? 2 : 1;
        }
    };
    ObservedScan *observed=nullptr;
    // APs on the same medium handle their own addressed frames with separate station and key state.
    WirelessAp *neighbour = nullptr;
    uint8_t channel = 161;
    int8_t signal = -46;
    int8_t beaconSignal(const Bytes &frame) const {
        if (frame.size()>=24 && frame[0]==0x80) {
            for (auto *point=this;point;point=point->neighbour)
                if (!memcmp(frame.data()+16,point->address,6)) return point->signal;
        }
        return -46;
    }
    unsigned transmissions = 0, searches = 0;
    bool probeOnly = false;
    template<class F> void advertisements(F emit) {
        for (auto *point=this;point;point=point->neighbour) {
            if (!point->advertise) continue;
            auto frame=point->advertisement();
            if (point->probeOnly) frame[0]=0x50;
            emit(frame,point->channel,point->signal);
        }
    }
    const uint8_t *address = wlan::ap;
    MacAddress previousAp{};
    unsigned reassociations=0;
    uint16_t rejectReassoc=0;
    bool ignoreAuth = false, ignoreAssoc = false, secured = false, advertise = true;
    uint16_t rejectAuth = 0, rejectAssoc = 0;
    bool asleep=false;
    unsigned dozeFrames=0;
    unsigned authRequests = 0, joins = 0, leaves = 0, wakeFrames = 0, outbound = 0, unicast = 0;
    Bytes advertisedQos{}, acceptedQos{};
    Bytes probeElements,associationElements;
    unsigned probesSeen=0;
    struct Probe { uint8_t channel; MacAddress from; };
    std::vector<Probe> probeSources;
    void hearProbe(uint8_t ch,const uint8_t *from) {
        MacAddress id{};
        memcpy(id.bytes,from,6);
        assert(id.valid());
        probeSources.push_back({ch,id});
    }
    void probeRequest(const uint8_t *ie,unsigned len) {
        ++probesSeen;
        probeElements.assign(ie,ie+len);
        for (unsigned off=0;off<len;) {
            assert(len-off>=2 && ie[off]==221 && ie[off+1]>=3 && ie[off+1]+2u<=len-off);
            off+=ie[off+1]+2;
        }
    }
    Bytes advertisedHt{}, acceptedHt{};
    bool requestedQos=false, requestedHt=false, requestedVht=false, requestedHe=false;
    // Record only capabilities observed over the air. Check device-specific expectations in each test.
    uint16_t requestedHtFlags=0,requestedHeRx=0,requestedHeTx=0;
    uint8_t requestedAmpdu=0,requestedHeWidth=0;
    bool requestedHtTxStbc=false,requestedVhtTxStbc=false,requestedHeTxStbc=false;
    uint8_t requestedWidth=20, requestedStreams=1;
    bool lastAggregate=false;
    std::vector<Bytes> actions;
    Bytes last{};
    std::vector<Bytes> *capture=nullptr;
    MacAddress station{};
    unsigned slot=0;
    uint64_t counter=0;
    Bytes advertisement() const {
        auto v=beacon(channel,secured,address);
        v.insert(v.end(),advertisedHt.begin(),advertisedHt.end());
        v.insert(v.end(),advertisedQos.begin(),advertisedQos.end());
        return v;
    }
    Bytes receive(uint8_t ch, const uint8_t *p, unsigned n) {
        assert(n>=24);
        if (neighbour && memcmp(p+4,address,6)) return neighbour->receive(ch,p,n);
        assert(ch==channel && !memcmp(p+4,address,6));
        ++transmissions;
        last.assign(p,p+n);
        if (p[0]==0xb0) {
            asleep=false;
            memcpy(station.bytes,p+10,6);
            assert(station.valid());
            ++authRequests;
            assert(n==30 && p[26]==1);
            if (ignoreAuth) return {};
            auto reply = frame(address,p+10,0xb0);
            reply.insert(reply.end(),{0,0,2,0,uint8_t(rejectAuth),0});
            return reply;
        } else if (p[0]==0 || p[0]==0x20) {
            const bool moving=p[0]==0x20;
            const unsigned fixed=moving ? 34 : 28;
            assert(n>=fixed+16 && !memcmp(station.bytes,p+10,6));
            if (moving) {
                memcpy(previousAp.bytes,p+28,6);
                ++reassociations;
                assert(previousAp.valid());
            } else ++joins;
            associationElements.clear();
            assert(!p[fixed] && p[fixed+1]==4 && !memcmp(p+fixed+2,"test",4));
            bool hasRsn=false;
            requestedHt=requestedQos=requestedVht=requestedHe=false;
            requestedHtTxStbc=requestedVhtTxStbc=requestedHeTxStbc=false;
            requestedHtFlags=requestedHeRx=requestedHeTx=0;
            requestedAmpdu=requestedHeWidth=0;
            requestedWidth=20;
            requestedStreams=1;
            for (unsigned off=fixed;off<n;) {
                assert(n-off>=2);
                const unsigned total=p[off+1]+2;
                assert(n-off>=total);
                if (p[off]==48) {
                    assert(total==sizeof rsn && !memcmp(p+off,rsn,total));
                    hasRsn=true;
                }
                if (p[off]==45) {
                    assert(total==28 && !requestedHt && !requestedQos);
                    const uint16_t cap=uint16_t(p[off+2] | (uint16_t(p[off+3])<<8));
                    assert((cap&12)!=8 && !(cap&0x0800) && !(p[off+4]&0xe0) &&
                           p[off+5] && p[off+17]==1);
                    requestedHtFlags=cap;
                    requestedAmpdu=p[off+4];
                    if (p[off+6]==255) requestedStreams=2;
                    else assert(!p[off+6]);
                    if (cap&2) requestedWidth=40;
                    else assert(!(cap&0x40));
                    requestedHtTxStbc=cap&128;
                    requestedHt=true;
                }
                if (p[off]==191) {
                    assert(total==14 && requestedHt && !requestedVht && !requestedQos && channel>14);
                    const uint32_t vcap=uint32_t(p[off+2]) | (uint32_t(p[off+3])<<8) |
                                        (uint32_t(p[off+4])<<16) | (uint32_t(p[off+5])<<24);
                    // The host limits Max MPDU and extended bandwidth. Each STA declares LDPC, STBC and aggregation exponent.
                    assert((vcap&15)==0);
                    if (vcap & 0x00000020u) requestedWidth=80;
                    requestedVhtTxStbc=vcap&128;
                    requestedVht=true;
                }
                if (p[off]==255 && total>=3 && p[off+2]==35) {
                    assert(total==24 && requestedHt && !requestedHe && !requestedQos);
                    assert(channel<=14 || requestedVht);
                    // Advertise no AMSDU_IN_AMPDU, PPE Threshold or 160/80+80 MHz. Verify both directions separately.
                    assert(!(p[off+7]&0x40) && !(p[off+15]&0x80) && (p[off+18]&0xc0)!=0xc0);
                    requestedHeWidth=p[off+9];
                    assert(!(requestedHeWidth & (channel<=14 ? 0x5c : 0x3a)));
                    if (requestedHeWidth&4) requestedWidth=80;
                    requestedHeRx=uint16_t(p[off+20] | (uint16_t(p[off+21])<<8));
                    requestedHeTx=uint16_t(p[off+22] | (uint16_t(p[off+23])<<8));
                    for (auto map:{requestedHeRx,requestedHeTx}) {
                        const auto unused=requestedStreams==1 ? 0xfffc : 0xfff0;
                        assert((map&3)!=3 && (map&unused)==unused);
                    }
                    requestedHeTxStbc=p[off+11]&4;
                    requestedHe=true;
                }
                if (p[off]==221) {
                    const uint8_t wmm[]={221,7,0,80,242,2,0,1,0};
                    if (total>=6 && !memcmp(p+off+2,wmm+2,4)) {
                        assert(!requestedQos && total==sizeof wmm && !memcmp(p+off,wmm,total));
                        requestedQos=true;
                    } else {
                        assert(total>=5);
                        associationElements.insert(associationElements.end(),p+off,p+off+total);
                    }
                }
                off+=total;
            }
            assert(hasRsn==secured && (!requestedHt || requestedQos) &&
                   (!requestedVht || requestedHt) && (!requestedHe || requestedHt));
            if (ignoreAssoc) return {};
            auto reply = frame(address,p+10,moving ? 0x30 : 0x10);
            reply.insert(reply.end(),{uint8_t(secured ? 17 : 1),4,uint8_t(moving ? rejectReassoc : rejectAssoc),0,32,0xc0});
            reply.insert(reply.end(),acceptedHt.begin(),acceptedHt.end());
            reply.insert(reply.end(),acceptedQos.begin(),acceptedQos.end());
            return reply;
        } else if (p[0]==0xc0) ++leaves;
        else if (p[0]==0x48) {
            assert(n==24 && (p[1]==1 || p[1]==17) && !memcmp(p+16,address,6));
            assert(!memcmp(station.bytes,p+10,6));
            asleep=p[1]==17;
            ++(asleep ? dozeFrames : wakeFrames);
        } else if (p[0]==0xd0) {
            assert(requestedHt && requestedQos && (n==30 || n==33) && !p[1] && p[24]==3);
            assert(!memcmp(p+10,station.bytes,6) && !memcmp(p+16,address,6));
            actions.push_back(last);
        } else if (p[0]==0x88) {
            assert(!asleep && requestedQos && n>=34 && p[1]==(secured ? 0x41 : 1));
            assert(p[24]<8 && !p[25] && !memcmp(p+10,station.bytes,6));
            assert(p[26]==0xaa && p[27]==0xaa && p[28]==3 && p[32]==8);
            if (capture) capture->push_back(last);
            ++outbound;
        } else {
            assert(!asleep && n>=32 && p[0]==8 && (p[1]&1) && !memcmp(station.bytes,p+10,6));
            if (p[30]==136 && p[31]==142) eapol(p+32,n-32,p[1]&64);
            else {
                assert(secured == bool(p[1]&64));
                if (capture) capture->push_back(last);
                ++outbound;
            }
        }
        return {};
    }
    virtual void eapol(const uint8_t *,unsigned,bool) { assert(false); }
    virtual void installed(bool,uint8_t,const uint8_t *) { assert(false); }
};

struct NoCredentials : Authenticator {
    bool start(const Profile &, const uint8_t *, const Credential &,bool=false) override { return false; }
    Output respond(const uint8_t *, unsigned, bool, Answer &) override { assert(false); }
    bool commit() override { assert(false); }
    void clear() override {}
};
}
