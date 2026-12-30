#pragma once
#include "peer.hpp"
#include "vendors/mediatek/mt792x/station.hpp"
#include <deque>

namespace {
struct Air : Peer {
    static unsigned shortWord(const uint8_t *p) { return p[0] + unsigned(p[1])*256; }
    static uint32_t word(const uint8_t *p) { return shortWord(p) | uint32_t(shortWord(p+2))<<16; }
    bool hold = false, silent = false, ack = true;
    bool delayData = false, delayAllData = false, delayNext = false;
    uint16_t delayed = 0;
    unsigned delayedWcid=0;
    bool deferred = false;
    std::deque<uint16_t> heldData;
    bool associatedBss = false, multicast = false, cckOnly = false;
    bool qosBss=false, qosPeer=false, htBss=false, vhtBss=false, heBss=false, inScan=false;
    bool bssHeSeen=false, bssColorEnabled=false;
    uint8_t unicastCipher=0, rlmChannel=0, rlmCenter=0, rlmBw=0, peerRxStreams=1, peerTxStreams=1;
    uint8_t bssColorValue=0, hePeerRxStreams=1;
    uint16_t bssHeTxMcs=0xffff;
    unsigned edca = 0, groupAdds = 0, groupDeletes = 0, scanReturns = 0;
    unsigned fwRts=2347,fwPm=0,fwLimit=0,policyCalls=0;
    bool bssPsReset=false;
    unsigned initPsCount=0;
    uint8_t wtblWidth[2][8]{},staWidth[2][8]{};
    uint32_t rejectRts=0,rejectPower=0;
    unsigned rtsCommands=0,powerCommands=0,pairedScans=0;
#ifdef WA_AWDL
    bool visiting=false, delayDirect=false;
    virtual bool peerReceived(const uint8_t *,unsigned) { return true; }
    unsigned awayTunes=0, directLimit=0;
    struct HeldDirect { uint16_t token; unsigned wcid; };
    std::deque<HeldDirect> heldDirect;
#endif
    uint8_t bssid[6]{};
    void command(Card &card, const uint8_t *p, unsigned n) override {
        // After WFSYS reset and firmware reload, Pipe::start sends EXT 0x21 (EFUSE_BUFFER_MODE) first.
        // Reset simulated firmware RAM to cold state so old association and scan flags cannot survive a hard restart.
        if (p[43]==1 && p[36]==0xed && p[41]==0x21) {
            associatedBss=multicast=inScan=qosBss=qosPeer=htBss=vhtBss=heBss=false;
            bssHeSeen=bssColorEnabled=bssPsReset=false;
            unicastCipher=rlmChannel=rlmCenter=rlmBw=bssColorValue=0;
            peerRxStreams=peerTxStreams=hePeerRxStreams=1;
            bssHeTxMcs=0xffff;
            fwRts=2347; fwPm=0;
            memset(wtblWidth,0,sizeof wtblWidth);
            memset(staWidth,0,sizeof staWidth);
#ifdef WA_AWDL
            visiting=secondBss=directBssQos=directBssHt=directBssVht=false;
            directBssChannel=directBssCenter=directBssBw=directBssPhy=0;
            for (auto &st:directSta) st={};
#endif
        }
        const bool rts=p[43]==1 && p[36]==0xed && p[41]==0x3e;
        const bool ps=p[43]==7 && p[34]==2 && n==60 && shortWord(p+52)==21;
        const bool initPsCmd=ps && associatedBss && !multicast;
        if (rts) ++rtsCommands;
        if (ps && !initPsCmd) ++powerCommands;
        if ((rts && rejectRts) || (ps && !initPsCmd && rejectPower)) {
            auto &code=rts ? rejectRts : rejectPower;
            assert(fault==Fault::None);
            rejection=code;
            code=0;
            fault=Fault::Rejected;
            Peer::command(card,p,n);
            fault=Fault::None;
            rejection=1;
            return;
        }
        // Only associated, non-scan visits in the same band reuse the RX path. Always reset at startup and scan return.
        if (p[43]==1 && p[36]==0xed && p[41]==8 && !pathSet)
            assert(associatedBss && rlmChannel && !inScan && !fwPm && lastChannel!=p[64]);
        Peer::command(card,p,n);
        if (fault!=Fault::None) return;
        if (!p[43] && p[36]==3 && associatedBss && rlmChannel) {
            assert(!fwPm);
            if (scanCount>1) ++pairedScans;
            inScan=true;
        }
        if (rts) {
            assert(associatedBss && !inScan && n==76 && word(p+64)==1 && word(p+72)==2);
            fwRts=word(p+68);
            assert(fwRts<=2347);
            ++policyCalls;
        }
        if (p[43]==1 && p[36]==0xed && p[41]==8 && associatedBss && rlmChannel) {
            // Verify the actual CHANNEL_SWITCH center and width on each scan return independently of the driver cache.
            const bool home=lastChannel==rlmChannel && lastCenter==rlmCenter && lastBw==rlmBw;
#ifdef WA_AWDL
            if (!home) {
                assert(!visiting && !inScan && !fwPm && lastChannel!=rlmChannel);
                assert(lastBw<=2 && (lastBw==0 ? lastCenter==lastChannel :
                       lastChannel>=36 && (lastBw==1 ? (lastCenter==lastChannel+2 || lastCenter==lastChannel-2) :
                                           (lastCenter==42 || lastCenter==155))));
                ++awayTunes;
            }
            visiting=!home;
#else
            assert(home);
#endif
            if (inScan) { inScan=false; ++scanReturns; }
        }
        // Track BSS, contention and broadcast reception from firmware commands without inspecting Table.
        if (!p[43] && p[36]==0x1d) {
            assert(associatedBss && n==108 && word(p+104)==(qosBss ? 256u : 0u));
            if (qosBss) {
                // Decode CE 0x1d from AP WMM parameters. Its order differs from TXD hardware queues.
                assert(qosPeer);
                const unsigned expected[]={15,1023,0,3,0,15,1023,0,7,0,7,15,94,2,0,3,7,47,2,0};
                for (unsigned i=0;i<20;++i) assert(shortWord(p+64+i*2)==expected[i]);
            } else for (unsigned off=64;off<104;off+=10) {
                assert(shortWord(p+off)==(cckOnly ? 31u : 15u));
                assert(shortWord(p+off+2)==1023 && !shortWord(p+off+4));
                assert(shortWord(p+off+6)==2 && !shortWord(p+off+8));
            }
            ++edca;
        }
        if (p[43]!=7) return;
        const auto *b=p+48;
        if (ps) {
            assert(associatedBss && !inScan && !word(b) && shortWord(b+6)==8);
            fwPm=word(b+8);
            assert(fwPm==0 || fwPm==2);
            if (initPsCmd) {
                assert(!fwPm && !bssPsReset);
                bssPsReset=true;
                ++initPsCount;
            } else {
                ++policyCalls;
            }
            return;
        }
        if (p[34]==2 && n==68 && shortWord(b+4)==2 && shortWord(b+6)==16) {
            // Check UNI_BSS_INFO_RLM against the current channel switch independently.
            rlmChannel=b[8];
            rlmCenter=b[9];
            rlmBw=b[11];
            assert(associatedBss && rlmChannel==lastChannel && rlmCenter==lastCenter && rlmBw==lastBw);
            assert(b[12]==2 && b[13]==3 && b[15]==(rlmBw ? 4 : 0));
            assert(b[16]==(rlmChannel<rlmCenter ? 1 : rlmChannel>rlmCenter ? 3 : 0));
            assert(b[17]==(rlmChannel>14 ? 1 : 0));
        }
        if (p[34]==2 && n==76 && shortWord(b+4)==5 && shortWord(b+6)==16) {
            // UNI_BSS_INFO_HE_BASIC (tag 5, len 16) + UNI_BSS_INFO_BSS_COLOR (tag 4, len 8).
            assert(shortWord(b+20)==4 && shortWord(b+22)==8);
            assert(shortWord(b+8)>0 && shortWord(b+8)<=1023 && b[10]>0 && b[10]<=7);
            assert((shortWord(b+12)&3)!=3);
            if (associatedBss) {
                assert(heBss && b[24]<=1 && b[25]<64);
                bssHeSeen=true;
                bssHeTxMcs=shortWord(b+12);
                bssColorEnabled=b[24];
                bssColorValue=b[25];
            } else {
                assert(!b[24] && !b[25]);
                bssHeSeen=bssColorEnabled=false;
                bssHeTxMcs=0xffff;
                bssColorValue=0;
            }
        }
        if (p[34]==2 && (n==84 || n==92)) {
            if (associatedBss && !(b[8] && !b[16])) assert(!fwPm && fwRts==2347);
            assert(!b[4] && b[6]==32 && b[24]==19 && b[30]==19);
            associatedBss=b[8] && !b[16];
            qosBss=n==92;
            if (associatedBss) {
                bssPsReset=false;
                htBss=b[29] & (8|16);
                vhtBss=b[29] & 32;
                heBss=b[29] & (64|128);
                const bool low=lastChannel<=14;
                assert(!vhtBss || (!low && htBss));
                assert(!heBss || (htBss && (low || vhtBss)));
                assert(b[29]==(low ? (6 | (htBss ? 8 : 0) | (heBss ? 64 : 0))
                                   : (1 | (htBss ? 16 : 0) | (vhtBss ? 32 : 0) | (heBss ? 128 : 0))));
                assert(b[32]==((low ? 3 : 8) | (htBss ? 16 : 0) | (vhtBss ? 32 : 0) | (heBss ? 64 : 0)));
            } else {
                bssPsReset=false;
                htBss=vhtBss=heBss=bssHeSeen=bssColorEnabled=false;
                bssHeTxMcs=0xffff;
                bssColorValue=0;
                rlmChannel=rlmCenter=rlmBw=0;
                inScan=false;
            }
            if (qosBss)
                assert(associatedBss && shortWord(b+36)==15 && shortWord(b+38)==8 && word(b+40)==1);
            memcpy(bssid,b+18,6);
            if (!associatedBss) {
                multicast=false;
                unicastCipher=0;
                peerRxStreams=peerTxStreams=hePeerRxStreams=1;
            }
        }
        if (p[34]==3 && n>=64 && b[1]==1) {
            // Track unicast encryption from TLVs on peer removal, WTBL_RESET_AND_SET and key changes.
            const unsigned bodyLen=n-48;
            bool sawBasic=false, sawHt=false, sawVht=false, sawHe=false, sawHeV2=false;
            bool sawPhy=false, sawRa=false, sawState=false, sawWtbl=false;
            unsigned tlvCount=0;
            for (unsigned off=8; off+4<=bodyLen;) {
                const unsigned tag=shortWord(b+off), len=shortWord(b+off+2);
                if (len<4 || off+len>bodyLen) break;
                ++tlvCount;
                if (tag==0 && len==20) {
                    memset(wtblWidth,0,sizeof wtblWidth);
                    memset(staWidth,0,sizeof staWidth);
                    sawBasic=true;
                    qosPeer=b[off+9];
                    if (!b[off+8]) unicastCipher=0;
                } else if (tag==9 && len==8) {
                    sawHt=true;
                } else if (tag==10 && len==16) {
                    sawVht=true;
                    const uint16_t rxMap=shortWord(b+off+8), txMap=shortWord(b+off+10);
                    assert((rxMap & 3)!=3 && (txMap & 3)!=3);
                    peerRxStreams=((rxMap >> 2) & 3)!=3 ? 2 : 1;
                    peerTxStreams=((txMap >> 2) & 3)!=3 ? 2 : 1;
                } else if (tag==14 && len==28) {
                    sawHe=true;
                    const uint16_t mcs=shortWord(b+off+20);
                    assert(b[off+18]==2 && (mcs & 3)!=3);
                    hePeerRxStreams=((mcs >> 2) & 3)!=3 ? 2 : 1;
                } else if (tag==25 && len==28) {
                    sawHeV2=true;
                    const uint16_t mcs=shortWord(b+off+22);
                    assert(b[off+21]==2 && !(b[off+8] & 0x40) && (mcs & 3)!=3);
                    assert((((mcs >> 2) & 3)!=3 ? 2u : 1u)==hePeerRxStreams);
                } else if (tag==21 && len==12) {
                    sawPhy=true;
                    const bool low=lastChannel<=14;
                    assert(b[off+6]==((low ? 3 : 8) | (htBss ? 16 : 0) | (vhtBss ? 32 : 0) | (heBss ? 64 : 0)));
                } else if (tag==1 && len==16) {
                    sawRa=true;
                    if (htBss) {
                        assert(b[off+6]==255 && !b[off+8]);
                        if (!vhtBss) peerRxStreams=peerTxStreams=b[off+7] ? 2 : 1;
                    }
                } else if (tag==7 && len==12) {
                    sawState=true;
                    if (vhtBss) {
                        const uint8_t opmode=b[off+9];
                        assert((opmode & 3)==rlmBw && ((opmode >> 4) & 7)<=1);
                        assert((heBss ? hePeerRxStreams : peerRxStreams)==uint8_t(((opmode >> 4) & 7)+1));
                    } else assert(!b[off+9]);
                } else if (tag==6 && len==12) {
                    const auto *v=b+off;
                    assert(v[4]<8 && (v[5]==1 || v[5]==2) && (!v[7] || v[7]==1u<<v[4]));
                    const auto width=shortWord(v+10);
                    assert(width && width<=64);
                    auto &old=staWidth[v[5]==1][v[4]];
                    assert(v[7] ? !old : old==width);
                    old=v[7] ? width : 0;
                    assert(old==wtblWidth[v[5]==1][v[4]]);
                } else if (tag==13 && len>=12) {
                    if (len==40 && b[off+5]==2) {
                        const auto *v=b+off+12;
                        assert(shortWord(v)==8 && shortWord(v+2)==28 && v[4]<8 && (v[5]==1 || v[5]==2));
                        const auto width=shortWord(v+12);
                        assert(width<=64);
                        if (v[5]==1) assert(v[10]==bool(width));
                        else assert(!memcmp(v+14,bssid,6) && v[20]==v[4] && v[22]==1);
                        wtblWidth[v[5]==1][v[4]]=width;
                    }
                    sawWtbl=true;
                    if (b[off+5]==1) unicastCipher=0;
                    if (b[off+5]==1 && shortWord(b+off+6)>0) {
                        bool wHt=false, wVht=false, wSmps=false;
                        unsigned sub=0;
                        for (unsigned woff=off+12; woff+4<=off+len;) {
                            const unsigned wtag=shortWord(b+woff), wlen=shortWord(b+woff+2);
                            assert(wlen>=4 && woff+wlen<=off+len);
                            ++sub;
                            if (wtag==2) { assert(wlen==12 && b[woff+4]==1); wHt=true; }
                            else if (wtag==3) { assert(wlen==12 && b[woff+6]==1); wVht=true; }
                            else if (wtag==13) { assert(wlen==8); wSmps=true; }
                            woff+=wlen;
                        }
                        assert(sub==shortWord(b+off+6) && wSmps && wHt==htBss && wVht==vhtBss);
                    }
                } else if (tag==17 && len>=8) {
                    unicastCipher=(!b[off+4] && len==44 && b[off+8]==5) ? MT_CIPHER_AES_CCMP : 0;
                }
                off+=len;
            }
            if (sawBasic && b[16]) {
                assert(tlvCount==shortWord(b+2) && sawPhy && sawRa && sawState);
                if (htBss) assert(qosBss && qosPeer && sawHt && sawWtbl && sawVht==vhtBss &&
                                  sawHe==heBss && sawHeV2==heBss && bssHeSeen==heBss);
                else if (qosPeer) assert(qosBss && !sawHt && !sawVht && !sawHe && !sawHeV2 && sawWtbl);
            }
        }
        if (p[34]!=3 || n<64 || b[1]!=19) return;
        assert(shortWord(b+2)==1 && b[4]==1 && b[5]==14);
        if (b[8]==17) {
            assert(multicast && associatedBss);
            return;
        }
        assert(associatedBss && shortWord(b+8)==13 && b[12]==19 && b[13]==1);
        if (shortWord(b+14)==0) {
            assert(n==68 && shortWord(b+10)==12 && multicast);
            ++groupDeletes;
            multicast=false;
            return;
        }
        assert(n==108 && shortWord(b+10)==52 && shortWord(b+14)==3);
        assert(!shortWord(b+20) && shortWord(b+22)==20 && !memcmp(b+24,bssid,6) && b[30]==14);
        assert(shortWord(b+40)==1 && shortWord(b+42)==12 && !b[44] && b[45]==1 && b[46]==1 && b[47]==1);
        assert(shortWord(b+52)==6 && shortWord(b+54)==8 && b[56]==1 && !b[57] && b[58]==1);
        assert(!multicast && bssPsReset);
        ++groupAdds;
        multicast=true;
    }
    uint16_t token = 0;
    uint8_t expectedBasic = 0xff;
#ifdef WA_AWDL
    struct DirectStation {
        uint8_t address[6]{};
        unsigned stage=0,phy=0;
        bool ht=false,vht=false;
        uint8_t streams=1,peerRxStreams=1,bw=0;
        uint16_t htCap=0;
        uint32_t vhtCap=0;
        uint8_t baWtbl[2][8]{},baSta[2][8]{};
    } directSta[20]{};
    bool secondBss=false,directBssQos=false,directBssHt=false,directBssVht=false;
    uint8_t directBssChannel=0,directBssCenter=0,directBssBw=0,directBssPhy=0;
    // Inspect only UNI commands sent to BSS 1. Update lastChannel separately from actual CH_SWITCH.
    unsigned directAdds=0,directRemoves=0,directRlms=0,directCreates=0;
    unsigned directRaFrames=0,directAmpduFrames=0;
    void directCommand(const uint8_t *b,unsigned n,unsigned id,const uint8_t *address) {
        assert(b[0]==1 && n>=20);
        if (id==2 && !shortWord(b+4)) {
            assert((n==36 || (b[8] && n==44)) && shortWord(b+6)==32 && b[9]==1 && b[10]==1 && !b[11]);
            assert(word(b+12)==0x10002 && b[16]==!b[8] && !b[17] && !memcmp(b+18,address,6));
            assert(shortWord(b+24)==18 && shortWord(b+30)==18);
            if (b[8]) {
                assert(!secondBss && shortWord(b+26)==100 && b[28]==1);
                const bool low=lastChannel<=14;
                const uint8_t phyBits=b[32];
                const bool ht=(phyBits&16u)!=0, vht=(phyBits&32u)!=0;
                assert(!low || !vht);
                const uint8_t expectedBits=uint8_t((low ? 3u : 8u) | (ht ? 16u : 0u) | (vht ? 32u : 0u));
                const uint8_t expectedMode=low ? uint8_t(6u | (ht ? 8u : 0u)) :
                    uint8_t(1u | (ht ? 16u : 0u) | (vht ? 32u : 0u));
                assert(phyBits==expectedBits && b[29]==expectedMode);
                if (ht) {
                    assert(n==44 && shortWord(b+36)==15 && shortWord(b+38)==8 && b[40]==1);
                } else assert(n==36);
                ++directAdds;
                directBssPhy=phyBits;
                directBssHt=ht;
                directBssVht=vht;
                directBssQos=n==44;
            }
            else {
                assert(secondBss && n==36);
                for (const auto &p:directSta) assert(!p.stage);
                assert(b[32]==directBssPhy);
                ++directRemoves;
                directBssChannel=directBssCenter=directBssBw=directBssPhy=0;
                directBssQos=directBssHt=directBssVht=false;
            }
            secondBss=b[8];
            return;
        }
        assert(secondBss);
        if (id==2) {
            assert(n==20 && shortWord(b+4)==2 && shortWord(b+6)==16 && lastChannel==b[8]);
            assert(b[11]<=2 && b[12]==2 && b[13]==3 && b[14]==1 && b[17]==(b[8]>=36));
            if (b[11]==0) assert(b[9]==b[8]);
            else assert(b[8]>=36 && b[9]==lastCenter && b[11]==lastBw);
            ++directRlms;
            directBssChannel=b[8];
            directBssCenter=b[9];
            directBssBw=b[11];
            return;
        }
        assert(id==3 && n>=20 && b[1]>1 && b[1]<18 && b[4]==1 && b[5]==1);
        auto &peer=directSta[b[1]];
        // BSS 1 BA updates require WTBL_SET (tag 13, op=2, len=40) then STA_REC_BA (tag 6, len=12).
        if (shortWord(b+2)==1 && shortWord(b+8)==13 && shortWord(b+10)==40 && b[13]==2) {
            assert(n==48 && peer.stage==2 && peer.ht && b[12]==b[1] && shortWord(b+14)==1);
            const auto *v=b+20;
            assert(shortWord(v)==8 && shortWord(v+2)==28 && v[4]<8 && (v[5]==1 || v[5]==2));
            const auto width=shortWord(v+12);
            assert(width<=64);
            if (v[5]==1) assert(v[10]==bool(width));
            else assert(!memcmp(v+14,peer.address,6) && v[20]==v[4] && v[22]==1);
            peer.baWtbl[v[5]==1][v[4]]=uint8_t(width);
            return;
        }
        if (shortWord(b+2)==1 && shortWord(b+8)==6 && shortWord(b+10)==12) {
            assert(n==20 && peer.stage==2 && peer.ht);
            const auto *v=b+8;
            assert(v[4]<8 && (v[5]==1 || v[5]==2) && (!v[7] || v[7]==1u<<v[4]));
            const auto width=shortWord(v+10);
            assert(width && width<=64);
            auto &old=peer.baSta[v[5]==1][v[4]];
            assert(v[7] ? !old : old==width);
            old=v[7] ? uint8_t(width) : 0;
            assert(old==peer.baWtbl[v[5]==1][v[4]]);
            return;
        }
        assert(n>=40 && !shortWord(b+8) && shortWord(b+10)==20 && word(b+12)==0x10001);
        const bool add=b[16]==2,create=shortWord(b+26)==3;
        assert(create==!peer.stage && (add || !b[16]));
        if (create) {
            assert(add && directBssChannel && (lastChannel>=36)==(directBssChannel>=36) && !(b[20]&1));
            ++directCreates;
            memcpy(peer.address,b+20,6);
        } else assert(!memcmp(peer.address,b+20,6));
        unsigned pos=28,count=1;
        bool sawHt=false,sawVht=false,sawPhy=false,sawRa=false,sawState=false,sawWtbl=false;
        uint16_t htCap=0;
        uint32_t vhtCap=0;
        uint8_t streams=1,peerRxStreams=1,staBw=0;
        while (pos<n) {
            assert(pos+4<=n);
            const unsigned tag=shortWord(b+pos), len=shortWord(b+pos+2);
            assert(len>=4 && pos+len<=n);
            if (tag==9 && add) {
                assert(len==8 && directBssHt);
                htCap=shortWord(b+pos+4);
                // HW_BSSID_1 requires HT RX STBC (0x0300) off and SMPS disabled (0x000c).
                assert(!(htCap&0x0300u) && (htCap&0x000cu)==0x000cu);
                sawHt=true;
            } else if (tag==10 && add) {
                assert(len==16 && directBssVht && lastChannel>=36 && sawHt);
                vhtCap=word(b+pos+4);
                // HW_BSSID_1 must never enable VHT RX STBC (0x0700).
                assert(!(vhtCap&0x0700u));
                const uint16_t rxMap=shortWord(b+pos+8), txMap=shortWord(b+pos+10);
                assert((rxMap&3)!=3 && (txMap&3)!=3);
                peerRxStreams=((rxMap>>2)&3)!=3 ? 2 : 1;
                const uint8_t txStreams=((txMap>>2)&3)!=3 ? 2 : 1;
                streams=peerRxStreams>txStreams ? peerRxStreams : txStreams;
                sawVht=true;
            } else if (tag==21 && add) {
                assert(len==12 && shortWord(b+pos+4)==(lastChannel>=36 ? 0x15 : 0x150));
                const uint8_t lowBits=lastChannel<=14 ? 3u : 8u;
                assert(b[pos+6]==uint8_t(lowBits | (sawHt ? 16u : 0u) | (sawVht ? 32u : 0u)));
                peer.phy=b[pos+6];
                sawPhy=true;
            } else if (tag==1 && add) {
                assert(len==16);
                if (sawHt) {
                    assert(b[pos+6]==255 && !b[pos+8]);
                    if (!sawVht) streams=peerRxStreams=b[pos+7] ? 2 : 1;
                }
                sawRa=true;
            } else if (tag==7 && add) {
                assert(len==12 && b[pos+8]==(create ? 0 : 2));
                if (sawVht) {
                    const uint8_t opmode=b[pos+9];
                    staBw=opmode&3u;
                    assert(staBw<=directBssBw && uint8_t(((opmode>>4)&7u)+1)==peerRxStreams);
                } else {
                    assert(!b[pos+9]);
                    staBw=(sawHt && (htCap&2u)) ? 1u : 0u;
                }
                sawState=true;
            } else if (tag==13) {
                const auto *v=b+pos;
                assert(v[4]==b[1] && v[5]==1);
                if (!add) {
                    assert(len==12 && shortWord(v+6)==0);
                } else {
                    assert(create);
                    unsigned sub=0;
                    bool wGen=false,wRx=false,wHdr=false,wHt=false,wVht=false,wSmps=false;
                    for (unsigned woff=12;woff+4<=len;) {
                        const unsigned wtag=shortWord(v+woff), wlen=shortWord(v+woff+2);
                        assert(wlen>=4 && woff+wlen<=len);
                        ++sub;
                        if (wtag==0) { assert(wlen==20 && !memcmp(v+woff+4,b+20,6) && v[woff+10]==1 && v[woff+13]==1); wGen=true; }
                        else if (wtag==1) { assert(wlen==12 && v[woff+5] && v[woff+6] && v[woff+7]); wRx=true; }
                        else if (wtag==6) { assert(wlen==8 && !v[woff+4] && v[woff+6]); wHdr=true; }
                        else if (wtag==2) { assert(wlen==12 && v[woff+4]==1); wHt=true; }
                        else if (wtag==3) { assert(wlen==12 && v[woff+6]==1); wVht=true; }
                        else if (wtag==13) { assert(wlen==8 && v[woff+4]==0); wSmps=true; }
                        else assert(false);
                        woff+=wlen;
                    }
                    assert(sub==shortWord(v+6) && wGen && wRx && wHdr && wSmps &&
                           wHt==sawHt && wVht==sawVht);
                }
                sawWtbl=true;
            } else assert(false);
            pos+=len;
            ++count;
        }
        assert(pos==n && shortWord(b+2)==count);
        if (add) {
            assert(b[17]==1 && shortWord(b+18)==1 && sawPhy && sawRa && sawState && sawWtbl==create);
            peer.ht=sawHt;
            peer.vht=sawVht;
            peer.htCap=htCap;
            peer.vhtCap=vhtCap;
            peer.streams=streams;
            peer.peerRxStreams=peerRxStreams;
            peer.bw=staBw;
            peer.stage=create ? 1 : 2;
        } else {
            assert(sawWtbl);
            peer={};
        }
    }
#endif
    unsigned frames = 0, expectedWcid=1;
    uint32_t submitted[8]{};

    static void completion(Card &card, unsigned id, bool sent,unsigned wcid=1,unsigned count=0) {
        auto *p = card.radio.record(card,4,16);
        p[2] = 1; p[3] = 6 << 3;
        RadioCard::put16(p+8,(wcid & 3)<<14);
        p[10]=wcid>>2;
        p[11] = 0x80; // PAIR
        RadioCard::put16(p+12,count | (sent ? 0 : 0x2000));
        RadioCard::put16(p+14,id);
    }
    static void completionBatch(Card &card, const std::deque<uint16_t> &ids, unsigned wcid=1) {
        assert(!ids.empty() && ids.size()<=128);
        const unsigned n=unsigned(ids.size());
        auto *p = card.radio.record(card,4,12+4*n);
        p[2] = uint8_t(n);
        p[3] = uint8_t((6 << 3) | ((n >> 8) & 3));
        RadioCard::put16(p+8,(wcid & 3)<<14);
        p[10]=wcid>>2;
        p[11] = 0x80; // PAIR
        for (unsigned i=0;i<n;++i) {
            RadioCard::put16(p+12+4*i,0);
            RadioCard::put16(p+14+4*i,ids[i]);
        }
    }
    virtual void air(Card &, const uint8_t *, unsigned) {}
    void transmit(Card &d, unsigned next) override {
        constexpr auto reg = 0xd4300;
        if (hold) return;
        const auto tail = d.bar[reg+12];
        const auto ring = d.bar[reg+4];
        assert(ring && next == (tail+1)%ring);
        auto *desc = reinterpret_cast<uint32_t *>(d.resolve(d.bar[reg]) + tail*16);
        assert(desc[1] == 0x40400000 && !desc[2] && !desc[3]);
        const auto *p = d.resolve(desc[0]);
        assert(word(p+40) == desc[0]+64 && (p[33] & 128));
        for (unsigned i=0;i<8;++i) submitted[i]=word(p+4*i);
        unsigned hdr=12,tid=0;
        if (p[64]==0x88) {
            hdr=13;
            tid=p[88]&15;
            const unsigned queue[]={1,0,0,1,2,2,3,3};
            assert(tid<8 && word(p)>>25==queue[tid]);
            if (!(submitted[1]&(1u<<24)) && expectedWcid==1) assert(qosBss && qosPeer);
        }
        if (p[64]==0xd0 && p[88]==3) {
            tid=p[89]==2 ? p[91]>>4 : (p[p[89]==0 ? 91 : 93]>>2)&15;
            assert(bool(submitted[5]&(1u<<14))==(p[89]==0) && (submitted[3]&(1u<<28)));
        }
        bool announcement=false;
        unsigned actualWcid=expectedWcid;
#ifdef WA_AWDL
        // Identify direct traffic from OMAC, entries and descriptors. Never reuse STA keys or aggregation state.
        if ((p[64]==0xd0 || p[64]==8 || p[64]==0x88) && (submitted[1]&(1u<<24))) {
            announcement=true;
            const bool group=p[68]&1;
            const bool qos=p[64]==0x88;
            const bool baAction=p[64]==0xd0 && p[88]==3;
            actualWcid=submitted[1]&1023;
            const auto sequence=shortWord(p+86)>>4;
            assert(submitted[1]==(0x81020000u | (tid<<20) | (hdr<<11) | actualWcid));
            const unsigned tries=(submitted[3]>>11)&31;
            assert(group ? tries==1u : (tries>=1u && tries<=7u));
            if (!group) directLimit=tries;
            if ((p[64]==0xd0 && !baAction) || group) {
                assert(actualWcid==19 && submitted[0]>>25==3);
                if (p[64]==0xd0) assert(p[88]==127 && (group || p[94]==3));
                assert(submitted[3]==(0x90000000u|(tries<<11)|uint32_t(group)|(sequence<<16)));
                assert(!p[65] && (submitted[2]&0x80000000) && submitted[6]==0x004b0004u);
            } else if (baAction) {
                assert(secondBss && actualWcid>1 && actualWcid<18 && submitted[0]>>25==3);
                assert(directBssChannel && lastChannel && (lastChannel>=36)==(directBssChannel>=36));
                assert(directSta[actualWcid].stage==2 && directSta[actualWcid].ht &&
                       !memcmp(p+68,directSta[actualWcid].address,6));
                assert(submitted[3]==(0x90000000u|(tries<<11)|(sequence<<16)));
                assert(!p[65] && (submitted[2]&0x80000000) && submitted[6]==0x004b0004u);
            } else {
                assert(secondBss && actualWcid>1 && actualWcid<18 && submitted[0]>>25==1);
                assert(directBssChannel && lastChannel && (lastChannel>=36)==(directBssChannel>=36));
                const auto &st=directSta[actualWcid];
                assert(st.stage==2 && !memcmp(p+68,st.address,6));
                if (qos) {
                    assert(st.ht);
                    const bool fixed=submitted[2]&0x80000000u;
                    if (fixed) assert((submitted[2]&0x2000) && submitted[6]==0x004b0004u);
                    else ++directRaFrames;
                    const bool agg=st.baSta[1][tid]!=0;
                    if (agg) {
                        assert(!fixed && submitted[3]==(tries<<11));
                        ++directAmpduFrames;
                    } else {
                        assert(lastChannel<=14 || !fixed);
                        assert(submitted[3]==(0x90000000u|(tries<<11)|(sequence<<16)));
                    }
                } else {
                    assert(submitted[3]==(0x90000000u|(tries<<11)|(sequence<<16)));
                    assert((submitted[2]&0x80000000) && submitted[6]==0x004b0004u);
                }
                assert(!p[65]);
            }
        } else
#endif
        assert(submitted[1]==(0x80020000 | (tid<<20) | (hdr<<11) | expectedWcid));
        // Use TXD1 OWN_MAC and TXD2 lifetime only. AP and PM protection frames cannot inherit direct lifetime.
        assert(((submitted[2]>>16)&255u)==unsigned(announcement));
        assert(bool(submitted[2]&1024)==bool(p[68]&1) && (submitted[3]&1)==(p[68]&1));
        const auto size = shortWord(p+44) & 0x7fff;
        assert((p[45] & 128) && size >= 24 && size <= 4032 && shortWord(p) == size+32);
        assert(shortWord(p+34) == 0 && word(p+48) == 0 && word(p+56) == 0);
        assert((word(p+12) & 2) == (p[65] & 0x40 ? 2 : 0));
        const bool fixed = (word(p+8) >> 31);
        const uint32_t expectedSpe = (fixed && d.radio.mode != RadioCard::Mode::OneStream) ? (24u << 11) : 0u;
        assert(!(submitted[6] & 0x400u) && (submitted[7] & 0xf800u) == expectedSpe);
        if (!fixed && expectedWcid==1) fwLimit=(word(p+12)>>11)&31;
        const auto basic=expectedBasic!=0xff ? expectedBasic : (lastChannel>14 ? 0x4b : 0);
        if (fixed && !announcement) assert(word(p+24) == (uint32_t(basic)<<16 | 4));
        if (p[64]==0x48) {
            // Check STA Null Data from actual TXWI. Require fixed basic rate, queue 3,
            // no aggregation, 15 attempts and intact PM bit. Keep direct sequence and retry policy separate.
            assert(size==24 && actualWcid==1 && fixed && (word(p)>>25)==3);
            assert(submitted[2]==0x80002024u && submitted[3]==0x30007800u && submitted[5]==1);
            assert((p[65]==1 || p[65]==17) && !(p[86]&15));
        }
        token = shortWord(p+32) & 0x7fff;
        ++frames;
        desc[1] |= 1u << 31;
        d.bar[reg+12] = next;
        // Classify data by TXD and 802.11 headers. Hold BE queue 1 by default or all regular QoS data if requested.
        // Exclude address maintenance (non-QoS queue 3), management, control and direct frames from ordinaryData.
        const bool ordinaryData = !announcement && !fixed && ((delayAllData && p[64]==0x88) || (word(p)>>25)==1);
        bool received=ack;
#ifdef WA_AWDL
        if (received && announcement && !(p[68]&1)) received=peerReceived(p+64,size);
#endif
        if (!received && ack) {
            // No reception on air means no successful completion to hold, even with injected delays.
            delayNext=false;
            if (!silent) completion(d,token,false,actualWcid);
        } else if (delayNext) {
            assert(!deferred);
            delayed=token;
            delayedWcid=actualWcid;
            deferred=true;
            delayNext=false;
#ifdef WA_AWDL
        } else if (delayDirect && announcement && (p[64]==8 || p[64]==0x88) && !(p[68]&1)) {
            heldDirect.push_back({token,actualWcid});
#endif
        } else if (delayData && ordinaryData) heldData.push_back(token);
        else if (!silent) completion(d,token,ack,actualWcid,p[64]==0x48 ? 3 : 0);
        if (associatedBss && rlmChannel) {
#ifdef WA_AWDL
            if (visiting) assert(!inScan && announcement && lastChannel!=rlmChannel);
            else
#endif
            assert(!inScan && lastChannel==rlmChannel && lastCenter==rlmCenter && lastBw==rlmBw);
        }
        if (received) air(d,p+64,size);
    }
};
}
