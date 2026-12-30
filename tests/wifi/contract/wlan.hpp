#pragma once
#include "bridge/wifi.hpp"
#include <cassert>
#include <cstring>
#include <vector>

namespace wlan {
using namespace wa;
using Bytes = std::vector<uint8_t>;
constexpr uint8_t ap[6] = {2,4,6,8,10,12};
constexpr uint8_t local[6] = {2,2,9,9,9,9};
constexpr uint8_t router[6] = {2,4,6,8,10,22};
constexpr uint8_t group[6] = {255,255,255,255,255,255};
constexpr uint8_t rsn[] = {48,20,1,0,0,15,172,4,1,0,0,15,172,4,1,0,0,15,172,2,0,0};
inline Bytes frame(const uint8_t *bssid, const uint8_t *dest, uint8_t type, uint8_t flags=0,
                   const uint8_t *source=nullptr) {
    Bytes v(24);
    v[0] = type; v[1] = flags;
    memcpy(v.data()+4,dest,6);
    memcpy(v.data()+10,bssid,6);
    memcpy(v.data()+16,source ? source : bssid,6);
    return v;
}
// Shuffle ACI order and vary TXOP, ACM and AIFSN. Never infer the traffic class from record position.
inline Bytes ht20(uint8_t ch) {
    Bytes v(28+24);
    v[0]=45;
    v[1]=26;
    v[2]=0x6f; // The AP supports HT40, SGI 20/40 and LDPC. The client must advertise its own capabilities.
    v[4]=0x12; // Receive 32 KiB with minimum spacing code 4.
    v[5]=v[6]=255;
    v[17]=1; // The TX set is defined and symmetric with RX.
    v[28]=61;
    v[29]=22;
    v[30]=ch;
    v[31]=ch==161 ? 7 : 5;
    v[36]=255;
    return v;
}
inline Bytes vht80(uint8_t ch, uint8_t center, uint16_t rxMcs=0xfffa, uint16_t txMcs=0xfffa,
                   uint32_t vhtCap=0x338001b0, uint16_t basicMcs=0xfffc) {
    auto v=ht20(ch);
    // 14-byte VHT Capabilities (tag 191) and 7-byte VHT Operation (tag 192).
    const uint8_t cap[14]={
        191,12,
        uint8_t(vhtCap),uint8_t(vhtCap>>8),uint8_t(vhtCap>>16),uint8_t(vhtCap>>24),
        uint8_t(rxMcs),uint8_t(rxMcs>>8),0,0,
        uint8_t(txMcs),uint8_t(txMcs>>8),0,0,
    };
    const uint8_t op[7]={192,5,1,center,0,uint8_t(basicMcs),uint8_t(basicMcs>>8)};
    v.insert(v.end(),cap,cap+sizeof cap);
    v.insert(v.end(),op,op+sizeof op);
    return v;
}
inline Bytes he80(uint8_t ch, uint8_t center, uint8_t color=27, uint16_t rxMcs=0xfffa,
                  uint16_t txMcs=0xfffa, uint8_t pe=4, uint16_t rts=1023,
                  uint16_t basicMcs=0xfffc, unsigned padBytes=0) {
    auto v=vht80(ch,center,rxMcs,txMcs,0x338001b0,basicMcs);
    const uint8_t cap[24]={
        255,uint8_t(22+padBytes),35,
        0x01,0x08,0x08,0x1a,0x04,0x00,
        0x44,0x70,0x0e,0x12,0x00,0x00,0x20,0x06,0xd1,0xbd,0x00,
        uint8_t(rxMcs),uint8_t(rxMcs>>8),uint8_t(txMcs),uint8_t(txMcs>>8),
    };
    v.insert(v.end(),cap,cap+sizeof cap);
    v.insert(v.end(),padBytes,0);
    const uint16_t opWord=uint16_t((pe & 7u) | ((rts & 0x3ffu)<<4));
    const uint8_t op[9]={
        255,7,36,
        uint8_t(opWord),uint8_t(opWord>>8),0,color,
        uint8_t(basicMcs),uint8_t(basicMcs>>8),
    };
    v.insert(v.end(),op,op+sizeof op);
    return v;
}
inline Bytes he40_2g(uint8_t ch, uint8_t color=19, uint16_t rxMcs=0xfffa, uint16_t txMcs=0xfffa,
                     uint8_t pe=4, uint16_t rts=1023, uint16_t basicMcs=0xfffc) {
    auto v=ht20(ch);
    const uint8_t cap[24]={
        255,22,35,
        0x01,0x08,0x08,0x1a,0x04,0x00,
        0x22,0x70,0x0e,0x12,0x00,0x00,0x20,0x06,0x53,0xbd,0x00,
        uint8_t(rxMcs),uint8_t(rxMcs>>8),uint8_t(txMcs),uint8_t(txMcs>>8),
    };
    v.insert(v.end(),cap,cap+sizeof cap);
    const uint16_t opWord=uint16_t((pe & 7u) | ((rts & 0x3ffu)<<4));
    const uint8_t op[9]={
        255,7,36,
        uint8_t(opWord),uint8_t(opWord>>8),0,color,
        uint8_t(basicMcs),uint8_t(basicMcs>>8),
    };
    v.insert(v.end(),op,op+sizeof op);
    return v;
}
inline Bytes wmmParams() {
    return {221,24,0,80,242,2,1,1,0x83,0,
            0x62,0x32,47,0, 0x03,0xa4,0,0, 0x42,0x43,94,0, 0x27,0xa4,0,0};
}
inline Bytes beacon(uint8_t ch, bool secure, const uint8_t *bssid=ap) {
    auto v = frame(bssid,group,0x80);
    v.resize(32);
    v.insert(v.end(),{100,0,uint8_t(secure ? 17 : 1),4,0,4,'t','e','s','t',
                      1,8,140,18,152,36,176,72,96,108,3,1,ch,5,4,0,2,0,0});
    if (ch<=14) {
        const uint8_t low[]={130,132,139,150,12,18,24,36};
        memcpy(v.data()+44,low,sizeof low);
        v.insert(v.end(),{50,4,48,72,96,108});
    }
    if (secure) v.insert(v.end(),rsn,rsn+sizeof rsn);
    return v;
}
inline Bytes data(const uint8_t *bssid,const uint8_t *address, bool key, bool encrypted,
                  unsigned tid=16) {
    auto v = frame(bssid,address,tid == 16 ? 8 : 0x88,encrypted ? 0x42 : 2,key ? bssid : router);
    if (tid != 16) v.insert(v.end(),{uint8_t(tid),0});
    v.insert(v.end(),{170,170,3,0,0,0,uint8_t(key?136:8),uint8_t(key?142:6)});
    return v;
}
}
