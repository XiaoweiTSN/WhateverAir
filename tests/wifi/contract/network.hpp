#pragma once
#include "desktop.hpp"
#include <algorithm>

namespace {
// Compare delivered application packets between synthetic Ethernet endpoints without sockets or local DHCP.
inline uint16_t checkSum(const uint8_t *p,size_t n) {
    uint32_t sum=0;
    while (n>=2) { sum+=uint16_t((p[0]<<8)|p[1]); p+=2; n-=2; }
    if (n) sum+=*p<<8;
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return uint16_t(~sum);
}
inline void put16(uint8_t *p,uint16_t n) { p[0]=uint8_t(n>>8); p[1]=uint8_t(n); }
constexpr uint8_t gateway[]={192,0,2,1}, lease[]={192,0,2,12};
inline Bytes ipv4(const uint8_t *self,bool server,bool broadcast,unsigned proto,unsigned n) {
    Bytes p(34+n);
    memcpy(&p[0],broadcast ? group : server ? self : router,6);
    memcpy(&p[6],server ? router : self,6);
    p[12]=8;
    auto *h=p.data()+14;
    h[0]=0x45;
    put16(h+2,uint16_t(20+n));
    h[8]=64;
    h[9]=uint8_t(proto);
    if (server || !broadcast) memcpy(h+12,server ? gateway : lease,4);
    if (broadcast) memset(h+16,255,4);
    else memcpy(h+16,server ? lease : gateway,4);
    put16(h+10,checkSum(h,20));
    assert(!checkSum(h,20));
    return p;
}
inline Bytes dhcp(const uint8_t *self,unsigned type) {
    const bool server=type==2||type==5;
    auto p=ipv4(self,server,true,17,308);
    auto *udp=p.data()+34;
    udp[1]=server ? 67 : 68;
    udp[3]=server ? 68 : 67;
    put16(udp+4,308);
    auto *b=udp+8;
    b[0]=server ? 2 : 1;
    b[1]=1;
    b[2]=6;
    memcpy(b+4,"WA02",4);
    b[10]=128;
    if (server) memcpy(b+16,lease,4);
    memcpy(b+28,self,6);
    constexpr uint8_t magic[]={99,130,83,99,53,1};
    memcpy(b+236,magic,sizeof magic);
    b[242]=uint8_t(type);
    auto *o=b+243;
    if (type!=1) {
        o[0]=54; o[1]=4;
        memcpy(o+2,gateway,4); o+=6;
    }
    if (server) {
        constexpr uint8_t opts[]={51,4,0,0,14,16,1,4,255,255,255,0,3,4};
        memcpy(o,opts,sizeof opts); o+=sizeof opts;
        memcpy(o,gateway,4); o+=4;
    } else if (type==3) {
        o[0]=50; o[1]=4;
        memcpy(o+2,lease,4); o+=6;
    }
    *o=255;
    return p;
}
inline Bytes echo(const uint8_t *self,bool server) {
    auto p=ipv4(self,server,false,1,1480);
    auto *icmp=p.data()+34;
    icmp[0]=server ? 0 : 8;
    for (unsigned i=4;i<1480;++i) icmp[i]=uint8_t(i*7);
    put16(icmp+2,checkSum(icmp,1480));
    return p;
}
inline Bytes arp(const uint8_t *self,bool server) {
    Bytes p(60);
    memcpy(p.data(),server ? self : group,6);
    memcpy(p.data()+6,server ? router : self,6);
    const uint8_t fields[]={8,6,0,1,8,0,6,4,0,uint8_t(server?2:1)};
    memcpy(p.data()+12,fields,sizeof fields);
    memcpy(p.data()+22,p.data()+6,6);
    memcpy(p.data()+28,server ? gateway : lease,4);
    if (server) memcpy(p.data()+32,self,6);
    memcpy(p.data()+38,server ? lease : gateway,4);
    return p;
}
inline Bytes gatewayArp() {
    auto ask=arp(router,false);
    memcpy(ask.data()+28,gateway,4);
    memcpy(ask.data()+38,lease,4);
    return ask;
}

// DHCP BOOTP chaddr comes from IPConfiguration cache. ifnet supplies the outer source.
// User space builds complete ARP frames with both addresses from the current cache.
inline Bytes requestDhcp(Net &net,unsigned type) {
    assert(type==1 || type==3);
    auto p=dhcp(net.cached.bytes,type);
    assert(!ifnet_lladdr_copy_bytes(&net,p.data()+6,6));
    return p;
}

// The virtual gateway replies only to on-air requests. Model a server requiring matching addresses
// without assuming whether the actual router replied via unicast or broadcast during failure.
inline Bytes gatewayReply(const Bytes &v) {
    assert(v.size()>=32 && v[0]==8 && (v[1]&1));
    const auto *src=v.data()+10;
    const auto *ip=v.data()+32;
    if (v[30]!=8) return {};
    if (v[31]==6) {
        if (v.size()<60 || memcmp(ip+8,src,6) || memcmp(ip+24,gateway,4)) return {};
        return arp(src,true);
    }
    if (v[31] || v.size()<52 || checkSum(ip,20)) return {};
    if (ip[9]==1 && v.size()==1532 && ip[20]==8 && !checkSum(ip+20,1480)) return echo(src,true);
    if (ip[9]!=17 || v.size()<303 || ip[21]!=68 || ip[23]!=67) return {};
    const auto *bootp=ip+28;
    if (bootp[0]!=1 || bootp[2]!=6 || memcmp(bootp+28,src,6)) return {};
    const auto type=bootp[242];
    if (type!=1 && type!=3) return {};
    auto response=dhcp(src,type==1 ? 2 : 5);
    memcpy(response.data()+46,bootp+4,4);
    return response;
}

inline Bytes gatewayReply(const WirelessAp &ap) { return gatewayReply(ap.last); }

template<class Setup> void network(Setup &s,unsigned slot=0,uint64_t start=0) {
    auto &ap=s.access;
    const auto id=s.link;
    assert(id && ap.secured==bool(slot));
    uint64_t groupPn=0;
    auto send=[&](const Bytes &packet) {
        unsigned sent=ap.outbound;
        assert(s.packets.put(id,packet.data(),unsigned(packet.size())));
        s.run(2);
        const auto &wire=ap.last;
        assert(ap.outbound==sent+1 && wire.size()==packet.size()+18 && wire[0]==8);
        assert(!memcmp(wire.data()+4,ap.address,6) && !memcmp(wire.data()+10,s.localMac,6));
        assert(!memcmp(wire.data()+16,packet.data(),6));
        assert(std::equal(packet.begin()+12,packet.end(),wire.begin()+30));
    };
    auto recv=[&](const Bytes &packet) {
        assert(packet.size()>=14);
        const bool groupFrame=packet[0]&1;
        auto encoded=data(ap.address,packet.data(),false,ap.secured);
        encoded.resize(30);
        encoded.insert(encoded.end(),packet.begin()+12,packet.end());
        s.payload.clear();
        s.injectFrame(encoded,groupFrame ? slot : 0,
                      ap.secured ? (groupFrame ? ++groupPn : ++start) : 0);
        s.step();
        assert(s.payload==packet && s.link==id);
    };
    auto packet=requestDhcp(s.net,1);
    assert(wa::priority(wa_wifi_traffic(packet.data(),packet.size())));
    assert(!wa::priority(wa_wifi_traffic(packet.data(),packet.size()-1)));
    packet[20]=0x20;
    assert(!wa::priority(wa_wifi_traffic(packet.data(),packet.size())));
    packet[20]=0;
    packet[37]=53;
    assert(!wa::priority(wa_wifi_traffic(packet.data(),packet.size())));
    const auto initial=s.worker.traffic;
    send(requestDhcp(s.net,1));
    recv(gatewayReply(ap));
    assert(s.payload[284]==2 && s.worker.traffic.dhcpAck==initial.dhcpAck);
    send(requestDhcp(s.net,3));
    recv(gatewayReply(ap));
    assert(s.payload[284]==5 && !memcmp(&s.payload[58],lease,4));
    send(arp(s.localMac,false));
    recv(gatewayReply(ap));
    send(echo(s.localMac,false));
    recv(gatewayReply(ap));
    assert(!checkSum(&s.payload[34],1480) && !s.payload[34]);
    const auto &t=s.worker.traffic;
    assert(t.dhcpTx==initial.dhcpTx+2 && t.dhcpRx==initial.dhcpRx+2);
    assert(t.dhcpAck==initial.dhcpAck+1 && !s.worker.lease.pending);
    assert(t.tx4==initial.tx4+1 && t.rx4==initial.rx4+1 && t.session==id);
    puts(ap.secured ? "WPA2 passed simulated DHCP, ARP and bidirectional 1500-byte IP packets" :
                      "Open network passed simulated DHCP, ARP and bidirectional 1500-byte IP packets");
}
}
