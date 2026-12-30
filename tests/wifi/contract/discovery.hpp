#pragma once
#include "frontends/apple/tahoe/discovery.hpp"
#include "frontends/apple/tahoe/virtual_role.hpp"
#include <cassert>
#include <cstring>

namespace discovery_tests {
using namespace wa;
using namespace wa::tahoe;

// The manager owns commands and expectations. After rejection verify retained state only via GET or air.
struct Manager {
    const MacAddress mine{{2,1,2,3,4,5}};
    MacAddress other{{2,5,4,3,2,1}};
    uint32_t bssid[4]={1,0xff002500,0x25007394,0x7494ff00};
    uint32_t sequence[100]={1};
    uint32_t enable[3]={1,0,1};
    uint32_t sync[6]={1,1};
    uint32_t params[6]={1,16,16,16,110,0};
    uint8_t psf[6]={16,3,0,0x32,2,4};
    uint8_t mi[34]={24,28,0};
    Manager() {
        sequence[1]=0x03011000;
        sequence[2]=0xff00;
        for (unsigned i=0;i<16;++i) slot(i,i==0 || i==8 ? 6 : i==2 || i==10 ? 149 : 0);
        mi[31]=7;
    }
    void slot(unsigned i,unsigned channel) {
        sequence[3+i*3]=1;
        sequence[4+i*3]=channel;
        sequence[5+i*3]=channel ? (channel<15 ? 8 : 16) : 0;
    }
    bool configure(DiscoverySettings &c,const Region &region,uint64_t us) {
        uint32_t id[2]={1,9},master[2]={1,6},limit[5]={1,200,187,184,190},presence[2]={1,4};
        uint32_t extend[5]={1,3,3,3,3};
        return c.address(mine) && c.set(125,bssid,16,region,us) && c.set(122,id,8,region,us) &&
            c.set(132,master,8,region,us) && c.set(135,limit,20,region,us) &&
            c.set(129,sequence,400,region,us) && c.set(136,presence,8,region,us) &&
            c.set(118,extend,20,region,us) && c.set(134,sync,24,region,us);
    }
};

inline void roleQueries() {
    // Role names are independent of BSD unit, associated network and sync switch.
    DiscoverySettings settings{};
    uint32_t name[11],state[3];
    memset(name,0x5a,sizeof name);
    memset(state,0x5a,sizeof state);
    assert(settings.get(1,name,40) && name[0]==1 && name[1]==4 && !memcmp(name+2,"awdl",4));
    for (unsigned i=3;i<10;++i) assert(!name[i]);
    assert(name[10]==0x5a5a5a5a);
    assert(settings.get(13,state,8) && state[0]==1 && state[1]==4 && state[2]==0x5a5a5a5a);
    assert(!settings.get(1,name,39) && !settings.get(13,state,7));
}

inline void roleCases() {
    roleQueries();
    // wifip2pd requests role and address. BSD chooses name and unit. Never infer either from role.
    VirtualRole role;
    uint8_t request[32]={1,0,0,0,2,1,2,3,4,5,0,0,7};
    memcpy(request+16,"awdl0",6);
    unsigned started=0;
    bool fail=false,bound=false;
    const auto name=[&](char (&s)[16]) {
        if (!bound) return false;
        memcpy(s,"awdl3",6);
        return true;
    };
    const auto create=[&](const MacAddress &value) {
        ++started;
        assert(!memcmp(value.bytes,request+4,6));
        auto no=[](const MacAddress &) {assert(false); return false;};
        assert(role.open(request,32,no,name)==RoleResult::Busy);
        return !fail;
    };
    assert(role.open(request,32,create,name)==RoleResult::Unsupported);
    request[12]=6;
    assert(role.open(request,31,create,name)==RoleResult::Invalid);
    request[4]=1;
    assert(role.open(request,32,create,name)==RoleResult::Invalid && !started);
    request[4]=2;
    fail=true;
    assert(role.open(request,32,create,name)==RoleResult::Failed && started==1);
    fail=false;
    // Only one 94 arrived on hardware. BSD was still attaching on another thread. No system retry is required.
    assert(role.open(request,32,create,name)==RoleResult::Created && started==2);
    assert(!request[16]);
    assert(role.open(request,32,create,name)==RoleResult::Exists && !request[16]);
    bound=true;
    assert(role.open(request,32,create,name)==RoleResult::Exists);
    assert(!strcmp(reinterpret_cast<char *>(request+16),"awdl3"));
    memset(request+16,0xfe,16);
    assert(role.open(request,32,create,name)==RoleResult::Exists && started==2);
    assert(!memcmp(request+16,"awdl3",6) && !request[31]);
    VirtualRole immediate;
    assert(immediate.open(request,32,[](const MacAddress &) {return true;},name)==RoleResult::Created);
    assert(!strcmp(reinterpret_cast<char *>(request+16),"awdl3"));

    uint8_t info[0x130];
    memset(info,0xff,sizeof info);
    assert(!describeProximity(info,0x12f,"awdl",Manager{}.mine) && info[12]==255);
    assert(describeProximity(info,sizeof info,"awdl",Manager{}.mine));
    uint32_t mtu;
    memcpy(&mtu,info+0x48,4);
    assert(mtu==1484 && info[0x3c]==64 && info[0xc]==3 && info[0x40]==4);
    assert(!memcmp(info+0x108,request+4,6));
    const char *prefix=nullptr;
    memcpy(&prefix,info+0x30,8);
    assert(!strcmp(prefix,"awdl"));

    // 151 carries data on the same stack. 149/225 must reference the manager's current main template.
    uint8_t req[56]{};
    const uint8_t *pointer=req+16;
    memcpy(req+8,&pointer,8);
    req[4]=8;
    TemplateView view{};
    assert(view.borrow(151,req,nullptr,0) && view.bytes==req+16 && view.length==8);
    ++req[8];
    assert(!view.borrow(151,req,nullptr,0));
    req[6]=1;
    memcpy(req+8,&pointer,8);
    assert(!view.borrow(151,req,nullptr,0));
    uint8_t owned[24]{};
    pointer=owned;
    memcpy(req+48,&pointer,8);
    req[40]=sizeof owned;
    assert(view.borrow(225,req,owned,sizeof owned) && view.bytes==owned && view.length==sizeof owned);
    assert(!view.borrow(149,req,owned,20));
    ++req[48];
    assert(!view.borrow(225,req,owned,sizeof owned));
    assert(!view.borrow(225,req,nullptr,sizeof owned));
    req[40]=0;
    assert(view.borrow(225,req,nullptr,0) && !view.length && !view.bytes);
    assert(!view.borrow(149,req,owned,0));
}

// 25G332 programChipWithNewMaster picks a heard parent. 229 does not start with a version word.
inline void parentCases(const Region &region) {
    Manager a;
    DiscoverySettings s;
    DiscoveryPlan p{};
    assert(a.configure(s,region,1000) && s.set(117,a.enable,12,region,1001) && s.publish(p));
    uint64_t now=1001;
    const auto schedule=[&](const MacAddress &who) {
        uint32_t sync[6]={0,1,0,0,1,0};
        memcpy(sync+2,who.bytes,6);
        assert(s.set(134,sync,24,region,++now) && s.publish(p));
        uint32_t copy[6]{};
        assert(s.get(134,copy,24) && copy[0]==1 && !memcmp(copy+1,sync+1,20));
    };
    uint8_t ad[44]{};
    ad[0]=128;
    ad[10]=16;
    assert(!s.set(229,ad,44,region,++now));
    ad[38]=1;
    assert(!s.set(229,ad,44,region,++now));
    memcpy(ad+38,a.mine.bytes,6);
    assert(!s.set(229,ad,44,region,++now));
    memcpy(ad+38,a.other.bytes,6);
    assert(!s.set(229,ad,43,region,++now) && !s.get(229,ad,44));
    assert(!s.publish(p));
    assert(s.set(229,ad,44,region,++now));
    assert(!s.publish(p)); // 229 alone cannot change master or interrupt a window.
    schedule(a.other);
    assert(!memcmp(p.air.master,a.other.bytes,6));
    schedule(a.mine);
    assert(!memcmp(p.air.master,a.mine.bytes,6));
    // Clear one-shot candidates on mismatch, invalid replacement, shutdown, address change or sleep.
    for (unsigned reset=0;reset<5;++reset) {
        assert(s.set(229,ad,44,region,++now));
        if (!reset) {
            schedule(MacAddress{{2,7,7,7,7,7}});
            assert(!memcmp(p.air.master,a.mine.bytes,6));
        }
        if (reset==1) {
            uint8_t bad[44]{};
            assert(!s.set(229,bad,sizeof bad,region,++now));
        }
        if (reset==2) {
            uint32_t off[3]{};
            assert(s.set(117,off,12,region,++now) && s.set(117,a.enable,12,region,++now));
        }
        if (reset==3) {
            assert(s.address(MacAddress{{2,4,3,2,1,1}}) && s.address(a.mine));
        }
        if (reset==4) {
            s.sleep();
            assert(s.set(117,a.enable,12,region,++now));
        }
        schedule(a.other);
        assert(!memcmp(p.air.master,a.mine.bytes,6));
    }
    // Candidates can precede sync enable. Shutdown clears pending and paired parents.
    s.sleep();
    assert(!s.configured() && s.set(229,ad,44,region,++now));
    assert(s.configured());
    s.sleep();
    schedule(a.other);
    assert(!memcmp(p.air.master,a.mine.bytes,6));
    assert(s.set(229,ad,44,region,++now));
    schedule(a.other);
    assert(s.configured());
    s.sleep();
    assert(!s.configured());
}

inline void configureCases(const Region &region) {
    Manager apple;
    DiscoverySettings c{};
    constexpr uint64_t us=5000;
    assert(apple.configure(c,region,us));
    uint32_t enabled[3]{};
    assert(c.get(117,enabled,12) && enabled[2]==0);
    // 134 sets sync mode. Zero alone cannot start sync. Invalid values preserve accepted state.
    uint32_t state[6]={1,0,0,0,12,1},readback[6]{};
    assert(c.set(134,state,sizeof state,region,us));
    assert(c.get(117,enabled,12) && !enabled[2]);
    assert(c.get(134,readback,sizeof readback) && !memcmp(readback,state,sizeof state));
    for (uint32_t invalid:{4u,256u,UINT32_MAX}) {
        state[1]=invalid;
        assert(!c.set(134,state,sizeof state,region,us));
        assert(c.get(134,readback,sizeof readback) && !readback[1]);
    }
    assert(c.set(134,apple.sync,sizeof apple.sync,region,us));
    assert(c.get(116,apple.params,24) && apple.params[1]==16 && apple.params[4]==110);
    uint32_t result[100]{};
    assert(c.get(129,result,400) && !memcmp(result,apple.sequence,400));
    assert(!c.get(129,result,399) && !c.set(129,result,399,region,us));
    auto bad=[&](unsigned index,uint32_t value){
        memcpy(result,apple.sequence,sizeof result);
        result[index]=value;
        assert(!c.set(129,result,400,region,us));
        assert(c.get(129,result,400) && !memcmp(result,apple.sequence,400));
    };
    bad(1,0);
    bad(1,0x03011100); // 17 and 32 both fit a 400-byte request but exceed a 16-slot cycle.
    bad(1,0x03012000);
    bad(1,0x03012100);
    bad(1,0xff011000);
    bad(4,262);
    bad(5,0x2000);
    bad(5,0x10);
    bad(4,14);
    uint32_t badPresence[]={1,64};
    assert(!c.set(136,badPresence,8,region,us));
    assert(!c.set(117,apple.enable,8,region,us));
    assert(c.payload(151,apple.psf,sizeof apple.psf));
    uint8_t invalid[]={16,45,0};
    assert(!c.payload(151,invalid,sizeof invalid));
    assert(!c.payload(151,apple.psf,513));
    assert(!c.payload(149,apple.psf,sizeof apple.psf));
    assert(c.set(117,apple.enable,12,region,us));
    assert(c.get(117,enabled,12) && enabled[2]==1);
    uint8_t oob[56]={};
    memset(oob+4,255,6);
    memcpy(oob+22,reinterpret_cast<uint8_t *>(apple.bssid)+4,6);
    oob[12]=120;
    oob[16]=0x05;
    oob[20]=6;
    assert(c.payload(225,apple.mi,sizeof apple.mi,oob));
    oob[4]=2;
    assert(!c.payload(149,apple.mi,sizeof apple.mi,oob));
    oob[4]=255;
    ++oob[23];
    assert(!c.payload(225,apple.mi,sizeof apple.mi,oob));
    memset(apple.psf,0,sizeof apple.psf);
    memset(apple.mi,0,sizeof apple.mi);
    DiscoveryPlan snapshot{};
    assert(c.publish(snapshot) && snapshot.enabled && !c.publish(snapshot));
    uint8_t packet[1450]{};
    assert(wa_awdl_write(&snapshot.air,us,snapshot.psf.bytes,snapshot.psf.size,packet,sizeof packet)==166);
    assert(packet[163]==0x32 && packet[43]==6);
    if (region.supportsWidth(149,40) || region.supportsWidth(149,80))
        assert(packet[102]==0x1d && packet[103]==151);
    else assert(packet[102]==0x1b && packet[103]==149);
    assert(!wa_awdl_write(&snapshot.air,us+65536,snapshot.psf.bytes,snapshot.psf.size,packet,sizeof packet));
    assert(snapshot.periodic.size==34 && snapshot.periodic.bytes[31]==7 &&
           snapshot.bitmap==5 && snapshot.offset==120 && !snapshot.once.size);
    --oob[23];
    memset(oob+16,255,4);
    Manager next;
    assert(c.payload(225,next.mi,sizeof next.mi,oob));
    assert(c.publish(snapshot) && snapshot.bitmap==UINT32_MAX && snapshot.offset==120 && snapshot.periodic.size==sizeof next.mi);
    const auto before=snapshot.generation;
    apple.enable[2]=0;
    assert(c.set(117,apple.enable,12,region,us+80000));
    assert(c.publish(snapshot) && snapshot.generation!=before && !snapshot.enabled &&
           !snapshot.psf.size && !snapshot.periodic.size && !snapshot.bitmap && !snapshot.offset);
    apple.enable[2]=1;
    assert(c.set(117,apple.enable,12,region,us+90000) && c.publish(snapshot));
    assert(snapshot.enabled && !snapshot.psf.size && snapshot.air.timing.epoch==us+90000);
    c.sleep();
    assert(c.get(117,enabled,12) && !enabled[2]);
}

inline void interruptedTransition(const Region &region) {
    for (unsigned stop=0;stop<7;++stop) {
        Manager apple;
        DiscoverySettings c{};
        DiscoveryPlan snapshot{};
        assert(apple.configure(c,region,1000));
        assert(c.set(117,apple.enable,12,region,1000));
        assert(c.payload(151,apple.psf,sizeof apple.psf));
        // Compare shutdown, separate control batches, repeated stop, sleep, address change and invalid mode writes.
        if (stop==1) assert(c.publish(snapshot) && snapshot.psf.size);
        uint32_t off[3]={};
        assert(c.set(117,off,sizeof off,region,2000));
        if (stop==2) assert(c.publish(snapshot) && !snapshot.enabled && !snapshot.psf.size);
        if (stop==3) assert(c.set(117,off,sizeof off,region,2100));
        if (stop==6) {
            uint32_t invalid[6]={1,4};
            assert(!c.set(134,invalid,sizeof invalid,region,2200));
        } else if (stop) assert(c.set(134,apple.sync,sizeof apple.sync,region,2200));
        if (stop==4) c.sleep();
        if (stop==5) assert(c.address(apple.other));
        assert(c.set(117,apple.enable,12,region,3000));
        assert(c.publish(snapshot) && snapshot.enabled && !snapshot.psf.size);
    }
}
}
