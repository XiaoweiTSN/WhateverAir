#pragma once
#include "access_point.hpp"
#include "bridge/coordinator.hpp"
#include "ifnet.hpp"
#include "frontends/apple/tahoe/console.hpp"
#include <memory>

namespace {
using namespace wa::tahoe;

inline Bytes commandFor(const uint8_t *address, const uint8_t *password=nullptr, unsigned n=0) {
    Bytes blob(0x2cc);
    blob[0x10]=1;
    blob[0x1c]=4;
    memcpy(blob.data()+0x20,"test",4);
    blob[0x214]=1;
    memcpy(blob.data()+0x21c,address,6);
    if (password) {
        assert(n<=64);
        blob[0x14]=8;
        blob[0x44]=n;
        blob[0x48]=10;
        memcpy(blob.data()+0x50,password,n);
        blob[0xd4]=sizeof rsn;
        memcpy(blob.data()+0xd6,rsn,sizeof rsn);
    }
    return blob;
}

template<class Backend>
struct Desktop final : Stream, Mail {
    // Each scenario builds several independent devices, each owning its backend rings, sessions and Engine.
    // Keep them off the test thread stack even if the optimizer inlines all constructors.
    struct Device final {
        Backend radio;
        explicit Device(const Region &map) : radio(map) {}
    };
    std::unique_ptr<Device> device;
    Backend &radio;
    typename Backend::Point &access=radio.access;
    std::unique_ptr<Engine> storage=std::make_unique<Engine>(*this);
    Engine &worker=*storage;
    Console ui;
    Net net;
    const uint8_t *localMac=net.cached.bytes;
    uint64_t now=100, link=0;
    Ring<2> packets;
    unsigned incoming=0, rejected=0, refuseOnce=0;
    int level = -2;
    bool asleep=false;
    std::vector<unsigned> events;
    std::vector<uint32_t> scanReplies;
    std::vector<Bytes> *observations=nullptr;
    Bytes request, payload;

    Coordinator *machine=nullptr;
    Desktop(const Region &map=Backend::defaults(),BlockAckPolicy owners={}) :
        device(std::make_unique<Device>(map)), radio(device->radio), request(0x1550) {
        // boot can query cancelled() via the worker immediately. Initialize all frontend fields first.
        radio.owners=owners;
        machine=static_cast<Coordinator *>(radio.boot(worker));
        assert(machine);
        memcpy(net.address,radio.address,6);
        net.attach();
        ui.trace.paired=1;
        request[0x40]=1;
    }
    ~Desktop() {
        if (!asleep) stop();
        assert(ui.trace.posted==ui.trace.received);
    }
    bool post(unsigned id,void *data,unsigned n,bool wcl) override {
        using namespace wa::tahoe::events;
        assert(wcl==(id!=1));
        if (id==refuseOnce) { refuseOnce=0; return false; }
        switch (id) {
        case 214: case 1: assert(!data&&!n); break;
        case 237: {
            assert(data&&n==4);
            uint32_t status;
            memcpy(&status,data,4);
            scanReplies.push_back(status);
            break;
        }
        case 201: {
            assert(data&&n>=0x44&&n<=0x844);
            const auto *p=static_cast<const uint8_t *>(data);
            if (observations) observations->emplace_back(p,p+n);
            break;
        }
        case 203: assert(data&&n==sizeof(Lost)); break;
        case 211: assert(n==sizeof(Association)&&ui.aid==32&&!link); break;
        case 216: assert(n==sizeof(Link)&&static_cast<Link *>(data)->up==bool(link)); break;
        case 212: assert(n==sizeof(First)&&link&&events.back()==216); break;
        case 213:
            assert(n==sizeof(Completion));
            if (static_cast<Completion*>(data)->status) ++rejected;
            else assert(link&&!ui.pending()&&events.back()==212);
            break;
        case 39: {
            auto &q=*static_cast<Quality *>(data);
            assert(n==sizeof q&&link&&level>0&&q.received&&q.counters);
            break;
        }
        default: assert(false);
        }
        events.push_back(id);
        ui.received(id);
        return true;
    }
    bool cancelled() const override { return asleep; }
    void linkChanged(uint64_t id) override {
        assert(bool(link)!=bool(id));
        link=id;
        net.link(bool(id));
        if (!id) packets.reset();
    }
    void quality(int value) override { level=value; }
    bool setAddress(const MacAddress &) override { assert(false); }
    bool take(Packet &p,unsigned allowed,uint64_t before) override {
        if (!packets.size()) return false;
        if ((before || !(allowed&1)) && !priority(wa_wifi_traffic(packets.peek()->bytes,packets.peek()->size))) return false;
        p=*packets.peek();
        packets.pop();
        return true;
    }
    bool input(const Packet &p) override {
        assert(p.id && p.id==link && p.size>=14 && ((p.bytes[0]&1) || !memcmp(p.bytes,localMac,6)));
        payload.assign(p.bytes,p.bytes+p.size);
        ++incoming;
        return true;
    }
    void step(unsigned delta=10000) {
        assert(machine);
        now+=delta;
        ui.exchange(worker,*this,true);
        worker.published=link;
        assert(worker.cycle(*machine,now));
        ui.exchange(worker,*this,true);
        assert(worker.packets(*machine,now));
        assert(!worker.stale);
    }
    void run(unsigned steps) { while (steps--) step(); }
    Admission scan() {
        wa::tahoe::ScanAttributes native{};
        return ui.scan(request.data(),request.size(),radio.region,now,native);
    }
    void associate(const Bytes &blob) { assert(ui.associate(blob.data(),blob.size())==Admission::Yes); }
    void injectFrame(const Bytes &v,unsigned key=0,uint64_t pn=0) { radio.injectFrame(v,key,pn); }
    void announce() { injectFrame(access.advertisement()); step(); }
    void stop(Cause why=Cause::Sleep) {
        if (why==Cause::Sleep) ui.sleep(true);
        asleep=true;
        assert(machine && radio.stop(why));
        machine=nullptr;
        ui.exchange(worker,*this,false);
        assert(!link&&!ui.pending()&&!worker.running&&!worker.search&&!worker.desired);
    }
};
}
