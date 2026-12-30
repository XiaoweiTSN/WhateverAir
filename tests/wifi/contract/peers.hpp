#pragma once
#include "desktop.hpp"

namespace {
// The peer sees received bytes and TX tickets only. Drive completions without reading pending counts.
struct SimPeer : PeerPort {
    std::vector<Ticket> frames;
    std::vector<unsigned> done;
    Offer answer=Offer::Queued;
    Ticket attempted{};
    unsigned used[4]{};
    Offer submit(Ticket ticket,uint64_t deadline,ChannelSpec target,const uint8_t *p,unsigned n) override {
        assert(deadline==UINT64_MAX && target==161 && n==3 && p[1]==ticket.path.peer && p[2]==ticket.path.tid);
        auto &held=used[unsigned(ticket.path.category())];
        attempted=ticket;
        if (answer!=Offer::Queued) return answer;
        if (held>=3) return Offer::Busy;
        ++held;
        frames.push_back(ticket);
        return Offer::Queued;
    }
    void completed(Ticket ticket,TxResult result) override {
        auto &held=used[unsigned(ticket.path.category())];
        assert(held);
        --held;
        done.push_back(result==TxResult::Confirmed ? ticket.serial : 0);
    }
};

template<class Backend> void concurrentPeers() {
    SimPeer a,b,replacement;
    Desktop<Backend> d;
    d.associate(commandFor(d.access.address));
    d.run(12);
    d.announce();
    assert(d.link);
    auto &r=*d.machine;
    const Flow sta{d.link}, one{d.link,{Interface::Direct,1,0}},
               two{d.link,{Interface::Direct,2,0}}, next{d.link+1,one.path};
    auto send=[&](Flow f) {
        uint8_t message[]={0x6a,f.path.peer,f.path.tid};
        return r.send(f,d.now,message,sizeof message);
    };
    auto fill=[&](Flow f) {
        unsigned count=0;
        while (r.pull(f,false)==Pull::All) {
            const auto result=send(f);
            if (result==Offer::Busy) break;
            assert(result==Offer::Queued && ++count<=3);
        }
        assert(count==3 && send(f)==Offer::Busy);
        return count;
    };
    assert(r.pull(one,false)==Pull::Stop && send(one)==Offer::Drop);
    assert(!r.attach(one,1,a) && !r.attach(one,{5,161,155,80},a));
    assert(r.attach(one,161,a) && !r.attach(one,161,b) && r.attach(two,161,b));
    assert(r.pull({d.link+1},false)==Pull::Stop);
    assert(r.pull({d.link,{Interface::Station,1,0}},false)==Pull::Stop);
    assert(r.pull({one.owner,{Interface::Direct,1,8}},false)==Pull::Stop);
    // Only system intent exists before device acceptance. Keep STA service but stop competing for new direct TX.
    assert(r.pull(sta,true)==Pull::All && r.pull(one,true)==Pull::Stop);
    d.radio.holdData();
    const auto packet=numberedEcho(d.localMac,7);
    unsigned sent=0;
    while (r.pull(sta,false)==Pull::All) {
        assert(r.send(sta,d.now,packet.data(),packet.size())==Offer::Queued && ++sent<=128);
    }
    assert(sent>0 && r.pull(sta,false)==Pull::Priority);
    for (auto result:{Offer::Busy,Offer::Drop,Offer::Fault}) {
        a.answer=result;
        assert(send(one)==result && a.frames.empty());
        assert(!r.finish(a.attempted,TxResult::Confirmed) && a.done.empty());
    }
    a.answer=Offer::Queued;
    const auto limit=fill(one);
    assert(a.frames.size()==limit && b.frames.empty());
    auto voice=one;
    voice.path.tid=6;
    auto other=one;
    other.path.tid=3; // Share BE with TID 0 while keeping sequence spaces separate.
    assert(send(other)==Offer::Busy && send(voice)==Offer::Queued);
    assert(send(two)==Offer::Queued && b.frames.size()==1);
    assert(!r.available());
    const auto old=a.frames.front();
    auto forged=old;
    forged.path.tid=3;
    assert(!r.finish(forged,TxResult::Confirmed) && send(one)==Offer::Busy);
    assert(r.finish(old,TxResult::Failed) && a.done.size()==1 && !a.done[0]);
    assert(!r.finish(old,TxResult::Confirmed) && send(other)==Offer::Queued && send(one)==Offer::Busy);
    assert(r.detach(one) && !r.detach(one));
    assert(!r.attach(one,161,a) && r.attach(next,161,replacement));
    assert(fill(next)==limit && send(one)==Offer::Drop);
    for (size_t i=1;i<a.frames.size();++i) {
        assert(r.finish(a.frames[i],TxResult::Confirmed));
        assert(!r.finish(a.frames[i],TxResult::Confirmed));
    }
    assert(a.done.size()==1 && replacement.done.empty() && send(next)==Offer::Busy);
    assert(r.finish(b.frames.front(),TxResult::Confirmed) && b.done.size()==1);
    for (auto t:replacement.frames) assert(r.finish(t,TxResult::Confirmed));
    assert(replacement.done.size()==limit && r.pull(sta,false)==Pull::Priority);
    assert(r.detach(next) && r.detach(two));
    d.radio.resumeData();
    d.run(3);
    assert(r.pull(sta,false)==Pull::All && r.available());
    network(d);
}
}
