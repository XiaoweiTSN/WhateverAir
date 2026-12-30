#include "air.hpp"

namespace {
constexpr Network network{{2,4,6,8,10,12},161,2,100,0,0xff0,0x150,true,{9}};
struct Device : Listener, Air {
    Fixture f;
    Resident radio{f,f,rom::images()};
    Pipe pipe{radio,*this};
    WcidMap mappings;
    Table table{pipe,china,mappings};
    Transmitter tx{radio,china,mappings};
    unsigned depth=16;
    unsigned releases = 0, keys = 0, removals = 0, records = 0;
    Ticket last{};
    unsigned baStage=0,rejectBa=0;
    void command(Card &d,const uint8_t *p,unsigned n) override {
        if (p[43]==7 && p[34]==3 && n>=68 &&
            ((shortWord(p+56)==13 && p[61]==2) || shortWord(p+56)==6)) {
            ++baStage;
            if (rejectBa==baStage) fault=Fault::Rejected;
        }
        Air::command(d,p,n);
    }
    Device() {
        f.dataPages = rom::Rings::dataPages;
        f.card.peer = this;
        assert(radio.start(Origin::Cold) && pipe.start(china));
    }
    ~Device() { assert(radio.stop(pipe.healthy()) && f.released); }
    void payload(Card &, unsigned id, const uint8_t *p, unsigned n) override {
        if (id != 3) return;
        assert(p[4] == 1 && n >= 16);
        ++records;
        unsigned off = 8;
        for (unsigned i = 0; i < shortWord(p+2); ++i) {
            assert(off+4 <= n);
            const auto len = shortWord(p+off+2), tag = shortWord(p+off);
            assert(len >= 4 && off+len <= n);
            if (tag == 17) {
                if (p[12]) { assert(n == 16 && !p[13]); ++removals; }
                else {
                    assert(n == 52 && p[13] == 1 && p[16] == MCU_CIPHER_AES_CCMP && p[17] == 36 && p[19] == 16);
                    assert(p[1] == (p[18] ? 19 : 1) && p[5] == (p[18] ? 14 : 0));
                    assert(p[20] == 0x5a && p[35] == 0xf2 && !p[36]);
                    ++keys;
                }
            } else if (tag == 21) {
                assert(len==12 && shortWord(p+off+4)==(lastChannel>14 ? 0x15 : 0xf));
            } else if (tag == 1) {
                assert(len==16 && shortWord(p+off+4)==(lastChannel>14 ? 0x3fc0 : cckOnly ? 15 : 0x3fcf));
            } else if (tag == 13) {
                assert(p[off+4] == p[1] && (p[off+5] == 1 ||
                       (len==40 && p[off+5]==2 && shortWord(p+off+12)==8)));
                unsigned j = off+12;
                for (unsigned k = 0; k < p[off+6]; ++k) {
                    assert(j+4 <= n && shortWord(p+j+2) >= 4);
                    j += shortWord(p+j+2);
                }
                assert(j == off+len);
            }
            off += len;
        }
        assert(off == n);
    }
    void frame(const Rx &,const uint8_t *) override { assert(false); }
    void scanDone(const WaMtkRx &) override { assert(false); }
    void txDone(TxFree r) override {
        if (tx.release(r.token(),!r.status(),r.wcid,last)) ++releases;
    }
    bool stopping() const override { return false; }
    Offer send(unsigned serial, Kind kind = Kind::Auth, uint8_t ch = 161) {
        uint8_t bytes[30] = {uint8_t(kind == Kind::Auth ? 0xb0 : 8),0,0,0,2};
        return tx.send({9,serial,kind},2,ch,table.basic(),bytes,sizeof bytes,depth);
    }
    void poll() { bool empty; assert(pipe.poll(empty) && empty); }
};
}

int main() {
#ifdef WA_AWDL
    // Direct multicast has no peer AC but still respects the shared page pool's control frame reserve.
    {
        Device d;
        assert(d.table.prepare(network) && d.table.bind(1));
        d.silent=true;
        const uint8_t data[40]={8,1,0,0,2};
        auto ordinary=[&](unsigned n) {
            Ticket t{9,n,Kind::Network,Payload::Other,{Interface::Station,0,uint8_t(n>64 ? 6 : 0)},true};
            return d.tx.send(t,1,161,0x150,data,sizeof data,64);
        };
        const uint8_t group[40]={8,0,0,0,0x33,0x33,0,0,0,1,2};
        const uint8_t local[6]={2};
        DirectTable table;
        auto multicast=[&](unsigned n) {
            return d.tx.direct({7,n,Kind::DirectGroup},1,161,local,table,group,sizeof group,7);
        };
        for (unsigned i=1;i<120;++i) assert(ordinary(i)==Offer::Queued);
        assert(multicast(1)==Offer::Queued);
        assert(multicast(2)==Offer::Busy && ordinary(120)==Offer::Busy);
        assert(d.send(121,Kind::Address)==Offer::Queued && d.frames==121);
        for (unsigned i=0;i<121;++i) d.txDone({i<<16,i==119 ? 19u : 1u});
        assert(d.releases==121 && d.tx.empty() && d.table.clear());
    }
#endif
    // Isolate peers and regular queues within one page pool. Reducing depth to zero leaves existing tickets releasable as before.
    {
        const Flow sta{9},voice{9,{Interface::Station,0,6}},one{18,{Interface::Direct,1,0}},
                   two{19,{Interface::Direct,2,0}},next{20,one.path};
        DataLanes lanes{};
        assert(lanes.charge(sta,2)==1 && lanes.charge(one,2)==1 && lanes.charge(two,2)==1);
        assert(lanes.ready(voice,2) && !lanes.refund(next) && !lanes.refund({sta.owner+1}));
        assert(lanes.refund(one)==1 && lanes.charge(voice,2)==1);
        assert(lanes.ready(one,2) && lanes.refund(two)==1 && lanes.ready(two,2));
        assert(!lanes.ready(one,0) && !lanes.charge(sta,0) && !lanes.charge(voice,0));
        assert(!lanes.refund(next) && lanes.refund(sta)==1 && lanes.refund(voice)==1);
        assert(!lanes.refund(sta) && !lanes.ready(sta,0) && !lanes.ready(voice,0));
        assert(lanes.charge(sta,2)==1 && lanes.charge(sta,2)==2 && !lanes.charge(sta,2));
        assert(lanes.charge(one,1)==1 && lanes.ready(voice,2));
        assert(lanes.refund(sta)==2 && !lanes.charge(one,1) && lanes.charge(voice,2)==1);
        assert(!lanes.ready(next,2) && lanes.refund(voice)==1 && lanes.refund(one)==1);
        assert(!lanes.refund(one) && lanes.charge(next,1)==1 && !lanes.refund(one));
        assert(lanes.refund(next)==1 && lanes.refund(sta)==1 && lanes.ready(sta,2));
    }
    // These budgets are backend-specific. Vary negotiated, infrastructure and coexistence limits independently.
    {
        LinkPhy phy=LinkPhy::legacy(ChannelSpec(161));
        unsigned window=0;
        unsigned coex=0;
        auto check=[&](unsigned be,unsigned vo,unsigned direct) {
            assert(Transmitter::stationDepth(phy,false,window,coex)==be);
            assert(Transmitter::stationDepth(phy,true,window,coex)==vo);
            assert(Transmitter::directDepth(false,phy,false,window,coex)==direct);
            assert(Transmitter::directDepth(true,phy,false,window,coex)==(direct<2 ? direct : 2));
        };
        check(16,16,16);
        phy.mode=PhyMode::He;
        phy.channel=ChannelSpec(5,161,155,80).packed();
        phy.streams=phy.peerRxNss=2;
        check(16,64,16);
        assert(Transmitter::directDepth(true,phy,true,0,coex)==32);
        assert(Transmitter::directDepth(false,phy,true,0,coex)==48);
        assert(Transmitter::directDepth(true,phy,true,4,coex)==4);
        assert(Transmitter::directDepth(false,phy,true,8,coex)==8);
        assert(Transmitter::directDepth(true,phy,true,1,coex)==1);
        coex=32;
        check(16,32,16);
        assert(Transmitter::directDepth(false,phy,true,64,coex)==32);
        window=8;
        check(8,8,16);
        coex=4;
        check(4,4,4);
        assert(Transmitter::directDepth(true,phy,true,64,coex)==4);
        coex=1;
        check(1,1,1);
        coex={};
        window=0;
        phy.mode=PhyMode::Vht;
        check(16,64,16);
        assert(Transmitter::directDepth(true,phy,true,64,coex)==32);
        phy.mode=PhyMode::Ht;
        phy.channel=ChannelSpec(5,149,151,40).packed();
        assert(Transmitter::directDepth(true,phy,true,64,coex)==24);
        assert(Transmitter::directDepth(false,phy,true,64,coex)==32);
        phy.channel=ChannelSpec(6).packed();
        assert(Transmitter::directDepth(true,phy,true,64,coex)==8);
        assert(Transmitter::directDepth(false,phy,true,64,coex)==16);
        phy.channel=ChannelSpec(5,161,155,80).packed();
        phy.mode=PhyMode::He;
        phy.peerRxNss=1;
        check(16,48,16);
        phy.channel=ChannelSpec(2,1,3,40).packed();
        check(16,32,16);
        phy.channel=ChannelSpec(1).packed();
        check(16,16,16);
        phy.peerRxNss=2;
        check(16,32,16);
    }
    {
        Device d;
        assert(d.table.prepare(network));
        uint8_t bytes[32]={8,1,0,0,2};
        auto send=[&](uint64_t at) {
            assert(d.tx.send({9,1,Kind::Network},at,161,d.table.basic(),bytes,sizeof bytes)==Offer::Queued);
            return d.submitted[5];
        };
        const auto first=send(101);
        assert((first&0x400) && (first&255)>=3 && d.tx.trace.pending==1);
        TxMeasurement s{};
        const auto pid=first&255;
        constexpr uint32_t vht=(2u<<29)|(1u<<10)|(4u<<6)|9;
        d.f.card.bar[0x3811c]=1u<<14;
        assert(!d.tx.status(vht,1,pid,10,s) && !d.tx.status(vht,19,pid,9,s));
        assert(!d.tx.status(vht,1,pid+1,9,s) && !d.tx.status(vht|(2u<<23),1,pid,9,s));
        assert(d.tx.status(vht,1,pid,9,s) && s.rate.mbps()==866 && d.tx.trace.pending==1);
        assert(!d.tx.status(vht,1,pid,9,s));
        d.poll();
        assert(!d.tx.trace.pending && send(250100)==1);
        d.poll();
        const auto next=send(250101)&255;
        assert(next!=pid);
        d.poll(); // TX_FREE precedes the rate report.
        assert(!d.tx.status(vht,1,pid,9,s));
        assert(!d.tx.status(vht|0x10000,1,next,9,s) && !d.tx.status(vht,1,next,9,s));
        const auto third=send(500101)&255;
        d.poll();
        assert(d.tx.status(vht,1,third,9,s) && s.since==500101 && s.rate.mbps()==866);
        assert(d.releases==4 && d.tx.trace.pending==0);
    }
    for (unsigned stage:{0u,1u,2u}) {
        Device d;
        const Wmm params{{{15,1023,0,3,0},{15,1023,0,7,0},{7,15,94,2,0},{3,7,47,2,0}},3,1};
        const Flow flow{9,{Interface::Station,0,3}};
        const Agreement tx{flow,42,4095,32,true};
        d.rejectBa=stage;
        assert(d.table.prepare(network) && d.table.aggregation(tx,true)==Setting::Fault);
        assert(d.table.bind(1,params,LinkPhy::fromHt(ChannelSpec(161),{0x2c,0x12,255})));
        assert(d.table.aggregation({{10},1,0,1,true},true)==Setting::Fault);
        auto emit=[&](unsigned tid,bool enabled) {
            uint8_t f[48]={0x88,1,0,0,2};
            f[24]=uint8_t(tid);
            const Ticket t{9,1,Kind::Network,Payload::Other,{Interface::Station,0,uint8_t(tid)}};
            assert(d.tx.send(t,50,161,0x150,f,sizeof f)==Offer::Queued);
            assert(bool(d.submitted[3]&(1u<<28))!=enabled);
            d.poll();
        };
        emit(3,false);
        if (stage) {
            const auto result=d.table.aggregation(tx,true);
            if (stage==1) {
                assert(result==Setting::Refused && d.pipe.healthy() && d.baStage==1);
                assert(!d.mappings.aggregate(flow));
                d.fault={};
                emit(3,false);
                assert(d.table.aggregation(tx,true)==Setting::Applied && d.mappings.aggregate(flow));
                assert(d.table.clear());
                continue;
            }
            assert(result==Setting::Fault && !d.pipe.healthy() && d.baStage==stage);
            assert(!d.mappings.aggregate(flow));
            continue;
        }
        assert(d.table.aggregation(tx,true)==Setting::Applied && d.baStage==2);
        assert(d.table.aggregation(tx,true)==Setting::Fault && d.table.aggregation({flow,41,4095,32,true},false)==Setting::Fault);
        emit(3,true);
        emit(0,false); // BA stays disabled for the other TIDs in this AC.
        // Non-QoS frames use their original queue credits. The TXD must avoid any TID with BA enabled.
        for (uint8_t tid:{3,5,6}) {
            const Ticket t{9,2,Kind::Network,Payload::Other,{Interface::Station,0,tid},true};
            uint8_t p[48]={8,0x41,0,0,2};
            assert(d.tx.send(t,51,161,0x150,p,sizeof p)==Offer::Queued);
            assert(d.submitted[0]>>25==(tid==3 ? 1u : tid==5 ? 2u : 3u));
            assert((d.submitted[3]&(1u<<28)) && (d.submitted[3]&2) && !(d.submitted[1]&(15u<<20)));
            d.poll();
            assert(d.last.withoutTid && d.last.path.tid==tid && d.tx.canAccept(t.flow(),d.depth));
            p[0]=0x88;
            p[24]=tid;
            assert(d.tx.send(t,52,161,0x150,p,sizeof p)==Offer::Drop);
        }
        const Agreement rx{flow,43,17,64,false};
        assert(d.table.aggregation(rx,true)==Setting::Applied && d.baStage==4);
        assert(d.table.aggregation(tx,false)==Setting::Applied && d.baStage==6);
        emit(3,false);
        assert(d.table.clear() && d.baStage==8 && !d.mappings.aggregate(flow));
    }
    {
        Device d;
        const Wmm params{{{15,1023,0,3,0},{15,1023,0,7,0},{7,15,94,2,0},{3,7,47,2,0}},3,1};
        assert(d.table.prepare(network) && d.table.bind(1,params));
        const Flow first{9,{Interface::Direct,1,0}}, other{9,{Interface::Direct,2,0}},
                   replacement{10,first.path};
        assert(!d.mappings.assign(first,{1,0}) && !d.mappings.assign(first,{13,19}));
        assert(d.mappings.assign(first,{14,0}) && d.mappings.assign(other,{15,0}));
        assert(!d.mappings.assign(replacement,{14,0}) && !d.mappings.assign(first,{13,0}));
        assert(d.mappings.matches({9},1) && d.mappings.matches({9},19));
        assert(!d.mappings.matches({9},14) && !d.mappings.matches({10},1));
        d.silent=true;
        uint8_t packet[48]={0x88,1,0,0,2};
        packet[16]=1; // The Ethernet destination is multicast, but the AP is still the unicast receiver over the air.
        auto send=[&](Flow f,unsigned i,Kind kind=Kind::Network,unsigned n=48) {
            return d.tx.send({f.owner,i,kind,Payload::Other,f.path},50,161,0x150,packet,n);
        };
        assert(send({10},1)==Offer::Drop);
        const unsigned queues[]={1,0,0,1,2,2,3,3};
        for (unsigned tid=0;tid<8;++tid) {
            packet[24]=uint8_t(tid);
            assert(send({9,{Interface::Station,0,uint8_t(tid)}},tid)==Offer::Queued);
            assert((d.submitted[0]>>25)==queues[tid] && !(d.submitted[3]&1));
        }
        assert(!d.table.clear()); // The old DMA page is still outstanding.
        packet[24]=0;
        assert(send({9},12,Kind::Network,25)==Offer::Drop);
        packet[1]=0;
        packet[4]=1;
        d.expectedWcid=14;
        assert(send(first,100)==Offer::Queued && (d.submitted[3]&1));
        assert(!d.mappings.remove(first));
        d.expectedWcid=15;
        packet[0]=0xd0;
        packet[24]=0x7f;
        assert(send(other,101,Kind::Action)==Offer::Queued && (d.submitted[3]&1));
        packet[4]=2;
        packet[24]=3;
        packet[25]=0;
        packet[27]=6<<2;
        d.expectedWcid=1;
        const Flow voice{9,{Interface::Station,0,6}};
        assert(send(voice,102,Kind::Action,28)==Offer::Drop);
        assert(send(voice,102,Kind::Action,33)==Offer::Queued && (d.submitted[5]&0x4000));
        assert((d.submitted[0]>>25)==3 && !(d.submitted[3]&1));
        d.completion(d.f.card,8,true,15);
        d.poll();
        assert(!d.releases && d.tx.trace.mismatch==1 && d.tx.trace.pending==11 && !d.mappings.remove(first));
        d.completion(d.f.card,8,true,14);
        d.poll();
        assert(d.releases==1 && d.last.serial==100 && d.last.path==first.path);
        assert(d.mappings.remove(first) && d.mappings.assign(replacement,{14,0}));
        packet[0]=8;
        d.expectedWcid=14;
        assert(send(first,103)==Offer::Drop && send(replacement,103)==Offer::Queued);
        d.completion(d.f.card,8,true,14);
        d.poll();
        assert(d.releases==1 && !d.mappings.remove(replacement));
        d.completion(d.f.card,11,true,14);
        d.poll();
        assert(d.last.owner==10 && d.last.serial==103 && d.mappings.remove(replacement));
        d.completion(d.f.card,9,true,15);
        d.completion(d.f.card,10,true);
        for (unsigned i=0;i<8;++i) d.completion(d.f.card,i,true);
        d.poll();
        assert(d.releases==12 && d.tx.empty() && d.mappings.remove(other) && d.table.clear());
        assert(!d.mappings.matches({9},1));
    }
    {
        Device d;
        auto ap = network;
        ap.channel = 52;
        assert(!d.table.prepare(ap) && !d.table.bind(1) && d.send(0,Kind::Auth,52) == Offer::Fault);
        assert(d.table.prepare(network) && !d.table.prepare(network));
        assert(d.f.card.bar[0x210a4] == 0x09100968 && !d.f.card.bar[0x20c80]);
        assert(d.f.timingWindows==1 && !d.f.radioPaused);
        assert(!d.table.bind(2008) && d.table.bind(125) && !d.table.bind(125));
        uint8_t test[16]{0x5a};
        test[15] = 0xf2;
        assert(!d.table.install(false,1,test) && !d.table.install(true,4,test));
        assert(d.table.install(false,0,test) && d.table.install(true,1,test) &&
               d.table.install(true,2,test));
        assert(d.keys == 3 && d.records == 6 && d.groupAdds==1 && d.edca==1);
        for (unsigned i=48; i<100; ++i) assert(!d.pipe.buffer[i]);
        for (unsigned i=0; i<9000; ++i) {
            d.ack = i%3;
            assert(d.send(i,i&1 ? Kind::Auth : Kind::Network) == Offer::Queued);
            assert(d.tx.trace.pending == 1 && d.token == i%8192);
            if (i >= 128) {
                d.txDone({((i-128)%8192)<<16,1});
                assert(d.tx.trace.pending == 1);
            }
            d.poll();
            assert(d.last.owner == 9 && d.last.serial == i && d.tx.empty());
        }
        assert(d.tx.trace.success == 6000 && d.tx.trace.failed == 3000);
        d.silent = true;
        const unsigned start = d.frames % 8192;
        for (unsigned i=0; i<128; ++i) assert(d.send(i) == Offer::Queued);
        assert(d.send(129) == Offer::Busy && !d.tx.current(5000002));
        for (unsigned i=0; i<128; ++i) {
            d.completion(d.f.card,start+127-i,true);
            d.poll();
            assert(d.last.serial == 127-i);
        }
        assert(d.tx.empty() && d.table.clear() && d.table.clear() && d.removals == 2);
        assert(d.records == 10 && d.groupDeletes==1 && !d.multicast);
        ap.basicRates=0x01;
        assert(!d.table.prepare(ap));
        ap.channel = 1;
        ap.rates=0xfff;
        ap.basicRates=0x0f;
        ap.shortSlot = false;
        assert(d.table.prepare(ap) && d.f.card.bar[0x210a4] == 0x140a0968);
        assert(d.f.timingWindows==2 && !d.f.radioPaused);
        d.silent=false;
        const uint8_t frame[30]={0xb0,0,0,0,2};
        for (const auto &row : {std::pair{0x150,0x4b}, {0x48,3}, {0x18,0x4b}, {0x140,0x4a}}) {
            d.expectedBasic=row.second;
            assert(d.tx.send({9,3,Kind::Auth},2,1,uint16_t(row.first),frame,sizeof frame)==Offer::Queued);
            d.poll();
        }
        assert(d.table.clear() && !d.table.install(true,1,test));
        assert(d.table.prepare(ap) && d.table.bind(1) && d.edca==2 && d.table.clear());
        d.cckOnly=true;
        ap.rates=0xf;
        assert(d.table.prepare(ap) && d.table.bind(1) && d.edca==3 && d.table.clear());
    }
    {
        Device d;
        assert(d.table.prepare(network) && d.table.bind(1));
        d.silent=true;
        for (unsigned i=0;i<16;++i) assert(d.send(i,Kind::Network)==Offer::Queued);
        assert(!d.tx.canAccept({9},d.depth) && d.send(16,Kind::Network)==Offer::Busy);
        // Physical pages remain after ordinary credits run out. Priority completions and duplicate TX_FREE events cannot restore ordinary credits.
        assert(d.send(17,Kind::Address)==Offer::Queued && d.send(18,Kind::GroupAck)==Offer::Queued);
        assert(d.frames==18 && d.tx.trace.pending==18);
        for (unsigned i:{17,16,16}) {
            d.completion(d.f.card,i,true);
            d.poll();
            assert(!d.tx.canAccept({9},d.depth) && d.send(19,Kind::Network)==Offer::Busy);
        }
        assert(d.tx.trace.stale==1 && d.tx.trace.pending==16);
        // Hold the oldest token and return the others in reverse order with one TX failure. Each return permits one more frame.
        for (unsigned i=15;i;--i) {
            d.completion(d.f.card,i,i!=8);
            d.poll();
            assert(d.last.serial==i && d.tx.trace.pending==15 && d.tx.canAccept({9},d.depth));
            assert(d.send(34-i,Kind::Network)==Offer::Queued);
            d.completion(d.f.card,i,true);
            d.poll();
            assert(d.tx.trace.pending==16 && !d.tx.canAccept({9},d.depth) && d.send(35,Kind::Network)==Offer::Busy);
        }
        assert(d.tx.trace.stale==16 && d.frames==33);
        d.completion(d.f.card,0,false);
        d.poll();
        assert(d.tx.canAccept({9},d.depth) && d.tx.trace.pending==15);
        for (unsigned i=18;i<33;++i) d.completion(d.f.card,i,true);
        d.poll();
        assert(d.tx.empty() && d.tx.trace.success==31 && d.tx.trace.failed==2);
        assert(d.table.clear());
    }
    {
        // TX depth grows to 64 and can drop to 16 for Bluetooth coexistence. Check 5 GHz HE80 and 2.4 GHz HE40 bindings.
        Device d;
        const Wmm params{{{15,1023,0,3,0},{15,1023,0,7,0},{7,15,94,2,0},{3,7,47,2,0}},3,1};
        LinkPhy he5{};
        he5.channel=(china.wideCount ? ChannelSpec(5,161,155,80) : ChannelSpec(5,161,161,20)).packed();
        he5.mode=PhyMode::He;
        he5.streams=2;
        he5.peerRxNss=2;
        he5.htCap=0x01ef;
        he5.htAmpdu=0x12;
        he5.htMcs[0]=he5.htMcs[1]=255;
        he5.vhtCap=0x338001b0;
        he5.vhtRxMcs=he5.vhtTxMcs=0xfffa;
        he5.heRxMcs=he5.heTxMcs=0xfffa;
        he5.heRtsThres=1023;
        he5.hePeDuration=4;
        he5.heBssColor=27;
        he5.heMac[0]=0x01;
        he5.hePhy[0]=0x44;
        assert(d.table.prepare(network));
        if (!china.wideCount) {
            auto wideReject=he5;
            wideReject.channel=ChannelSpec(5,161,155,80).packed();
            assert(!d.table.bind(1,params,wideReject));
        }
        assert(d.table.bind(1,params,he5));
        assert(d.heBss && d.vhtBss && d.bssHeSeen && d.bssColorEnabled && d.bssColorValue==27);
        d.silent=true;
        d.depth=64;
        for (unsigned i=0;i<64;++i) assert(d.send(i,Kind::Network)==Offer::Queued);
        assert(!d.tx.canAccept({9},d.depth) && d.send(64,Kind::Network)==Offer::Busy);
        assert(d.send(65,Kind::Address)==Offer::Queued);
        for (unsigned i=0;i<65;++i) {
            d.completion(d.f.card,i,true);
            if ((i & 15)==15) d.poll();
        }
        d.poll();
        assert(d.tx.empty());
        d.depth=16;
        for (unsigned i=0;i<16;++i) assert(d.send(100+i,Kind::Network)==Offer::Queued);
        assert(!d.tx.canAccept({9},d.depth) && d.send(116,Kind::Network)==Offer::Busy);
        for (unsigned i=65;i<81;++i) d.completion(d.f.card,i,true);
        d.poll();
        assert(d.table.clear() && !d.heBss && !d.bssHeSeen && !d.bssColorEnabled);

        auto low=network;
        low.channel=1;
        low.rates=0xfff;
        low.basicRates=0x0f;
        LinkPhy he2{};
        he2.channel=(china.wideCount ? ChannelSpec(2,1,3,40) : ChannelSpec(2,1,1,20)).packed();
        he2.mode=PhyMode::He;
        he2.streams=2;
        he2.peerRxNss=2;
        he2.htCap=0x01ef;
        he2.htAmpdu=0x12;
        he2.htMcs[0]=he2.htMcs[1]=255;
        he2.heRxMcs=he2.heTxMcs=0xfffa;
        he2.heRtsThres=512;
        he2.hePeDuration=2;
        he2.heBssColor=19;
        he2.heMac[0]=0x01;
        he2.hePhy[0]=0x22;
        assert(d.table.prepare(low) && d.table.bind(2,params,he2));
        assert(d.heBss && !d.vhtBss && d.bssHeSeen && d.bssColorEnabled && d.bssColorValue==19 &&
               d.bssHeTxMcs==0xfffa);
        assert(d.table.clear() && !d.heBss && !d.bssHeSeen);

        // Use asymmetric HE with local 2SS, peer RX 1SS / TX 2SS and BSS Color explicitly disabled (0x80).
        // UNI_BSS_INFO_HE_BASIC keeps local 2SS (0xfffa). STA_REC_HE / V2 carries peer RX 1SS (0xfffe).
        auto heAsym=he5;
        heAsym.peerRxNss=1;
        heAsym.vhtTxMcs=0xfffe;
        heAsym.heTxMcs=0xfffe;
        heAsym.heBssColor=0x80;
        assert(d.table.prepare(network) && d.table.bind(3,params,heAsym,2));
        assert(d.heBss && d.bssHeSeen && d.bssHeTxMcs==0xfffa && d.hePeerRxStreams==1 &&
               !d.bssColorEnabled && !d.bssColorValue);
        // Multiple ACs and direct traffic share pages. Reducing VO depth must leave BE and direct tokens alone.
        const Flow voice{9,{Interface::Station,0,6}},peer{11,{Interface::Direct,1,0}};
        for (unsigned i=0;i<64;++i) assert(d.tx.lanes.charge(voice,64)==i+1);
        for (unsigned i=0;i<16;++i) assert(d.tx.lanes.charge({9},16)==i+1 && d.tx.lanes.charge(peer,16)==i+1);
        assert(!d.tx.canAccept(voice,64) && !d.tx.canAccept({9},16) && !d.tx.canAccept(peer,16));
        for (unsigned i=64;i;--i) assert(d.tx.lanes.refund(voice)==i);
        for (unsigned i=16;i;--i) assert(d.tx.lanes.refund({9})==i && d.tx.lanes.refund(peer)==i);
        assert(d.table.clear() && !d.heBss && !d.bssHeSeen && d.bssHeTxMcs==0xffff);
    }
    {
        struct RejectGroup : Device {
            void command(Card &card,const uint8_t *p,unsigned n) override {
                if (n==108 && p[43]==7 && p[34]==3 && p[49]==19 && p[56]==13)
                    fault=Fault::Rejected;
                Air::command(card,p,n);
            }
        } d;
        uint8_t test[16]{1};
        assert(d.table.prepare(network) && !d.table.bind(1) && !d.pipe.healthy());
        assert(!d.multicast && !d.table.install(false,0,test) && !d.table.install(true,1,test));
        assert(!d.keys && !strcmp(d.radio.boot.result,"command-rejected"));
    }
    {
        Device d;
        assert(d.send(1)==Offer::Fault && d.table.prepare(network));
        d.hold = true;
        for (unsigned i=0; i<127; ++i) assert(d.send(i) == Offer::Queued);
        assert(d.send(127) == Offer::Busy && d.tx.trace.pending == 127 && !d.releases);
    }
    {
        Device d;
        // The device index stalls at the next slot with no firmware frames in flight. A transient full ring recovers. A persistent stall requires a rebuild.
        assert(d.table.prepare(network));
        uint8_t frame[30]={0xb0,0,0,0,2};
        auto send=[&](uint64_t now) {
            return d.tx.send({9,3,Kind::Auth},now,161,d.table.basic(),frame,sizeof frame);
        };
        auto &tail=d.f.card.bar[0xd430c];
        tail=1;
        assert(send(0)==Offer::Busy && d.tx.empty());
        tail=0;
        assert(send(1000)==Offer::Queued);
        d.poll();
        tail=2;
        assert(send(6000000)==Offer::Busy && send(10999999)==Offer::Busy && d.tx.empty());
        assert(send(11000000)==Offer::Fault && !d.tx.current(11000000));
        assert(!strcmp(d.radio.boot.result,"tx-ring-stalled"));
    }
    {
        Device d;
        assert(d.table.prepare(network));
        d.silent=true;
        for (unsigned i=0;i<3;++i) assert(d.send(i)==Offer::Queued);
        auto *p=d.f.card.radio.record(d.f.card,4,28);
        p[2]=3; p[3]=6<<3;
        p[11]=0x80; p[14]=2; p[17]=0x40; p[19]=0;
        p[23]=0x80; p[26]=1;
        d.poll();
        assert(d.tx.empty() && d.tx.trace.unpaired==3 && d.tx.trace.success==2 && d.tx.trace.failed==1 &&
               d.releases==3 && d.last.serial==1);
        d.completion(d.f.card,1,true);
        d.poll();
        assert(d.tx.trace.stale==1 && d.releases==3);
    }
    {
        Device d;
        assert(d.table.prepare(network));
        d.silent=true;
        assert(d.send(41)==Offer::Queued && d.send(42)==Offer::Queued);
        // Two completions are advertised, but the last word is only a PAIR and the second token is missing.
        auto *p=d.f.card.radio.record(d.f.card,4,16);
        p[2]=2; p[3]=6<<3; p[15]=0x80;
        bool empty;
        assert(!d.pipe.poll(empty) && !strcmp(d.radio.boot.result,"tx-free-count"));
        assert(!d.releases && d.tx.trace.pending==2 && !d.pipe.trace.returned);
    }
    {
        // Check the MT7922 initialization registers in Pipe::start, WTBL admission counter clearing with BUSY polling and timeout,
        // initial RTS=2347, explicit UNI_BSS_INFO_PS(0) in Table::bind and fixed-rate TXD7 SPE_IDX for one or two chains.
        struct CustomDevice : Listener, Air {
            Fixture f;
            Resident radio{f,f,rom::images()};
            Pipe pipe{radio,*this};
            WcidMap mappings;
            Table table{pipe,china,mappings};
            Transmitter tx{radio,china,mappings};
            bool rejectInitPs = false;
            void command(Card &d,const uint8_t *p,unsigned n) override {
                if (rejectInitPs && p[43]==7 && p[34]==2 && n==60 && shortWord(p+52)==21 && !multicast)
                    fault = Fault::Rejected;
                Air::command(d,p,n);
            }
            void frame(const Rx &,const uint8_t *) override { assert(false); }
            void scanDone(const WaMtkRx &) override { assert(false); }
            void txDone(TxFree r) override { Ticket out{}; assert(tx.release(r.token(),!r.status(),r.wcid,out)); }
            bool stopping() const override { return false; }
        };
        // 1) For two chains, check CTCR0, RSCR (preserve unrelated bits and clear old RCPI bits), all 20 WTBL clears with transient BUSY,
        //    initial RTS=2347, explicit UNI_BSS_INFO_PS(0) in bind() and cache consistency.
        {
            CustomDevice d;
            d.f.dataPages = rom::Rings::dataPages;
            d.f.card.peer = &d;
            d.f.card.bar[0x210f4] = 0x80000010u;
            d.f.card.bar[0x23408] = 0xc2001234u;
            d.f.card.wtblBusyEach = 3;
            assert(d.radio.start(Origin::Cold) && d.pipe.start(china));
            assert(d.f.card.bar[0x210f4] == 0x8006003fu);
            assert(d.f.card.bar[0x23408] == 0x03001234u);
            assert(d.f.card.wtblClearedMask == 0xfffffu);
            assert(!d.rtsCommands && !d.initPsCount);
            assert(d.table.prepare(network) && d.table.bind(1));
            assert(d.initPsCount == 1 && d.bssPsReset && !d.fwPm && !d.powerCommands);
            // bind() already woke the firmware. Disabling power save again hits the cache. Real toggles still issue commands.
            assert(d.table.setPowerSave(false).state == Setting::Applied && !d.powerCommands);
            assert(d.table.setPowerSave(true).state == Setting::Applied && d.powerCommands == 1 && d.fwPm == 2);
            assert(d.table.clear() && d.powerCommands == 2 && !d.fwPm);
            assert(d.table.prepare(network) && d.table.bind(2) && d.initPsCount == 2);
            // Two-chain fixed-rate frames use TXD7 SPE_IDX=24 (0xc000) and TXD6 SPE_ID_IDX=0. RA frames keep zero.
            const uint8_t authFrame[30]={0xb0,0,0,0,2};
            const uint8_t pmFrame[24]={0x48,0x11,0,0,2};
            const uint8_t dataFrame[40]={8,1,0,0,2};
            assert(d.tx.send({9,1,Kind::Auth},10,161,0x150,authFrame,sizeof authFrame)==Offer::Queued);
            assert((d.submitted[7]&0xf800u)==(24u<<11) && !(d.submitted[6]&0x400u));
            bool empty=false; assert(d.pipe.poll(empty));
            assert(d.tx.send({9,2,Kind::Power},11,161,0x150,pmFrame,sizeof pmFrame)==Offer::Queued);
            assert((d.submitted[7]&0xf800u)==(24u<<11) && !(d.submitted[6]&0x400u));
            assert(d.pipe.poll(empty));
            assert(d.tx.send({9,3,Kind::Network},12,161,0x150,dataFrame,sizeof dataFrame)==Offer::Queued);
            assert((d.submitted[7]&0xf800u)==0u && !(d.submitted[6]&0x400u));
            assert(d.pipe.poll(empty));
            assert(d.tx.send({9,4,Kind::Address},13,161,0x150,dataFrame,sizeof dataFrame)==Offer::Queued);
            assert((d.submitted[7]&0xf800u)==0u && !(d.submitted[6]&0x400u));
            assert(d.pipe.poll(empty));
#ifdef WA_AWDL
            uint8_t ann[48]={0xd0,0,0,0,255,255,255,255,255,255,2};
            const uint8_t local[6]={2};
            const uint8_t sig[]={127,0,23,242,8,16,3};
            memcpy(ann+24,sig,sizeof sig);
            assert(d.tx.announce({7,5,Kind::Announcement},14,161,local,ann,sizeof ann)==Offer::Queued);
            assert((d.submitted[7]&0xf800u)==(24u<<11) && !(d.submitted[6]&0x400u));
            assert(d.pipe.poll(empty));
            // With WA_AWDL, RX2 networkPrefix() can cross the old 32-slot boundary using a modulus of 128.
            for (unsigned i=0;i<40;++i) d.f.card.radio.record(d.f.card,2,64);
            assert(d.radio.queues().networkPrefix()==40);
            for (unsigned i=0;i<40;++i) {
                const uint8_t *rp=nullptr; unsigned rn=0;
                assert(d.radio.queues().raw(2,rp,rn) && rp && d.radio.queues().recycle(2));
            }
            assert(d.radio.queues().networkPrefix()==0);
#endif
            assert(d.table.clear() && d.radio.stop(d.pipe.healthy()) && d.f.released);
        }
        // 2) Single-chain hardware (streams == 1) must keep fixed-rate SPE_IDX at 0. Value 24 requires two chains.
        {
            CustomDevice d;
            d.f.dataPages = rom::Rings::dataPages;
            d.f.card.peer = &d;
            assert(d.radio.start(Origin::Cold) && d.pipe.start(china));
            d.radio.boot.streams = 1;
            d.f.card.radio.mode = RadioCard::Mode::OneStream;
            assert(d.table.prepare(network) && d.table.bind(1));
            const uint8_t authFrame[30]={0xb0,0,0,0,2};
            const uint8_t pmFrame[24]={0x48,0x01,0,0,2};
            assert(d.tx.send({9,1,Kind::Auth},10,161,0x150,authFrame,sizeof authFrame)==Offer::Queued);
            assert((d.submitted[7]&0xf800u)==0u && !(d.submitted[6]&0x400u));
            bool empty=false; assert(d.pipe.poll(empty));
            assert(d.tx.send({9,2,Kind::Power},11,161,0x150,pmFrame,sizeof pmFrame)==Offer::Queued);
            assert((d.submitted[7]&0xf800u)==0u && !(d.submitted[6]&0x400u));
            assert(d.pipe.poll(empty));
            assert(d.table.clear() && d.radio.stop(d.pipe.healthy()) && d.f.released);
        }
        // 3) If WTBL_UPDATE stays BUSY, Pipe::start must fail with "wtbl-clear".
        {
            CustomDevice d;
            d.f.dataPages = rom::Rings::dataPages;
            d.f.card.peer = &d;
            d.f.card.wtblBusyEach = UINT32_MAX;
            assert(d.radio.start(Origin::Cold) && !d.pipe.start(china) && !d.pipe.healthy());
            assert(!strcmp(d.radio.boot.result, "wtbl-clear"));
            assert(d.radio.stop(false) && d.f.released);
        }
        // 4) Binding fails if firmware rejects the initial UNI_BSS_INFO_PS(0) in bind().
        {
            CustomDevice d;
            d.f.dataPages = rom::Rings::dataPages;
            d.f.card.peer = &d;
            d.rejectInitPs = true;
            assert(d.radio.start(Origin::Cold) && d.pipe.start(china));
            assert(d.table.prepare(network) && !d.table.bind(1) && !d.pipe.healthy());
            assert(!strcmp(d.radio.boot.result, "command-rejected"));
            assert(d.radio.stop(false) && d.f.released);
        }
    }
    {
        Device d;
        d.f.rejectWrite = 0x21094;
        assert(!d.table.prepare(network) && !d.f.card.bar[0x20c80] && !d.pipe.healthy());
        assert(d.f.timingWindows==1 && !d.f.radioPaused);
    }
    puts("TX0, 8192-token wrap, out-of-order reclamation, queue backpressure, association and key commands passed");
}
