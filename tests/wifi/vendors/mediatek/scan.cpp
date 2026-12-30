#include "peer.hpp"
#include "radio_probe.hpp"
namespace {
// Rebuild RXD from observed group mask, primary channel, frame length and conversion state. Use synthetic payloads.
// Require intact raw frames here. Both backends separately test protocol and system behavior.
void rawHeaderFallback() {
    constexpr unsigned at=24+16+8+8;
    uint8_t page[at+460+4]{};
    auto *p=page+at;
    page[3]=2<<3;
    page[5]=0x38;
    page[13]=161;
    for (unsigned length:{126u,153u,460u}) {
        const unsigned n=at+length;
        page[0]=uint8_t(n);
        page[1]=uint8_t(n>>8);
        p[4]=length==460 ? 0x33 : 2;
        for (uint8_t type:{0x08,0x88}) {
            p[0]=type;
            for (unsigned i=0;i<=4;++i) {
                page[11]=0;
                const auto original=wa_rx_frame(page,n+i);
                page[11]=2;
                const auto fallback=wa_rx_frame(page,n+i);
                if (i==4) { assert(!original.size && !fallback.size); continue; }
                assert(original.size==length && fallback.size==length && fallback.start==at);
                assert(fallback.channel==161 && !fallback.cipher && !fallback.hasPn && !fallback.split);
            }
            for (unsigned i=0;i<n;++i) assert(!wa_rx_frame(page,i).size);
            const auto reject=[&](unsigned byte,uint8_t mask) {
                const auto old=page[byte];
                page[byte]|=mask;
                assert(!wa_rx_frame(page,n).size);
                page[byte]=old;
            };
            reject(9,0x20); // Actually converted to Ethernet.
            reject(10,0x80);
            reject(11,1);
            reject(11,8);
            for (uint8_t bit:{2,4,8,16}) reject(7,bit);
            reject(16,1);
            reject(6,4);
            for (uint8_t bit:{1,2,4,64,128}) reject(at+1,bit);
            reject(at+22,1);
            if (type==0x88) reject(at+24,0x80);
            p[1]=8; // Use sequence window to deduplicate retries.
            assert(wa_rx_frame(page,n).size==length);
            p[1]=0;
        }
        for (uint8_t type:{0x80,0xd0,0xc8,0x84}) {
            p[0]=type;
            assert(!wa_rx_frame(page,n).size);
        }
    }
    p[0]=0x84;
    page[1]=0;
    page[0]=at+20;
    assert(!wa_rx_frame(page,at+20).size);
    p[0]=0x88;
    for (unsigned size:{24u,25u,26u}) {
        page[0]=uint8_t(at+size);
        assert(!wa_rx_frame(page,at+size).size);
    }
}

void descriptors() {
    rawHeaderFallback();
#if defined(WA_AWDL) && defined(WA_EVENT_PROBE)
    {
        // Classify only from a locatable 802.11 header in RXD. Exclude truncated pages, Ethernet conversions,
        // other BSSs and infrastructure data from direct candidates.
        uint8_t page[240]{};
        constexpr unsigned at=24+16+16+8+80+6;
        constexpr unsigned size=at+88;
        page[0]=size;
        page[3]=2<<3;
        page[5]=0xf8;
        page[9]=0xc0;
        page[13]=149;
        page[at]=0x88;
        const uint8_t address[]={0,0x25,0,0xff,0x94,0x73};
        memcpy(page+at+16,address,6);
        DirectRxProbe probe{};
        for (unsigned i=0;i<size;++i) probe.page(page,i,0);
        probe.page(page,size,at+70);
        page[at+1]=2;
        probe.page(page,size,at);
        page[at+1]=0;
        page[at+16]=2;
        probe.page(page,size,at);
        assert(!probe.candidates && probe.noDs==1);
        page[at+16]=0;
        page[9]|=0x20;
        probe.page(page,size,0);
        assert(!probe.candidates && probe.translated==1);
        page[9]=0xc0;
        auto rx=wa_rx_frame(page,size);
        assert(rx.size==88 && rx.start==at);
        probe.page(page,size,rx.start);
        assert(probe.candidates==1 && probe.unicast==1 && !probe.malformed && probe.qos==1);
        page[7]=4;
        page[16]=1;
        page[at+1]=0x40;
        page[at+4]=0x33;
        assert(!wa_rx_frame(page,size).size);
        probe.page(page,size,0);
        assert(probe.candidates==2 && probe.group==1 && probe.malformed==1 && probe.protectedCount==1);
        assert(probe.lastChannel==149 && probe.lastError==4 && probe.lastFlags==0x40 && probe.split==1);
        assert(!probe.rawHintOk && !probe.rawHintRejected);
        page[11]=2;
        probe.page(page,size,wa_rx_frame(page,size).start);
        assert(!probe.rawHintOk && probe.rawHintRejected==1 && probe.lastError==0x20004);
        page[7]=page[16]=page[at+1]=0;
        probe.page(page,size,wa_rx_frame(page,size).start);
        assert(probe.rawHintOk==1 && probe.rawHintRejected==1 && probe.malformed==2);
        page[9]|=0x20;
        probe.page(page,size,wa_rx_frame(page,size).start);
        assert(probe.translated==2 && probe.rawHintOk==1 && probe.rawHintRejected==1);
    }
#endif
#ifdef WA_BA_PROBE
    {
        // Recognize BA responses even on rejected raw RXD. Never parse truncated tails or ciphertext as payload.
        uint8_t page[207]{};
        constexpr unsigned at=24+16+16+8+80+6;
        constexpr unsigned size=at+33;
        page[0]=size;
        page[3]=2<<3;
        page[5]=0xf8;
        page[9]=0xc0;
        page[13]=1;
        page[at]=0xd0;
        page[at+24]=3;
        page[at+25]=1;
        BaRxProbe trace{};
        for (unsigned i=0;i<size;++i) trace.page(page,i,0);
        assert(!trace.actions);
        auto rx=wa_rx_frame(page,size);
        assert(rx.size==33);
        trace.page(page,size,rx.start);
        assert(trace.responses==1 && trace.actions==1 && !trace.malformed && trace.lastSize==33);
        page[7]=4;
        assert(!wa_rx_frame(page,size).size);
        trace.page(page,size,0);
        assert(trace.responses==2 && trace.malformed==1 && trace.lastChannel==1 && trace.lastError);
        page[at+1]=0x40;
        trace.page(page,size,0);
        assert(trace.actions==3 && trace.responses==2 && trace.protectedCount==1);
        page[at+1]=0x80;
        page[at+28]=3;
        page[at+29]=2;
        trace.page(page,size,0);
        assert(trace.deletes==1 && trace.responses==2);
        page[0]=at+24;
        trace.page(page,size,0);
        assert(trace.responses==2 && trace.deletes==1);
    }
#endif
    // Exercise all valid group combinations, header offsets and tail alignments. Beacons can omit RX groups.
    uint8_t raw[256]{};
    for (unsigned groups=0;groups<32;++groups) for (unsigned pad=0;pad<4;++pad) {
        memset(raw,0,sizeof raw);
        raw[3]=2<<3;
        raw[5]=groups<<3;
        raw[9]=pad<<6;
        raw[13]=161;
        unsigned offset=24;
        if (groups&8) offset+=16;
        if (groups&1) {
            for (unsigned i=0;i<6;++i) raw[offset+i]=uint8_t(10+i);
            offset+=16;
        }
        if (groups&2) offset+=8;
        if (groups&4) {
            raw[offset]=7;
            raw[offset+3]=2;
            raw[offset+4]=110;
            raw[offset+5]=118;
            offset+=8;
            if (groups&16) {
                raw[offset+24]=128;
                raw[offset+25]=114;
                offset+=72;
            }
        }
        offset+=pad*2;
        raw[offset]=0x80;
        raw[0]=uint8_t(offset+36);
        const unsigned n=raw[0];
        for (unsigned i=0;i<n;++i) assert(!wa_rx_frame(raw,i).size);
        for (unsigned i=0;i<=4;++i) {
            raw[6]=0x60; // Plaintext with Group 1 or a residual key index still supplies no decrypted PN.
            raw[7]=0;
            const auto rx=wa_rx_frame(raw,n+i);
            if (i>3 || (groups&20)==16) { assert(!rx.size); continue; }
            assert(rx.size==36 && rx.start==offset && rx.channel==161);
            assert(!rx.hasPn && !rx.pn && !rx.key);
            assert(rx.aggregation==(groups&2 ? 2 : 0) && rx.isHt20()==bool(groups&4));
            raw[11]|=0x40; // NON_AMPDU alone cannot identify aggregation without Group 2.
            assert(wa_rx_frame(raw,n+i).aggregation==bool(groups&2));
            raw[11]&=~0x40;
            assert(rx.signal==(groups&16 ? -46 : (groups&4 ? -51 : 0)));
            raw[6]=uint8_t(MT_CIPHER_AES_CCMP | (2u<<5));
            raw[7]=0x80;
            const auto enc=wa_rx_frame(raw,n+i);
            assert(enc.size==36 && enc.start==offset && enc.key==2 && enc.hasPn==bool(groups&1));
            if (groups&1) assert(enc.pn==0x0f0e0d0c0b0aULL);
        }
    }
    {
        // The same rate code can represent OFDM or wide or multistream HT.
        uint8_t packet[56]={56,0,0,16,0,32};
        packet[13]=1;
        packet[32]=0x88;
        for (unsigned mode=0;mode<16;++mode) for (unsigned bw=0;bw<8;++bw)
            for (unsigned code:{0u,7u,8u,31u,127u}) {
                packet[24]=uint8_t(code);
                packet[25]=uint8_t(bw<<4);
                packet[27]=uint8_t(mode);
                auto rx=wa_rx_frame(packet,sizeof packet);
                assert(rx.size==24 && !rx.aggregation);
                assert(rx.isHt20()==((mode==2 || mode==3) && !bw && code<8));
                if (mode==4 && bw<=3 && code<=11) {
                    assert(rx.phyMode()==PhyMode::Vht && rx.widthMHz()==uint8_t(20u<<bw) && rx.rxStreams()==1);
                }
            }
        // VHT80 2SS (NSTS=1, STBC=0), STBC (NSTS=1, STBC=1 -> NSS=1) and HT40 2SS (MCS 15).
        packet[24]=uint8_t(9u | (1u<<7)); // rate=9, NSTS bit 0=1 -> NSTS=2
        packet[25]=2u<<4; // 80 MHz
        packet[26]=0;     // STBC=0
        packet[27]=4;     // VHT
        auto vht2=wa_rx_frame(packet,sizeof packet);
        assert(vht2.phyMode()==PhyMode::Vht && vht2.widthMHz()==80 && vht2.rxStreams()==2 && !vht2.isHt20());
        packet[26]=1u<<6; // STBC=1 -> data NSS = NSTS >> 1 = 1
        auto vhtStbc=wa_rx_frame(packet,sizeof packet);
        assert(vhtStbc.phyMode()==PhyMode::Vht && vhtStbc.widthMHz()==80 && vhtStbc.rxStreams()==1);
        packet[24]=15;    // HT MCS 15 -> 2SS
        packet[25]=1u<<4; // 40 MHz
        packet[26]=0;
        packet[27]=2;     // HT
        auto ht40=wa_rx_frame(packet,sizeof packet);
        assert(ht40.phyMode()==PhyMode::Ht && ht40.widthMHz()==40 && ht40.rxStreams()==2 && !ht40.isHt20());
    }
    {
        uint8_t bar[44]={44,0,0,16};
        bar[13]=161;
        bar[24]=0x84;
        for (unsigned i=0;i<sizeof bar;++i) assert(!wa_rx_frame(bar,i).size);
        assert(wa_rx_frame(bar,sizeof bar).size==20);
        bar[24]=0x80;
        assert(!wa_rx_frame(bar,sizeof bar).size);
        bar[24]=0x84;
        bar[6]=4;
        assert(!wa_rx_frame(bar,sizeof bar).size);
        // Skip Group 1 attached to plaintext BAR by MT7922 without setting hasPn.
        uint8_t barG1[60]={60,0,0,16,0,0x08,0x60};
        barG1[13]=161;
        memset(barG1+24,0x5a,16);
        barG1[40]=0x84;
        const auto rx=wa_rx_frame(barG1,sizeof barG1);
        assert(rx.size==20 && rx.start==40 && !rx.cipher && !rx.hasPn && !rx.pn && !rx.key);
        // Reject BAR marked decrypted without CM/CLM. Accept plaintext BAR with SEC_MODE+CM/CLM after PTK install.
        barG1[6]=MT_CIPHER_AES_CCMP;
        assert(!wa_rx_frame(barG1,sizeof barG1).size);
        for (unsigned miss=1;miss<4;++miss) {
            barG1[6]=uint8_t(MT_CIPHER_AES_CCMP | (2u<<5) | ((miss&1)<<7));
            barG1[7]=uint8_t(miss>>1);
            barG1[41]=0;
            const auto plainBar=wa_rx_frame(barG1,sizeof barG1);
            assert(plainBar.size==20 && plainBar.start==40 && !plainBar.cipher &&
                   !plainBar.hasPn && !plainBar.pn && !plainBar.key && !plainBar.rawGroup);
            barG1[41]=0x40;
            assert(!wa_rx_frame(barG1,sizeof barG1).size);
        }
    }
    // MT7922 code 181 starts at 6 GHz channel 1 rather than 5 GHz channel 181.
    uint8_t sample[48]={48,0,0,16};
    sample[24]=0x80;
    for (unsigned code=0;code<=255;++code) {
        sample[13]=uint8_t(code);
        const auto rx=wa_rx_frame(sample,sizeof sample);
        if (!code || code>239) { assert(!rx.size); continue; }
        const unsigned primary=code>180 ? (code-181)*4+1 : code;
        assert(rx.size==24 && rx.channel==primary);
        assert(rx.band==(code>180 ? 6 : code>14 ? 5 : 2));
    }
    uint8_t plain[48]={48,0,0,16};
    plain[13]=1;
    plain[24]=0x80;
    for (unsigned miss=0;miss<4;++miss) {
        plain[6]=uint8_t((miss&1)<<7);
        plain[7]=uint8_t(miss>>1);
        plain[25]=0;
        assert(wa_rx_frame(plain,sizeof plain).size==24);
        plain[25]=0x40;
        assert(!wa_rx_frame(plain,sizeof plain).size);
        plain[6]|=MT_CIPHER_AES_CCMP;
        assert(bool(wa_rx_frame(plain,sizeof plain).size)==!miss);
    }
    {
        // Reproduce MT7922 plaintext AP ADDBA/Deauth with PTK installed, Group 1+2+3, SEC_MODE=4 and CM/CLM.
        uint8_t action[24+16+8+8+33]{};
        action[0]=sizeof action;
        action[3]=2<<3;
        action[4]=1;
        action[5]=0x38;
        action[13]=36;
        memset(action+24,0x5a,16);
        action[24+16+8+4]=128;
        for (uint8_t type:{uint8_t(0xd0),uint8_t(0xc0)}) {
            action[56]=type;
            for (unsigned miss=1;miss<4;++miss) {
                action[6]=uint8_t(MT_CIPHER_AES_CCMP | (2u<<5) | ((miss&1)<<7));
                action[7]=uint8_t(miss>>1);
                action[57]=0;
                const auto rx=wa_rx_frame(action,sizeof action);
                assert(rx.size==33 && rx.start==56 && rx.channel==36 && !rx.cipher &&
                       !rx.key && !rx.hasPn && !rx.pn && !rx.rawGroup);
                // Protected frames without hardware decryption (CM/CLM) cannot pass as plaintext.
                action[57]=0x40;
                assert(!wa_rx_frame(action,sizeof action).size);
            }
            // For Protected without CM/CLM, preserve hardware cipher, key and PN.
            action[6]=uint8_t(MT_CIPHER_AES_CCMP | (2u<<5));
            action[7]=0x80;
            action[57]=0x40;
            const auto dec=wa_rx_frame(action,sizeof action);
            assert(dec.size==33 && dec.start==56 && dec.cipher==MT_CIPHER_AES_CCMP &&
                   dec.key==2 && dec.hasPn && dec.pn==0x5a5a5a5a5a5aULL && !dec.rawGroup);
        }
    }
    // Give security mode and key index independent bit fields. Do not mix enumeration values.
    plain[7]=0x80;
    for (unsigned mode=1;mode<32;++mode) for (unsigned key=0;key<4;++key) {
        plain[6]=uint8_t(mode | (key<<5));
        const auto rx=wa_rx_frame(plain,sizeof plain);
        assert(rx.size==24 && rx.key==key && rx.cipher==mode);
        assert(rx.ccmp128()==(mode==MT_CIPHER_AES_CCMP));
    }
    plain[6]=plain[25]=0;
    for (auto error:{2,4,8,16}) {
        plain[7]=error;
        assert(!wa_rx_frame(plain,sizeof plain).size);
    }
}

struct Driver : Listener {
    Fixture f;
    struct TimedPeer : Peer {
        // Schedule replies from device-observed commands without reading scan or probe phases.
        uint64_t *clock=nullptr;
        void payload(Card &,unsigned cmd,const uint8_t *,unsigned) override {
            if (!clock) return;
            if (cmd==256+0x4e) *clock+=370;
            if (cmd==256+8) *clock+=1330;
        }
    } ap;
    Resident radio{f,f,rom::images()};
    Pipe pipe{radio,*this};
    ScanRun scanner{pipe,china};
    unsigned beacons = 0, rejected = 0;
    Driver() {
        f.dataPages = rom::Rings::dataPages;
        f.card.peer = &ap;
        assert(radio.start(Origin::Cold));
    }
    void frame(const Rx &rx,const uint8_t *bytes) override {
        assert(rx.signal == -49 && rx.size == 44 && bytes[0] == 0x80);
        if (scanner.accepts(rx.channel)) ++beacons;
        else ++rejected;
    }
    void scanDone(const WaMtkRx &msg) override { scanner.event(msg); }
    void txDone(TxFree) override { assert(false); }
    bool stopping() const override { return false; }
    void step(uint64_t n) {
        bool empty;
        assert(pipe.poll(empty) && empty && scanner.tick(n));
    }
    ~Driver() { assert(radio.stop(pipe.healthy()) && f.released); }
};

// Infer coverage from commands. Check completion count per submission independently of total selected channels.
void pairedScans() {
    Driver d;
    assert(d.pipe.start(china));
    d.ap.autoDone=false;
    ScanPlan p{};
    p.method=ScanMethod::Active;
    p.channels[1]=p.channels[6]=p.channels[11]=2;
    p.channels[52]=p.channels[56]=1;
    uint64_t now=0,id=0;
    auto submit=[&](unsigned cursor,uint8_t first,uint8_t second=0) {
        assert(d.scanner.start(p,++id,now,161,false,true,cursor,400000));
        assert(d.ap.firstChannel==first && d.ap.secondChannel==second &&
               d.ap.scanCount==(second ? 2 : 1));
        for (uint8_t ch:{0,1,6,11,36,52,56,161})
            assert(d.scanner.accepts(ch)==(ch==first || (second && ch==second)));
    };
    auto finish=[&](Finish result,unsigned cursor,unsigned count) {
        Peer::done(d.f.card,d.ap.lastScan,count);
        d.step(now+=1);
        d.step(now+=10000);
        assert(d.ap.lastChannel==161 && !d.scanner.running() &&
               d.scanner.result()==result && d.scanner.continuation()==cursor);
    };
    submit(0,1);
    finish(Finish::Complete,1,1);
    submit(1,6,11);
    d.f.card.radio.beacon(d.f.card,2,11);
    d.f.card.radio.beacon(d.f.card,2,1);
    finish(Finish::Complete,3,2);
    assert(d.beacons==3 && d.rejected==1);
    submit(3,52,56);
    finish(Finish::Complete,0,2);
    submit(1,6,11);
    assert(d.scanner.cancel(id) && !d.scanner.accepts(6) && !d.scanner.accepts(11));
    finish(Finish::Cancelled,0,2);
    submit(1,6,11);
    finish(Finish::Failed,0,1);
    submit(1,6);
    finish(Finish::Complete,2,1);
    d.scanner.associated();
    p.bssid[0]=2;
    submit(1,6);
    finish(Finish::Complete,2,1);
    p.bssid[0]=0;
    p.count=p.wildcard=p.targets[0][0]=1;
    p.targets[0][1]='x';
    submit(1,6);
    finish(Finish::Complete,2,1);
    p.count=0;
    p.channels[11]=0;
    p.channels[36]=2;
    submit(1,6);
    finish(Finish::Complete,2,1);
    uint8_t cmd[1186];
    Segment part{};
    auto encode=[&](uint8_t a,uint8_t b) {
        return scanBody(china,p,0,42,cmd,sizeof cmd,part,a,b);
    };
    assert(!encode(0,6) && !encode(6,6) && !encode(6,1) && !encode(6,36) &&
           !encode(6,52) && !encode(6,255) && !encode(1,11));
    p.channels[0]=2;
    assert(!encode(1,6));
    puts("Verified two-channel commands, RX filtering on both paths, cancellation, short scan fallback, directed requests and band isolation");
}
}

int main() {
    descriptors();
    pairedScans();
#ifdef WA_RADIO_PROBE
    observationTests();
    {
        // Deadline during drain. Cancellation cannot erase a short scan already reported by firmware.
        static uint64_t us=1000000;
        QueueProbe clock;
        clock.clockUs=[] { return us; };
        RadioProbe probe(clock);
        Driver x;
        x.pipe.probe=&probe;
        x.f.timingClock=&us;
        assert(x.pipe.start(china));
        x.ap.clock=&us;
        probe.bind(1,161);
        x.ap.autoDone=false;
        ScanPlan plan{};
        plan.channels[1]=1;
        plan.method=ScanMethod::Active;
        assert(x.scanner.start(plan,33,us,161,false,true));
        Peer::done(x.f.card,x.ap.lastScan^1,1);
        x.step(us+=200000);
        RadioTrace t;
        probe.snapshot(t);
        assert(t.first.flags==1 && !t.first.fw.size);
        Peer::done(x.f.card,x.ap.lastScan,0);
        x.step(us+=195000);
        assert(x.scanner.result()==Finish::Failed);
        ++clock.scan.expired;
        us+=6000;
        assert(x.scanner.cancel(33));
        x.step(us+=5000);
        probe.snapshot(t);
        assert(t.expired.flags==271 && t.expired.terminalUs==401000 &&
               t.expired.eventUs==395000 && t.expired.fw.size==476 && !t.expired.fw.completed &&
               x.scanner.result()==Finish::Failed && !x.scanner.running());
        assert(t.expired.checked && !t.expired.eventRank && t.expired.stale==1);
        const auto &bin=t.bins[t.tick%40];
        assert(t.version==5 && t.expired.pathUs==370 && t.expired.switchUs==1330);
        assert(bin.pathMaxUs==370 && bin.switchMaxUs==1330);
        assert(t.expired.holdUs==1 && bin.holdMaxUs==1);
    }
    // Vary only whether RX4 gets the matching completion before or after cancellation. Cancellation consumes no descriptor.
    for (bool queued:{true,false}) {
        static uint64_t us;
        us=4000000;
        QueueProbe clock;
        clock.clockUs=[] { return us; };
        RadioProbe probe(clock);
        Driver x;
        x.pipe.probe=&probe;
        assert(x.pipe.start(china));
        probe.bind(1,161);
        x.ap.autoDone=false;
        ScanPlan plan{};
        plan.channels[1]=1;
        plan.method=ScanMethod::Active;
        assert(x.scanner.start(plan,40,us,161,false,true));
        const auto token=x.ap.lastScan;
        us+=370000;
        probe.poll();
        x.step(us);
        // Move the next RX4 entry to slot 63 so the target completion wraps to 0.
        for (unsigned i=x.f.card.bar[0xd454c];i<63;++i) {
            x.f.card.radio.event(x.f.card,4,1,0,8);
            x.step(us);
        }
        assert(x.f.card.bar[0xd454c]==63);
        // Other queue progress and stale tokens cannot imply completion. Missing the first slice still requires full return.
        x.f.card.radio.beacon(x.f.card,2,1);
        Peer::done(x.f.card,token^1,1);
        if (queued) Peer::done(x.f.card,token,1);
        us+=31000;
        ++clock.scan.expired;
        assert(x.scanner.cancel(40));
        if (!queued) Peer::done(x.f.card,token,1);
        assert(x.scanner.cancel(40));
        RadioTrace t;
        probe.snapshot(t);
        assert(t.expired.checked && t.expired.checkedUs==401000 && !t.expired.eventUs &&
               t.expired.cancelPrevPollUs==370000 && t.expired.ready4==1u+queued &&
               t.expired.ready2==1 && !t.expired.ready0 && !t.expired.eventRank);
        x.step(us+=22000);
        x.f.card.radio.beacon(x.f.card,2,1);
        assert(x.scanner.tick(us+=10000));
        assert(x.scanner.running());
        x.step(us+=1000);
        probe.snapshot(t);
        const auto &e=t.expired;
        assert(e.eventLane==4 && e.eventRank==2 && (e.eventRank<=e.ready4)==queued);
        assert(e.drainWaits==1 && e.drainLane==2 && (e.drainReason&1));
        assert(e.stale==1 && e.homeUs==434000 && x.scanner.stale==1 &&
               x.scanner.result()==Finish::Cancelled && !x.scanner.running());
        puts(queued ? "Completion already queued at cancellation. An old token did not replace the target" : "Completion arrived after cancellation and was correctly classified as late");
    }
#endif
    {
        // Without per-channel firmware dwell, submit only one channel and one SSID batch per slice.
        Driver x;
        assert(x.pipe.start(china));
        ScanPlan plan{};
        plan.channels[1]=plan.channels[161]=2;
        plan.channels[6]=1;
        plan.method=ScanMethod::Active;
        plan.wildcard=1;
        plan.count=5;
        for (unsigned i=0;i<5;++i) { plan.targets[i][0]=1; plan.targets[i][1]='A'+i; }
        unsigned id=0,cursor=0;
        uint64_t now=0;
        const unsigned channels[]={1,161,1,161,1,161,6}, names[]={0,0,4,4,1,1,0};
        for (unsigned i=0;i<7;++i) {
            assert(x.scanner.start(plan,++id,now,161,false,true,cursor));
            assert(x.ap.scanCount==1 && x.ap.firstChannel==channels[i] && x.ap.names==names[i]);
            assert(x.scanner.accepts(channels[i]) && !x.scanner.accepts(channels[i]==1 ? 161 : 1));
            x.step(now+=1);
            x.step(now+=10000);
            assert(!x.scanner.running() && x.scanner.result()==Finish::Complete);
            cursor=x.scanner.continuation();
            assert(bool(cursor)==(i<6) && x.ap.switches==i+1 && x.ap.lastChannel==161);
            assert(x.f.timingWindows==i+1 && !x.f.radioPaused);
        }
        assert(!x.scanner.start(plan,++id,now,161,false,true,7));
    }
    // Optional replies require matching sequence, type and full status. Check legacy EXT command ID only when echoed.
    for (bool power:{false,true}) {
        const uint8_t rts[12]={1,0,0,0,32,0,0,0,2},ps[12]={0,0,0,0,21,0,8,0,2};
        const auto &req=power ? ps : rts;
        for (auto f:{Peer::Fault::Mismatch,Peer::Fault::Silence,Peer::Fault::Short,Peer::Fault::Empty,
                     Peer::Fault::WrongSequence,Peer::Fault::Crash}) {
            Driver broken;
            broken.ap.fault=f;
            assert(broken.pipe.linkSetting(power,req).state==Setting::Fault);
            assert(!broken.pipe.healthy());
        }
        Driver x;
        x.ap.fault=Peer::Fault::Rejected;
        x.ap.rejection=power ? 0xffffff00u : 0x80430000u;
        const auto rejected=x.pipe.linkSetting(power,req);
        assert(rejected.state==Setting::Refused && rejected.hasStatus && rejected.status==x.ap.rejection);
        assert(x.pipe.healthy() && x.pipe.trace.lastStatus==x.ap.rejection);
        x.ap.fault=Peer::Fault::None;
        const auto ok=x.pipe.linkSetting(power,req);
        assert(ok.state==Setting::Applied && ok.hasStatus && !ok.status && !x.pipe.trace.lastStatus);
        if (!power) {
            x.ap.omitExtId=true;
            x.ap.fault=Peer::Fault::Rejected;
            const auto legacy=x.pipe.linkSetting(false,req);
            assert(legacy.state==Setting::Refused && legacy.hasStatus && legacy.status==x.ap.rejection);
            assert(x.pipe.healthy());
        }
        // After optional commands, ordinary MAC control or RLM failure under UNI 2 must abort.
        x.ap.omitExtId=false;
        x.ap.fault=Peer::Fault::Rejected;
        const uint8_t rlm[20]={0,0,0,0,2,0,16,0,161,161,0,0,2,3,1,0,0,1};
        assert(!(power ? x.pipe.uni(2,rlm,sizeof rlm) : x.pipe.mac(true)));
        assert(!x.pipe.healthy() && x.pipe.trace.lastStatus==x.ap.rejection);
    }
    for (auto f : {Peer::Fault::Rejected, Peer::Fault::Mismatch, Peer::Fault::Silence,
                   Peer::Fault::Short, Peer::Fault::WrongSequence, Peer::Fault::Crash}) {
        Driver d;
        d.ap.fault = f;
        assert(!d.pipe.start(china) && !d.pipe.healthy());
        assert(!d.pipe.mac(true));
    }
    Driver d;
    d.ap.duplicate = true;
    assert(d.pipe.start(china) && d.ap.power == powerCount(china));
    ScanPlan p{};
    p.method = ScanMethod::Active;
    assert(p.select(china));
    uint64_t now = 0;
    for (unsigned i=1; i<=512; ++i) {
        assert(d.scanner.start(p,i,now,161));
        assert(d.scanner.running() && d.scanner.homeChannel()==161);
        d.f.card.bar[0x21400] |= 0xa0; // Firmware disables multicast off home.
        const bool cancel = i%2;
        if (cancel) assert(d.scanner.cancel(i));
        Peer::done(d.f.card,(d.ap.lastScan+127)&127,4);
        for (unsigned j=0; j<(cancel?1u:2u); ++j) {
            d.step(now+=1000);
            d.step(now+=11000);
        }
        assert(!(d.f.card.bar[0x21400]&0xa0) && d.ap.paths==i+1 && d.ap.switches==i);
        assert(d.f.timingWindows==i && !d.f.radioPaused);
        assert(d.scanner.result() == (cancel ? Finish::Cancelled : Finish::Complete));
        assert(!d.scanner.running() && d.ap.lastChannel == 161 && d.scanner.homeChannel()==161);
        assert(!d.scanner.cancel(i));
    }
    assert(d.beacons == 512 && d.rejected == 256 && d.scanner.stale == 512);
    assert(d.scanner.drains == 768 && d.scanner.returns == 512 && d.ap.switches == 512);
    assert(d.f.card.resets == 1 && d.f.masterAttempts == 1 && d.pipe.trace.duplicate > 512);
    d.ap.autoDone = false;
    assert(d.scanner.start(p,513,now,161));
    Peer::done(d.f.card,d.ap.lastScan,1);
    d.step(now+=1000);
    assert(d.scanner.result()==Finish::Failed && d.scanner.cancel(513));
    assert(d.scanner.running() && d.scanner.homeChannel()==161);
    d.step(now+=11000);
    assert(!d.scanner.running() && d.scanner.homeChannel()==161);
    assert(d.scanner.start(p,514,now,161));
    d.step(now+=1000);
    assert(!d.scanner.tick(now + 8500000));
    assert(d.scanner.result()==Finish::TimedOut);
    assert(d.scanner.running() && d.scanner.homeChannel()==161);
    puts("One boot completed 512 dual-band scan and cancellation rounds in 768 batches with 6 sequence wraps. Stale events never released new requests");
}
