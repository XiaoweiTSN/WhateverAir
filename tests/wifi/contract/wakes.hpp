#pragma once
#include "network_task.hpp"
#include "platform/interrupt.hpp"

namespace {
// Pause inside a nested callback on another thread. Closing the gate blocks new calls and prevents early reuse of the old target.
inline void interruptLifetime() {
    struct Target {
        std::atomic<bool> inside{false},resume{false};
        std::atomic<unsigned> calls{0};
        static void run(void *p) {
            auto &self=*static_cast<Target *>(p);
            ++self.calls;
            self.inside=true;
            while (!self.resume) std::this_thread::yield();
        }
    } first,second;
    InterruptGate gate{};
    assert(!gate.raise() && gate.quiet() && !gate.open({}));
    assert(gate.open({&first,Target::run}) && !gate.open({&second,Target::run}));
    std::thread interrupt([&]{ assert(gate.raise()); });
    while (!first.inside) std::this_thread::yield();
    gate.close();
    assert(!gate.quiet() && !gate.raise() && !gate.open({&second,Target::run}));
    first.resume=true;
    interrupt.join();
    assert(gate.quiet() && !gate.raise() && first.calls==1);
    second.resume=true;
    assert(gate.open({&second,Target::run}) && gate.raise() && second.calls==1 && first.calls==1);
    gate.close();
    assert(gate.quiet() && !gate.raise());
}

// Count only system dequeues, simulated time, downstream delivery and device completions. Driver statistics supply actual results only.
template<class Backend> void queueTiming() {
    auto test=networkHost<Backend>(false,true);
    auto &s=*test;
    s.connect();
    s.tick(2);
    s.e.observe();
    const auto initial=s.owner.latency;
#ifdef WA_EVENT_PROBE
    assert(initial.size()==34 && initial[0]==1 && initial.back());
    const auto &q=s.owner.latency;
    const auto tx=s.access.outbound;
    s.stallRing();
    s.queuePacket(echo(s.localMac,false));
    s.tick();
    timer+=150000000;
    s.tick();
    assert(s.access.outbound==tx);
    s.freeRing();
    s.holdNext();
    s.tick();
    assert(s.access.outbound==tx+1);
    timer+=35000000;
    s.receipt(false);
    s.tick();
    s.duplicateReceipt(true);
    s.tick();
    s.e.observe();
    // Each group has eight words for the sample count, peak and six disjoint buckets.
    assert(q[1]==initial[1]+1 && q[2]>=150000 && q[7]==initial[7]+1);
    assert(q[9]==initial[9]);
    assert(q[17]==initial[17]+1 && q[18]>=35000 && q[22]==initial[22]+1);
    const auto mid=q;
    s.queuePacket(arp(s.localMac,false));
    timer+=8000000;
    s.tick(2);
    auto packet=data(wlan::ap,s.localMac,false,false);
    packet.insert(packet.end(),{0,1,2,3});
    const auto delivered=s.bsd.delivered;
    s.bsd.acceptDelayNs=1000000;
    s.injectFrame(packet);
    s.tick();
    assert(s.bsd.delivered==delivered+1);
    s.e.observe();
    assert(q[1]==mid[1] && q[9]==mid[9]+1 && q[13]==mid[13]+1);
    assert(q[25]==mid[25]+1 && q[26]>=1000 && q[28]==mid[28]+1);
    // A frame handed to the driver but never submitted successfully must yield no latency sample on shutdown.
    s.stallRing();
    s.queuePacket(echo(s.localMac,false));
    s.tick();
    timer+=520000000;
    s.sleep();
    assert(q[1]==mid[1] && q[17]==mid[17]+1);
#else
    assert(initial.empty());
    s.sleep();
#endif
}

template<class Backend> void eventService() {
    interruptLifetime();
    for (const auto events:{false,true}) {
        auto scenario=networkHost<Backend>(false,events);
        auto &s=*scenario;
        s.connect();
        s.tick(3);
        assert(task.deadline>timer);
        if (events) assert(task.deadline>=timer+8000000);
        else assert(task.deadline==timer+1000000);
        auto frame=data(wlan::ap,s.localMac,false,false);
        frame.insert(frame.end(),{0,1,2,3});
        auto &bsd=s.bsd;
        auto count=bsd.delivered;
        const auto timerWake=task.deadline;
        s.injectFrame(frame);
        assert(task.deadline==(events ? timer : timerWake));
        s.tick();
        assert(bsd.delivered==++count);
        if (events) {
            s.tick(2);
            // Enqueuing TX must also wake the device early. Uploads cannot depend on the timer when no downlink traffic arrives.
            const auto up=s.access.outbound;
            s.queuePacket(echo(s.localMac,false));
            assert(task.deadline==timer);
            s.tick();
            assert(s.access.outbound==up+1);
            s.tick(3);
            // Overwrite before observing. There is no second frame or external request to trigger another scheduling pass.
            beforeDelay=[&]{ s.injectFrame(frame); };
            s.tick();
            beforeDelay={};
            assert(task.deadline==timer && bsd.delivered==count);
            s.tick();
            assert(bsd.delivered==++count);
            s.tick(3);
            // Send a valid RX notification first. No frame is available on the first queue read.
            // Data arrives just before the second observation and produces no further edge.
            const auto stamp=timer;
            s.earlyHint();
            assert(task.deadline==timer);
            s.tick();
            assert(bsd.delivered==count && task.deadline>timer && task.deadline<=timer+1000000);
            s.suppressEdge(true);
            s.injectFrame(frame);
            s.suppressEdge(false);
            s.tick();
            assert(bsd.delivered==++count && timer-stamp<=1000000);
            s.tick(3);
            // If a notification yields no data, recheck once and return to idle.
            s.earlyHint();
            s.tick(2);
            assert(bsd.delivered==count && task.deadline>=timer+8000000);
            s.suppressEdge(true);
            const auto watchdog=task.deadline;
            s.injectFrame(frame);
            assert(watchdog>timer && task.deadline==watchdog);
            s.suppressEdge(false);
            s.tick();
            assert(bsd.delivered==++count);
            // Only the first of 63 frames raises an event. Continue in batches without waiting for another timer tick.
            const auto start=timer;
            for (unsigned i=0;i<63;++i) {
                frame[22]=uint8_t(i<<4);
                frame[23]=uint8_t(i>>4);
                s.injectBurst(frame,0);
            }
            s.tick();
            assert(bsd.delivered>count && bsd.delivered<count+63 && task.deadline==timer);
            for (unsigned i=0;i<4 && bsd.delivered!=count+63;++i) s.tick();
            assert(bsd.delivered==count+63 && timer==start);
        }
        s.sleep();
#ifdef WA_EVENT_PROBE
        const auto &w=s.owner.wake;
        assert(w.size()==16 && w[0]==1 && w[1] && w[2] && w[15]);
        if (events) {
            assert(w[3] && w[4] && w[5] && w[6]);
            assert(w[7]==w[9]+w[10]+w[11]+w[12]+w[13]);
        } else assert(!w[3] && !w[4] && !w[5]);
#else
        assert(s.owner.wake.empty());
#endif
        assert(!s.strayEdge() && !task.deadline);
        // The old target no longer exists on resume. After reconnect, the first frame must wake the new subscription.
        const auto boots=s.attempts;
        s.wake();
        s.connect();
        s.tick(3);
        const auto resumed=bsd.delivered;
        assert(s.attempts==boots+1 && task.deadline>timer);
        s.injectFrame(frame);
        assert((task.deadline==timer)==events);
        s.tick();
        assert(bsd.delivered==resumed+1);
        s.sleep();
        assert(!s.strayEdge() && !task.deadline);
    }
}
}
