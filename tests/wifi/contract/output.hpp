#pragma once

// 25G332 IONetworkingFamily if_start, drainOutputQueue and signalOutputThread.
// The system uses only enqueue, callback results and wake bits. Advancing device time alone triggers no retry.
struct IONetworkInterface {
    std::mutex mutex;
    std::condition_variable idle;
    std::deque<Frame> pending;
    std::function<IOReturn()> outputStart;
    std::function<void()> beforePark, afterDequeue;
    bool configured=false, frozen=false, running=false, purge=false;
    bool scheduled=false, servicing=false, failStart=false, failStop=false;
    bool suppressSignal=false, throttle=false;
    enum { Clear, Waiting, Signalled } wake=Clear;
    unsigned pulled=0,freed=0,discarded=0,stalls=0,signals=0,early=0,batches=0;

    IOReturn configureOutputPullModel(unsigned,unsigned options,unsigned size,unsigned model,unsigned delay) {
        assert(!options && !size && !model && !delay);
        if (frozen) return kIOReturnError;
        configured=true;
        return kIOReturnSuccess;
    }
    void freeze() {
        assert(configured && outputStart);
        frozen=true;
    }
    void flushOutputQueue() {
        std::lock_guard guard(mutex);
        assert(frozen && !servicing);
        discarded+=unsigned(pending.size());
        pending.clear();
        if (!running) purge=true;
    }
    IOReturn startOutputThread() {
        std::lock_guard guard(mutex);
        assert(frozen);
        if (failStart) return kIOReturnError;
        if (purge) assert(pending.empty());
        purge=false;
        running=scheduled=true;
        return kIOReturnSuccess;
    }
    IOReturn stopOutputThread() {
        std::unique_lock guard(mutex);
        if (failStop) return kIOReturnError;
        running=false;
        idle.notify_all();
        idle.wait(guard,[&] { return !servicing; });
        return kIOReturnSuccess;
    }
    void submit(const Frame &m) {
        std::lock_guard guard(mutex);
        assert(frozen && !m.next && !m.freed);
        if (purge) { ++discarded; return; }
        pending.push_back(m);
        scheduled=true;
    }
    IOReturn dequeueOutputPackets(unsigned limit,mbuf_t *head) {
        std::unique_lock guard(mutex);
        assert(servicing && limit && head);
        *head=nullptr;
        if (pending.empty() || throttle) return kIOReturnNoFrames;
        auto **tail=head;
        while (limit-- && !pending.empty()) {
            *tail=new Frame(pending.front());
            (*tail)->freed=&freed;
            tail=&(*tail)->next;
            pending.pop_front();
            ++pulled;
        }
        ++batches;
        guard.unlock();
        if (afterDequeue) afterDequeue();
        return kIOReturnSuccess;
    }
    void signalOutputThread() {
        std::lock_guard guard(mutex);
        ++signals;
        if (suppressSignal) return;
        if (wake==Waiting) scheduled=true;
        wake=Signalled;
    }
    void service() {
        std::unique_lock guard(mutex);
        if (!running || !scheduled || servicing) return;
        scheduled=false;
        servicing=true;
        while (running && !pending.empty()) {
            wake=Clear;
            const auto before=pulled;
            guard.unlock();
            const auto result=outputStart();
            if (result==kIOReturnNoResources && beforePark) beforePark();
            guard.lock();
            if (!result) { assert(pulled>before); continue; }
            assert(pulled==before);
            if (result==kIOReturnNoResources) {
                ++stalls;
                if (wake!=Clear) { ++early; continue; }
                wake=Waiting;
            }
            break;
        }
        servicing=false;
        idle.notify_all();
    }
};
