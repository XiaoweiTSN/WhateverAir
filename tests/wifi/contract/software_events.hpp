#pragma once
#include "access_point.hpp"
#include <deque>

namespace {
// Control only event timing. Return each submission token once and retain stale or duplicate completions for injection.
template<unsigned DataLimit,unsigned DataMax=DataLimit>
class SoftwareEvents {
    static_assert(DataLimit>0 && DataMax>=DataLimit);
    struct Flight { uint64_t token, since; Ticket ticket; };
    struct Report { uint64_t token; TxResult result; };
    std::deque<Flight> pending;
    std::deque<Report> reports;
    std::deque<uint64_t> ordinary,directHeld;
    uint64_t serial=0, delayed=0;
    unsigned used=0;
    bool delayNext=false, holding=false, holdingDirect=false, deferred=false;
protected:
    bool rejectBoot=false, failed=false, rejectKey=false, scanHeld=false, returnHeld=false;
    // Count outstanding firmware tokens per regular AC. Direct traffic shares a separate pool.
    bool space(Flow flow,unsigned depth) const {
        if (!depth) return false;
        for (const auto &f:pending) {
            const auto &t=f.ticket;
            if (t.kind==Kind::Network && t.owner==flow.owner && t.path.interface==flow.path.interface &&
                t.path.peer==flow.path.peer && t.path.category()==flow.path.category() && !--depth) return false;
        }
        return true;
    }
    unsigned directCount() const {
        unsigned count=0;
        for (const auto &f:pending) {
            const auto &t=f.ticket;
            if (t.path.interface==Interface::Direct || t.kind==Kind::DirectGroup || t.kind==Kind::UnicastMI)
                ++count;
        }
        return count;
    }
    bool drained() const { return pending.empty(); }
    bool waitingReceipt() const { return deferred; }
    bool stationFrames(uint64_t owner) const {
        for (const auto &f:pending)
            if ((f.ticket.kind!=Kind::Network && f.ticket.kind!=Kind::Address) ||
                f.ticket.path.interface!=Interface::Station ||
                f.ticket.owner!=owner) return false;
        return true;
    }
    bool enqueue(Ticket ticket,uint64_t now,unsigned depth) {
        return enqueue(ticket,now,depth,[]{ return true; });
    }
    template<class Receive>
    bool enqueue(Ticket ticket,uint64_t now,unsigned depth,Receive receive) {
        const bool data=ticket.kind==Kind::Network;
        if (data ? !space(ticket.flow(),depth) : pending.size()!=used) return false;
        const auto token=++serial;
        pending.push_back({token,now,ticket});
        used+=data;
        if (!receive()) {
            delayNext=false;
            reports.push_back({token,TxResult::Failed});
        } else if (delayNext) {
            delayNext=false;
            delayed=token;
            deferred=true;
        } else if (holdingDirect && data && ticket.path.interface==Interface::Direct)
            directHeld.push_back(token);
        else if (holding && data) ordinary.push_back(token);
        else {
            const bool group=ticket.kind==Kind::Announcement || ticket.kind==Kind::DirectGroup;
            reports.push_back({token,group ? TxResult::Sent : TxResult::Confirmed});
        }
        return true;
    }
    template<class Sink> bool completions(uint64_t now,Sink deliver) {
        if (failed) return false;
        while (!reports.empty()) {
            const auto r=reports.front();
            reports.pop_front();
            for (auto i=pending.begin();i!=pending.end();++i) {
                if (i->token!=r.token) continue;
                const auto ticket=i->ticket;
                if (ticket.kind==Kind::Network) --used;
                pending.erase(i);
                deliver(ticket,r.result);
                break;
            }
        }
        // Lost completion eventually reports timeout. Never infer success from elapsed time.
        for (const auto &f:pending) if (now>=f.since && now-f.since>=5000000) return false;
        return true;
    }
    void resetEvents() {
        pending.clear();
        ordinary.clear();
        directHeld.clear();
        reports.clear();
        used=0;
        delayNext=holding=holdingDirect=deferred=failed=rejectKey=scanHeld=returnHeld=false;
    }
public:
    void failBoot() { rejectBoot=true; }
    void loseDevice() { failed=true; }
    void failInstall() { rejectKey=true; }
    void holdScan() { scanHeld=true; }
    void finishScan() { assert(scanHeld); scanHeld=false; }
    void holdReturn() { returnHeld=true; }
    void finishReturn() { assert(returnHeld); returnHeld=false; }
    void holdData(bool = false) { assert(ordinary.empty()); holding=true; }
    Ticket heldTicket() const {
        assert(!ordinary.empty());
        for (const auto &f:pending) if (f.token==ordinary.front()) return f.ticket;
        assert(false);
        return {};
    }
    void completeOne(TxResult result=TxResult::Confirmed) {
        assert(holding && !ordinary.empty());
        reports.push_back({ordinary.front(),result});
        ordinary.pop_front();
    }
    void resumeData(unsigned = 0) { while (!ordinary.empty()) completeOne(); holding=false; }
    void holdDirect() { assert(directHeld.empty()); holdingDirect=true; }
    unsigned heldDirectCount() const { return unsigned(directHeld.size()); }
    void completeDirect(TxResult result) {
        assert(holdingDirect && !directHeld.empty());
        reports.push_back({directHeld.front(),result});
        directHeld.pop_front();
    }
    void completeDirect(bool ok=true) { completeDirect(ok ? TxResult::Confirmed : TxResult::Failed); }
    void releaseDirect(bool ok=true) {
        while (!directHeld.empty()) completeDirect(ok);
        holdingDirect=false;
    }
    void holdNext() { assert(!delayNext && !deferred); delayNext=true; }
    void receipt(TxResult result) {
        assert(deferred);
        deferred=false;
        reports.push_back({delayed,result});
    }
    void receipt(bool ok) { receipt(ok ? TxResult::Confirmed : TxResult::Failed); }
    void duplicateReceipt(bool ok) {
        assert(delayed && !deferred);
        reports.push_back({delayed,ok ? TxResult::Confirmed : TxResult::Failed});
    }
};
}
