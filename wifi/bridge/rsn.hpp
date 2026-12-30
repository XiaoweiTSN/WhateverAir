#pragma once
#include "client.hpp"

namespace wa {
extern "C" {
uint8_t wa_rsn_start(uint8_t *, size_t, const uint8_t *, const uint8_t *, const uint8_t *,
                     size_t, const uint8_t *, size_t, uint8_t, const uint8_t *, size_t, uint8_t *);
uint8_t wa_rsn_reply(uint8_t *, const uint8_t *, size_t, bool, Answer *);
uint8_t wa_rsn_commit(uint8_t *);
size_t wa_rsn_group(const uint8_t *, const uint8_t *, size_t, uint8_t *, size_t, uint64_t *, uint8_t *);
}

class Personal final : public Authenticator {
    alignas(8) uint8_t state[2048]{};
    uint8_t sessionPmk[32]{};
    bool derived=false;
public:
    Personal() = default;
    Personal(const Personal &) = delete;
    ~Personal() { clear(); }
    bool start(const Profile &p, const uint8_t *address, const Credential &c,bool reuse=false) override {
        // Reuse PMK only across APs within one connection. Start a fresh handshake for each new BSSID.
        if (!reuse) clear();
        else erase(state,sizeof state);
        if (p.protection == Protection::Personal && (!reuse || derived) &&
            wa_rsn_start(state,sizeof state,address,p.bssid,p.name,p.length,p.rsn,p.rsnBytes,
                         uint8_t(reuse ? Secret::Pmk : c.form),reuse ? sessionPmk : c.data,
                         reuse ? sizeof sessionPmk : c.size,reuse ? nullptr : sessionPmk)) {
            derived=true;
            return true;
        }
        if (!reuse) clear();
        return false;
    }
    Output respond(const uint8_t *p, unsigned n, bool encrypted, Answer &out) override {
        erase(&out,sizeof out);
        return Output(wa_rsn_reply(state,p,n,encrypted,&out));
    }
    bool commit() override { return wa_rsn_commit(state); }
    unsigned openGroup(const uint8_t *p, unsigned n, uint8_t *out, unsigned cap,
                       Security &sec) override {
        auto size=wa_rsn_group(state,p,n,out,cap,&sec.pn,&sec.key);
        if (size) sec.decrypted=sec.validPn=1;
        return unsigned(size);
    }
    void clear() override {
        erase(state,sizeof state);
        erase(sessionPmk,sizeof sessionPmk);
        derived=false;
    }
};
}
