#pragma once
#include "block_ack.hpp"
#include "description.hpp"
#include "region.hpp"
#include "wifi.hpp"
#include "rate.hpp"
#include "flow.hpp"
#include "queue_probe.hpp"

namespace wa {
inline void erase(void *address, size_t size) {
    auto *p = static_cast<volatile uint8_t *>(address);
    while (size--) *p++ = 0;
}

enum class Kind : uint8_t { Auth, Associate, Leave, Power, Eapol, Confirm, GroupAck, Address, Network, Action, Announcement, DirectGroup, UnicastMI };
// Return the original ticket once with reclaimed, sent unconfirmed, confirmed or failed status. Hold it
// until callback. Reclaimed implies neither success nor loss and cannot release AP protection.
enum class TxResult : uint8_t { Reclaimed, Sent, Confirmed, Failed };
struct Ticket {
    uint64_t owner;
    uint32_t serial;
    Kind kind;
    Payload payload = Payload::Other;
    Path path{};
    // While awaiting BA, keep TID and class but send non-QoS. Late completions must use the submitted
    // format even after installation.
    bool withoutTid=false;
    uint8_t attempts=0; // System STA long-frame retry policy. Return probe fields unchanged with the ticket.
#ifdef WA_BA_PROBE
    bool baRequest=false;
#endif
#ifdef WA_EVENT_PROBE
    uint64_t submittedUs=0;
#ifdef WA_AWDL
    uint64_t probeId=0,probeEpoch=0;
    uint32_t probeSlot=0;
#endif
#endif
    Flow flow() const { return {owner,path}; }
};
enum class Offer { Queued, Busy, Fault, Drop };
enum class Cause : uint8_t {
    None, Requested, Switched, Aborted, NoMatch, Unsupported, Credentials, NoReply,
    Rejected, PeerLeft, KeyTimeout, KeyFailure, NoBeacon, Offline, Hardware, Sleep, AddressChange, Notification
};
enum class Secret : uint8_t { None, Passphrase, Pmk };
struct Credential {
    Secret form;
    uint8_t size, data[64];
};
struct JoinFields {
    uint8_t name[32], length, bssid[6], channel;
    Protection protection;
    Credential secret;
    bool pinned() const { return bssid[0]|bssid[1]|bssid[2]|bssid[3]|bssid[4]|bssid[5]; }
    bool matches(const Profile &ap) const {
        return length && length <= 32 && ap.length == length &&
               !__builtin_memcmp(ap.name,name,length) &&
               (!pinned() || !__builtin_memcmp(ap.bssid,bssid,6));
    }
};

struct Join : JoinFields {
    Supplements extras{};
    uint8_t probeAddress[6]{};
};

#if defined(WA_BA_PROBE) || defined(WA_EVENT_PROBE)
// Concrete receivers own storage. Large base counters can make the compiler retain intermediate vtables
// with pure virtual entries.
struct DeliveryProbes {
#ifdef WA_BA_PROBE
    BaProbe ba{};
#endif
#ifdef WA_EVENT_PROBE
    QueueProbe timing{};
    uint32_t reassociations=0;
#endif
};
#endif

// Frontend values. RX callbacks copy owned items into the mailbox without invoking system controllers on
// the device task.
struct Delivery {
#if defined(WA_BA_PROBE) || defined(WA_EVENT_PROBE)
    virtual DeliveryProbes &probes() = 0;
#endif
    // Call after returning all borrowed RX memory at batch end. System delivery may not reenter the device.
    // On backpressure retain the next batch for a later pass.
    virtual bool receiveReady() { return true; }
    virtual void associated(uint64_t, const Profile &, uint16_t, const LinkPhy & = {}) {}
    // Return true only when the system can accept this connection's first beacon.
    virtual bool heard(uint64_t, const Profile &, const uint8_t *, unsigned) { return true; }
    virtual void joined(uint64_t id, const Profile &ap, uint16_t aid, const LinkPhy & = {}) = 0;
    virtual void ended(uint64_t id, Cause reason, uint16_t detail) = 0;
    // Count admission once using the admitted class and original Ethernet length. Submission, completion
    // and reception are distinct.
    virtual void submitted(uint64_t,Ac,unsigned) {}
    virtual void transmitted(uint64_t, Payload) {}
    virtual void txMeasurement(uint64_t,const TxMeasurement &) {}
    virtual bool ethernet(uint64_t id, const uint8_t *pkt, unsigned n,Ac category) = 0;
protected:
    ~Delivery() = default;
};

// The system may set per-network station addresses. Use the permanent address only for board
// identification.
struct MacAddress {
    uint8_t bytes[6]{};
    bool valid() const {
        return !(bytes[0]&1) && (bytes[0]|bytes[1]|bytes[2]|bytes[3]|bytes[4]|bytes[5]);
    }
    bool operator==(const MacAddress &other) const {
        return !__builtin_memcmp(bytes,other.bytes,6);
    }
};

// Only Reserved retains home TX rights until start or revocation. Check RX source and physical channel
// separately. Serialize reservation, start and return on one task. Accepted and Reserved require a matching
// return ID. Refused takes nothing.
enum class Submission { Accepted, Reserved, Refused, Fault };

enum class BeforeScan { Compatible, Releasing, Refused };

struct StationRadio {
    virtual bool prepare(Flow flow,const Profile &ap, ChannelSpec target) = 0;
    virtual bool bind(uint16_t aid,const Wmm &params,const LinkPhy &phy) = 0;
    // Host-driven ADDBA/DELBA only. Refused on enable leaves hardware untouched and allows fallback.
    // Disable requires Applied.
    virtual Setting hostAgreement(const Agreement &,bool) { return Setting::Refused; }
    // Require contention updates for WMM and key installation for encryption.
    virtual bool contention(const Wmm &) { return false; }
    virtual bool install(bool /*group*/,uint8_t /*slot*/,const uint8_t * /*key*/) { return false; }
    // Regular data pull hint only. Handshake and address maintenance submissions remain possible.
    virtual bool canAcceptData(Flow) const { return true; }
    // Only Queued takes the ticket and returns it once after this call. Busy retains, Drop discards and
    // Fault starts recovery.
    virtual Offer send(Ticket t, uint64_t now, ChannelSpec ch, const uint8_t *bytes, unsigned n) = 0;
    virtual bool empty() const = 0;
    virtual bool clear() = 0;
protected:
    ~StationRadio() = default;
};

struct Counters {
    uint64_t scan = 0, install = 0, release = 0, agreement = 0, visit = 0;
    uint8_t dialog=0;
    // Keep the last generation per logical ID across sleep, independent of hardware indices.
    static constexpr unsigned peers=8;
    uint64_t peerOwner[peers]{};
};

// Same-network scan neighbors. Give other queues snapshots without sharing the candidate table or internal
// pointers.
struct Neighbors {
    static constexpr unsigned capacity=128;
    static constexpr uint64_t lifetime=30000000;
    struct Row {
        uint64_t seen;
        uint8_t bssid[6], channel;
        int8_t signal;
    };
    uint64_t owner=0;
    unsigned count=0;
    Row rows[capacity]{};
};

// Cache within one boot. Honor explicit addresses and security first. Channel hints only affect ranking.
class Candidates {
    struct Entry { uint64_t seen; Profile ap; };
    Entry entries[Neighbors::capacity]{};
public:
    void record(uint64_t now, const Profile &ap);
    void neighbors(Neighbors &out,const Profile &ap,const Region &region) const;
    Cause choose(uint64_t now, const Join &join, const Region &region, Profile &out) const;
};
}
