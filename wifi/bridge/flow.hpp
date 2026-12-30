#pragma once
#include <stdint.h>

namespace wa {
enum class Interface : uint8_t { Station, Direct };
enum class Ac : uint8_t { BestEffort, Background, Video, Voice };
enum class Pull : uint8_t { Stop, Priority, All };

struct Path {
    Interface interface=Interface::Station;
    uint8_t peer=0, tid=0;
    bool operator==(Path other) const {
        return interface==other.interface && peer==other.peer && tid==other.tid;
    }
    bool valid() const {
        return tid<8 && ((interface==Interface::Station && !peer) ||
                         (interface==Interface::Direct && peer));
    }
    // Map eight WMM priorities to four access categories. Backends select hardware queues.
    Ac category() const {
        if (tid>=6) return Ac::Voice;
        if (tid>=4) return Ac::Video;
        return tid==1 || tid==2 ? Ac::Background : Ac::BestEffort;
    }
};

struct Flow {
    uint64_t owner;
    Path path;
    constexpr Flow(uint64_t id=0,Path p={}) : owner(id),path(p) {}
    bool valid() const { return owner && path.valid(); }
};
}
