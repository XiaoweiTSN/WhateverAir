#pragma once
#include "bridge/station_setup.hpp"

namespace wa::mt7922 {
// Select experimental profiles at assembly only. Intersect actual device, region and AP capabilities.
#ifdef WA_HE80
inline constexpr auto stationMode=StationMode::He80;
inline constexpr unsigned boardVersion=5;
#elif defined(WA_VHT80)
inline constexpr auto stationMode=StationMode::Vht80;
inline constexpr unsigned boardVersion=4;
#elif defined(WA_HT20)
inline constexpr auto stationMode=StationMode::Ht;
inline constexpr unsigned boardVersion=3;
#else
inline constexpr auto stationMode=StationMode::Legacy;
inline constexpr unsigned boardVersion=2;
#endif
#ifdef WA_TX_BA
inline constexpr auto initiateBa=BlockAckPolicy::Host;
#else
inline constexpr auto initiateBa=BlockAckPolicy::Disabled;
#endif
#ifdef WA_RX_BA
inline constexpr auto reorderBa=BlockAckPolicy::Host;
#else
inline constexpr auto reorderBa=BlockAckPolicy::Disabled;
#endif
#ifdef WA_AWDL
using StationBuild=StationSetup<stationMode,initiateBa,reorderBa,initiateBa,reorderBa>;
#else
using StationBuild=StationSetup<stationMode,initiateBa,reorderBa>;
#endif

// WABoard exports historical fields only at publication. The final word always identifies snapshot
// generation.
template<unsigned Version>
struct BoardReport {
    static_assert(Version>=2 && Version<=5);
    static constexpr unsigned linkWords=Version==5 ? 35 : Version==4 ? 30 : Version==3 ? 19 : 0;
    uint32_t version=Version,words[40+linkWords],generation;
    explicit BoardReport(const SessionTrace &sample) : generation(sample.generation) {
        __builtin_memcpy(words,&sample,sizeof words);
    }
};
static_assert(sizeof(ClientStats)==28*4 && sizeof(LinkTrace)==35*4);
static_assert(__builtin_offsetof(SessionTrace,link)==40*4 && __builtin_offsetof(SessionTrace,generation)==75*4);
static_assert(__builtin_offsetof(LinkTrace,phyMode)==19*4 && __builtin_offsetof(LinkTrace,heRxMcs)==30*4);
static_assert(sizeof(BoardReport<2>)==42*4 && sizeof(BoardReport<3>)==61*4 &&
              sizeof(BoardReport<4>)==72*4 && sizeof(BoardReport<5>)==77*4);
using BoardSnapshot=BoardReport<boardVersion>;
}
