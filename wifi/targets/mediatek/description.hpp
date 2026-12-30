#pragma once
#include "bridge/description.hpp"
#include "vendors/mediatek/mt792x/boot.hpp"

namespace wa::mt7922 {
// Supported 802.11 capabilities and limits. HT20/40, VHT80 and HE80 declare
// optional fields separately with up to two streams per direction. Protocols narrow bands and streams.
inline constexpr LocalPhy stationPhy{
    0x338001b0,{0x002c,0x01ad},{0x016f,0x01ef},1,3,
    {0x01,0x08,0,0x1a,0,0},
    {0x66,0x70,0x0e,0x12,0,0,0x20,0x06,0x42,0xbd,0},
    0,0xfffa,0xfffa,0xfffa,0xfffa,
};

// Limit published capabilities to actual NIC support on first boot. Passive scans offer no authentication.
inline RadioDescription description(const mt792x::BootTrace &boot,bool station,
                                    BlockAckPolicy owners={},BlockAckPolicy directOwners={}) {
    const uint8_t bands=station ? RadioDescription::Ghz2|RadioDescription::Ghz5 : RadioDescription::Ghz2;
#ifdef WA_VHT80
    const uint8_t width=station ? 80 : 20;
    const uint8_t streams=boot.streams>=2 ? 2 : 1;
#else
    const uint8_t width=20;
    const uint8_t streams=1;
#endif
#ifdef WA_HE80
    const bool he=station && bool(boot.he);
#else
    const bool he=false;
#endif
    LinkControls controls=station ? LinkControls{31,true,true} : LinkControls{};
    if (station) controls.probeBytes=600;
    controls.privateProbes=station;
#if defined(WA_TX_BA) && defined(WA_RX_BA)
    // This target selects 8 in restricted mode. The system provides two independent switches.
    if (owners.tx==BlockAckPolicy::Host && owners.rx==BlockAckPolicy::Host) controls.limitedWindow=8;
#endif
    return {{"MediaTek","MT7922","MT7922 PCIe"},
            {uint8_t(boot.bands),uint8_t(boot.streams),bool(boot.he)},
            {bands,width,streams,station,station,he},controls,
            station ? stationPhy : LocalPhy{},owners,directOwners};
}
}
