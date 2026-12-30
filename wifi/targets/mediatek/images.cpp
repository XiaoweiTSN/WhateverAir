// Link only the two original images verified against pinned local inputs. See upstream/vendors/mediatek/sources.json.
#include "vendors/mediatek/mt792x/boot_wire.hpp"

extern "C" const uint8_t wa_patch[];
extern "C" const uint8_t wa_ram[];

namespace wa::mt792x::rom {
static const Images data = {
    wa_patch, wa_ram,
#include "regions.inc"
};
const Images &images() { return data; }
} // namespace wa::mt792x::rom
