#include "media.hpp"

int main() {
    using namespace media;
    const unsigned failures[]={1,128,130,2,3,4,5};
    for (auto i:failures) {
        refuse=i;
        { Station device; assert(!device.prepareMedia()); }
        assert(!objects);
    }
    refuse=0;
    {
        Station device;
        assert(device.prepareMedia() && objects==2);
        assert(device.automatic==device.selected && device.automatic->type==128 &&
               device.automatic->speed==54000000 && device.none->type==130 && !device.none->speed);
        assert(!device.selectMedium(device.none) && device.selected==device.none);
        IONetworkMedium other{128,54000000,1};
        assert(device.selectMedium(nullptr)==kIOReturnUnsupported);
        assert(device.selectMedium(&other)==kIOReturnUnsupported);
        refuse=5;
        assert(device.selectMedium(device.automatic)==kIOReturnError && device.selected==device.none);
        refuse=6;
        assert(!device.selectMedium(device.automatic) && !device.publishCarrier(true));
        refuse=0;
        assert(device.publishCarrier(false) && device.publishCarrier(true) && device.publishCarrier(false));
    }
    assert(!objects);
    puts("Media dictionary passed creation failure, reference release, default selection and link status publication");
}
