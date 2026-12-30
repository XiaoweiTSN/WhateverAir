// Check the startup decision using the argument queried by the kernel entry point without accessing PCI or hardware.
#include <cassert>
#include <cstring>
static int version_major;
static bool off;
static bool PE_parse_boot_argn(const char *key, void *, unsigned) {
    assert(!strcmp(key,"-waoff"));
    return off;
}
class IOService {
public:
    template<class... T> void setProperty(T...) {}
};
#include "targets/mediatek/environment.hpp"

int main() {
    version_major=25;
    assert(supportedBuild());
    off=true;
    assert(!supportedBuild());
    off=false;
    version_major=24;
    assert(!supportedBuild());
    version_major=26;
    assert(!supportedBuild());
    IOService service;
    publishNative(service,{});
}
