#pragma once
#include <stdint.h>
#include <stddef.h>

namespace bt {
struct Report {
    uint32_t chip{}, revision{}, retries{}, resets{}, skipped{}, blocks{};
    uint16_t lastCommand{};
    bool loaded{};
    const char *stage{"open"};
};

template<class Check> const char *disabled(Check has) {
    if (has("-wbtoff")) return "-wbtoff";
    return nullptr;
}

// Interrupt endpoints require a zero USB timeout. All events for one command share a monotonic deadline.
template<class USB> bool verify(USB &usb, Report &r) {
    const struct { uint16_t opcode; unsigned bytes; } checks[]={
        {0x0c03,6}, {0x1001,14}, {0x1009,12}
    };
    for (auto check : checks) {
        r.lastCommand=check.opcode;
        uint8_t cmd[]={uint8_t(check.opcode),uint8_t(check.opcode>>8),0};
        if (!usb.live() || !usb.command(cmd,3,2000)) return false;
        const auto until=usb.ms()+2000;
        uint8_t event[257];
        for (;;) {
            if (!usb.live() || usb.ms()>=until || !usb.submit()) return false;
            unsigned n=0;
            if (!usb.wait(event,n,until)) {
                usb.cancel();
                return false;
            }
            if (n<2 || n!=event[1]+2u) return false;
            if (event[0]!=14) continue;
            if (n!=check.bytes || event[3]!=cmd[0] || event[4]!=cmd[1] || event[5]) return false;
            if (check.opcode==0x1009) {
                uint8_t any=0, all=255;
                for (unsigned j=6;j<n;++j) { any|=event[j]; all&=event[j]; }
                if (!any || all==255) return false;
            }
            break;
        }
    }
    return true;
}

// USB ownership lasts for one start call. Publish the result and release ownership on both success and failure.
template<class USB, class Setup>
Report handoff(USB &usb, const char *off, Setup setup) {
    Report r{};
    if (off) { r.stage=off; return r; }
    if (!usb.open()) return r;
    r.stage="interface";
    r.loaded=usb.configure() && setup(r) && usb.live();
    if (r.loaded) r.stage="ready";
    usb.publish(r);
    usb.close();
    return r;
}
}
