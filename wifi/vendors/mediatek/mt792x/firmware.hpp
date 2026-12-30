#pragma once

#include "boot_rings.hpp"

namespace wa::mt792x {

class Firmware {
    Lease &bus;
    Transfer &io;
    BootTrace &t;
    Evidence &e;
    rom::Rings rings;
    uint32_t originalPm = 0;
    bool touched = false;
    bool reserved = false;
    bool programmed = false;
    bool mastering = false;
    bool binding = false;
    bool pmChanged = false;
    bool resetHeld = false;
    bool fail(const char *result);
    bool poll(uint32_t address, uint32_t mask, uint32_t value, unsigned limit);
    bool change(uint32_t address, uint32_t clear, uint32_t set);
    bool hostOwn();
    bool resetRadio();
    bool stopped();
    bool resetDma();
    bool prefetch();
    bool firmwareState(uint32_t &out);
    bool romState(uint32_t &out);
    bool confirmResetRom();
    bool prepare();
    bool reply(const rom::Request &request);
    bool section(const rom::Images &fw, unsigned index);
    bool releasePatch();
    bool patch(const rom::Images &fw);
    void unwindPatch();
    bool download(const rom::Images &fw);
    bool drain();
    void finish();

public:
    Firmware(Lease &access, Transfer &transfer, BootTrace &trace, Evidence &evidence,
            AdapterAddress &address)
        : bus(access), io(transfer), t(trace), e(evidence), rings(access, transfer, trace, address) {}

    Firmware(const Firmware &) = delete;
    bool start(const rom::Images &fw, bool data);
    void stop(bool ok);
    rom::Rings &queues() { return rings; }
    bool run(const rom::Images &fw, ScanTrace *scan, ScanOutput *sink);
};

} // namespace wa::mt792x
