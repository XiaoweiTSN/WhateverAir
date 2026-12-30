#pragma once
#include "bt/common/hci.hpp"

// MT7922 uses the 79xx section format, WMT commands and subsystem reset sequence.
namespace bt {
inline uint32_t le32(const uint8_t *p) {
    return uint32_t(p[0]) | uint32_t(p[1])<<8 | uint32_t(p[2])<<16 | uint32_t(p[3])<<24;
}

struct Image {
    const uint8_t *bytes;
    size_t size;
    const uint8_t *map(unsigned i) const { return bytes+96+64ull*i; }
    unsigned count() const { return le32(bytes+44); }
    bool valid() const {
        if (size<96 || le32(bytes+16)!=0x53504c41 || le32(bytes+24)!=0xffffffff ||
            le32(bytes+32)!=0x53524556 || le32(bytes+40)!=0x54414546 ||
            !count() || count()>(size-96)/64) return false;
        bool payload=false;
        for (unsigned i=0;i<count();++i) {
            auto p=map(i);
            size_t start=le32(p+4), span=le32(p+8), dl=le32(p+16);
            if (start<96+64ull*count() || start>size || span>size-start || dl>span)
                return false;
            payload|=dl!=0;
        }
        return payload;
    }
};

template<class USB> struct MediaTek {
    USB &usb;
    Report &r;
    Image image;

    bool reg(uint8_t type, uint32_t addr, uint32_t &word) {
        unsigned n=0;
        const uint8_t req=type==0xc0 ? 0x63 : type==0xde ? 1 : 2;
        uint8_t data[4];
        if (type==0x5e)
            for (unsigned i=0;i<4;++i) data[i]=uint8_t(word>>(8*i));
        if (!usb.live() || !usb.control(type,req,uint16_t(addr>>16),uint16_t(addr),data,4,n,10000) || n!=4)
            return false;
        if (type!=0x5e) word=le32(data);
        return true;
    }
    bool write(uint32_t addr, uint32_t value) { return reg(0x5e,addr,value); }
    bool identify() {
        r.stage="identity";
        // The filename suffix is the low revision byte plus one, independent of the USB product ID.
        return reg(0xc0,0x70010200,r.chip) && r.chip==0x7922 &&
               reg(0xc0,0x80021004,r.revision) && (r.revision&255)==0;
    }
    bool reset() {
        r.stage="reset";
        ++r.resets;
        uint32_t v=0;
        if (!reg(0xde,0x70002610,v) || !write(0x70002610,v|0x2020) ||
            !write(0x74011890,0x10001) || !reg(0xde,0x70002610,v) ||
            !write(0x70002610,v|1)) return false;
        usb.delay(100);
        for (unsigned i=0;i<50;++i) {
            if (!reg(0xde,0x70002510,v)) return false;
            if (v&0x100) return write(0x74000024,255) && identify();
            usb.delay(20);
        }
        return false;
    }

    enum Status { Error, Send, Busy, Done };
    Status wmt(uint8_t op, uint8_t flag, const uint8_t *payload, unsigned len) {
        // A section query starts with download mode 0 followed by the complete 52-byte descriptor.
        const unsigned prefix=(op==1 && !flag);
        const unsigned n=prefix+len;
        uint8_t command[258]={0x6f,0xfc,uint8_t(n+5),1,op,uint8_t(n+1),0,flag,0};
        for (unsigned i=0;i<len;++i) command[8+prefix+i]=payload[i];
        if (!usb.live() || !usb.command(command,uint16_t(n+8),10000)) return Error;
        uint8_t event[64];
        unsigned actual=0;
        const auto until=usb.ms()+10000;
        do {
            if (!usb.live() || !usb.control(0xc0,1,48,0,event,64,actual,100)) return Error;
            if (actual) break;
            usb.delay(1);
        } while (usb.ms()<until);
        if (actual<7 || event[0]!=0xe4 || event[1]+2u!=actual || event[2]!=2 ||
            event[3]!=op || event[4]+6u!=actual || event[5]) return Error;
        if (op==6) {
            if (actual==7) return event[6]==0 ? Done : Error;
            return actual==9 && event[7]==4 && event[8]==4 ? Done : Error;
        }
        switch (event[6]) {
            case 0: return Send;
            case 1: return Busy;
            case 2: return Done;
            default: return Error;
        }
    }

    bool section(const uint8_t *map) {
        unsigned left=le32(map+16);
        if (!left) return true;
        r.stage="metadata";
        for (unsigned attempt=1;;++attempt) {
            auto status=wmt(1,0,map+12,52);
            if (status==Done) { ++r.skipped; return true; }
            if (status==Send) break;
            if (status!=Busy || attempt==20) return false;
            ++r.retries;
            usb.delay(100);
        }
        r.stage="payload";
        auto p=image.bytes+le32(map+4);
        bool first=true;
        while (left) {
            const unsigned n=left>250 ? 250 : left;
            auto status=wmt(1,first ? 1 : left==n ? 3 : 2,p,n);
            if (status!=Send && status!=Done) return false;
            ++r.blocks;
            first=false;
            p+=n;
            left-=n;
        }
        return true;
    }

    bool start() {
        const auto before=r.blocks;
        for (unsigned i=0;i<image.count();++i)
            if (!section(image.map(i))) return false;
        // Wait for controller initialization after the last 79xx section. A resident image needs no download wait.
        if (r.blocks!=before) usb.delay(120);
        r.stage="enable";
        uint8_t on=1;
        if (!write(0x74011890,0x10001) || wmt(6,0,&on,1)!=Done) return false;
        r.stage="hci";
        return verify(usb,r);
    }
    bool setup() {
        r.stage="image";
        if (!image.valid() || !identify()) return false;
        return start() || (usb.live() && reset() && start());
    }
};

template<class USB>
Report load(USB &usb, const uint8_t *image, size_t size, const char *off) {
    return handoff(usb,off,[&](Report &r) {
        return MediaTek<USB>{usb,r,{image,size}}.setup();
    });
}
}
