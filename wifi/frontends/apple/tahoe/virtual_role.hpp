#pragma once
#include "bridge/runtime.hpp"

namespace wa::tahoe {
struct TemplateView {
    const uint8_t *bytes=nullptr;
    uint32_t length=0;
    bool borrow(unsigned id,const uint8_t *request,const uint8_t *primary,uint32_t size) {
        bytes=nullptr;
        length=0;
        if (!request) return false;
        const uint8_t *pointer;
        if (id==151) {
            // 25G332 updateSyncFrameTemplate puts a 16-byte descriptor beside a 512-byte template in one
            // stack frame.
            uint32_t n;
            __builtin_memcpy(&n,request+4,4);
            __builtin_memcpy(&pointer,request+8,8);
            if (n>512 || (n && pointer!=request+16)) return false;
            bytes=n ? request+16 : nullptr;
            length=n;
            return true;
        }
        if (id!=149 && id!=225) return false;
        uint16_t n;
        __builtin_memcpy(&n,request+40,2);
        if (!n) return id==225;
        __builtin_memcpy(&pointer,request+48,8);
        if (!primary || pointer!=primary || n!=size) return false;
        bytes=primary;
        length=n;
        return true;
    }
};

enum class RoleResult { Created, Exists, Unsupported, Invalid, Busy, Failed };

// SET 94 enters on STA. Registration may synchronously trigger queries and duplicate requests. Create
// system objects outside spinlocks and device locks.
class VirtualRole {
    bool creating=false;
    bool installed=false;
public:
    template<class Create,class Name>
    RoleResult open(void *request,unsigned n,Create create,Name name) {
        if (!request || n!=32) return RoleResult::Invalid;
        auto *p=static_cast<uint8_t *>(request);
        uint32_t role;
        __builtin_memcpy(&role,p+12,4);
        if (role!=6) return RoleResult::Unsupported;
        MacAddress address{};
        __builtin_memcpy(address.bytes,p+4,6);
        if (!address.valid()) return RoleResult::Invalid;
        if (__atomic_exchange_n(&creating,true,__ATOMIC_ACQUIRE)) return RoleResult::Busy;
        __builtin_memset(p+16,0,16);
        RoleResult result=RoleResult::Failed;
        if (installed || create(address)) {
            // 25G332 answers 94 from registration status. BSD may attach after return without a second
            // request.
            result=installed ? RoleResult::Exists : RoleResult::Created;
            installed=true;
            char actual[16]{};
            if (name(actual) && actual[0] && !actual[15])
                __builtin_memcpy(p+16,actual,16);
        }
        __atomic_store_n(&creating,false,__ATOMIC_RELEASE);
        return result;
    }
};

// Skywalk initializes the input. Fill role fields per 25G332 and the archived MtkAwdlInterface.cpp
// registration path.
inline bool describeProximity(void *record,size_t length,const char *prefix,const MacAddress &address) {
    if (!record || length!=0x130 || !prefix || !address.valid()) return false;
    auto *p=static_cast<uint8_t *>(record);
    const auto word=[&](unsigned offset,uint32_t value){__builtin_memcpy(p+offset,&value,4);};
    word(0x0c,3);
    word(0x14,2);
    word(0x24,128);
    word(0x28,128);
    __builtin_memcpy(p+0x30,&prefix,8);
    word(0x38,0);
    const uint16_t headroom=64;
    __builtin_memcpy(p+0x3c,&headroom,2);
    word(0x40,4);
    word(0x48,1484);
    word(0x4c,1484);
    __builtin_memcpy(p+0x108,address.bytes,6);
    return true;
}
}
