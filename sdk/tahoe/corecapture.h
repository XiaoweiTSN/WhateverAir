// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>

// 25G332 x86_64. Factories read options during the call. Start the pipe, then create the stream and fault reporter.
struct CCPipeOptions {
    uint64_t pipe_type;
    uint32_t log_data_type, options;
    uint64_t pipe_size, min_log_size_notify;
    uint32_t notify_threshold;
    char file_name[256], name[256];
    uint32_t fileLimit, fileCount;
    uint8_t reserved[24];
    char directory_name[256];
    uint8_t tail[12];
};
struct CCStreamOptions {
    uint32_t stream_type, options;
    uint64_t console_level;
    uint8_t reserved[0x348];
};
static_assert(sizeof(CCPipeOptions)==0x350 && __builtin_offsetof(CCPipeOptions,directory_name)==0x244);
static_assert(sizeof(CCStreamOptions)==0x358 && __builtin_offsetof(CCStreamOptions,console_level)==8);

// Keep only factory references. Release the reporter, stream and pipe in reverse order.
class CCPipe : public IOService {
    OSDeclareAbstractStructors(CCPipe)
    [[maybe_unused]] void *state;
private:
    virtual void _abi_0850() = 0;
    virtual void _abi_0858() __asm__("__ZN6CCPipe26getCoreCapturePipeReporterEv");
    virtual void _abi_0860() = 0;
public:
    static CCPipe *withOwnerNameCapacity(IOService *, const char *, const char *, const CCPipeOptions *);
    virtual bool startPipe();
};
class CCStream : public IOService {
    OSDeclareAbstractStructors(CCStream)
    [[maybe_unused]] void *state;
public:
    static CCStream *withPipeAndName(CCPipe *, const char *, const CCStreamOptions *);
};
class CCLogStream : public CCStream {
    OSDeclareAbstractStructors(CCLogStream)
    [[maybe_unused]] void *streamState;
};
class CCDataStream : public CCStream {
    OSDeclareAbstractStructors(CCDataStream)
    [[maybe_unused]] void *streamState;
};
class CCFaultReporter : public IOService {
    OSDeclareAbstractStructors(CCFaultReporter)
    [[maybe_unused]] void *state;
public:
    static CCFaultReporter *withStreamWorkloop(CCDataStream *, IOWorkLoop *);
};
class CommonFaultReporter : public OSObject { OSDeclareAbstractStructors(CommonFaultReporter) };
class IO80211FaultReporter : public CommonFaultReporter {
    OSDeclareAbstractStructors(IO80211FaultReporter)
    [[maybe_unused]] void *state;
public:
    static IO80211FaultReporter *allocWithParams(CCFaultReporter *);
};
static_assert(sizeof(CCPipe)==0x90 && sizeof(CCStream)==0x90 && sizeof(CCFaultReporter)==0x90);
static_assert(sizeof(CCLogStream)==0x98 && sizeof(CCDataStream)==0x98);
static_assert(sizeof(CommonFaultReporter)==0x10 && sizeof(IO80211FaultReporter)==0x18);
