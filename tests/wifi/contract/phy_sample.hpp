#pragma once
#include "bridge/local_phy.hpp"

namespace {
// Two independent devices share width and stream count. The second lacks TX STBC and has a lower TX rate limit.
constexpr wa::LocalPhy fullPhy{
    0x338001b0,{0x002c,0x01ad},{0x016f,0x01ef},1,3,
    {1,8,0,0x1a,0,0},
    {0x66,0x70,0x0e,0,0,0,0,0,0,0x80,0},
    0,0xfffa,0xfffa,0xfffa,0xfffa,
};
constexpr wa::LocalPhy asymmetricPhy{
    0x33800130,{0x012d,0x012d},{0x016f,0x016f},1,3,
    {1,8,0,0,0,0},
    {0x66,0x70,0x0a,0,0,0,0,0,0,0x80,0},
    0,0xfffa,0xfff5,0xfffa,0xfff5,
};
}
