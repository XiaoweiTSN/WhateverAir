#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(KERNEL)
#include <IOKit/IOLib.h>
#include <sys/random.h>
#elif defined(WA_HOST_TEST)
#include <stdlib.h>
#else
#error "Only kernel builds and offline host tests are supported"
#endif
