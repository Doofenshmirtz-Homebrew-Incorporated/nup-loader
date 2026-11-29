// SPDX-License-Identifier: MIT
// libnx's one-shot SHA-256 for host tests, on tests/sha256_host.c.
#include "switch.h"
#include "../sha256_host.h"

void sha256CalculateHash(void* dst, const void* src, size_t size) {
    Sha256 s;
    sha256Init(&s);
    sha256Update(&s, src, size);
    sha256Final(&s, (uint8_t*)dst);
}
