// SPDX-License-Identifier: MIT
// SHA-256 (FIPS 180-4) for host tests: the golden stores digests of the builder's buffers.
#pragma once

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    uint32_t n;
} Sha256;

void sha256Init(Sha256* s);
void sha256Update(Sha256* s, const void* data, size_t len);
void sha256Final(Sha256* s, uint8_t out[32]);
// Lowercase hex digest of data, NUL-terminated.
void sha256Hex(const void* data, size_t len, char out[65]);
// Checks the implementation against the FIPS 180-4 examples.
int sha256SelfTest(void);
