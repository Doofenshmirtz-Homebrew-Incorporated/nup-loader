#include "fixes.h"
#include "log.h"
#include <string.h>

static u32 rd32(const u8* p) {
    u32 v = 0;
    memcpy(&v, p, 4);
    return v;
}

static void wr32(u8* p, u32 v) {
    memcpy(p, &v, 4);
}

static u32 encode_b64(u32 from, u32 to) {
    const s64 diff = ((s64)to - (s64)from) >> 2;
    return 0x14000000u | ((u32)diff & 0x03FFFFFFu);
}

static void fmt_build16_lower(const u8 build_id[32], char out[33]) {
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++) {
        out[i * 2]     = hx[build_id[i] >> 4];
        out[i * 2 + 1] = hx[build_id[i] & 0xF];
    }
    out[32] = '\0';
}

// Minecraft Dungeons II 1.1.3.0 (from SeedSwap fixes.c):
// - main+0x694c: cbz w19 -> b 0x686c (engine path for CacheDataSizeKB == 0)
// - main+0x52c5a58: b 0x52c5b8c (UNoInternetPrimaryLoginFlow)
static bool fix_md2_cache_storage(const char build[33], u8* mem, u64 mem_sz, u32 text_sz) {
    if (strcmp(build, "c6b32f4d3d4243ff190b082b4f6aea18") != 0)
        return false;
    const u32 cache = 0x694cu, cache_to = 0x686cu;
    const u32 login = 0x52c5a58u, login_to = 0x52c5b8cu;
    if ((u64)login + 4 > text_sz || (u64)login + 4 > mem_sz)
        return false;
    const u32 w = rd32(mem + cache);
    s64 imm = (s64)((w >> 5) & 0x7FFFFu);
    if (imm & 0x40000) imm -= (1 << 19);
    if ((w & 0x7F00001Fu) != 0x34000013u || (s64)cache + imm * 4 != (s64)cache_to)
        return false;
    wr32(mem + cache, encode_b64(cache, cache_to));
    wr32(mem + login, encode_b64(login, login_to));
    nupLogf("[fixes] applied md2-cache-storage (build=%.16s)\n", build);
    return true;
}

bool nupFixesApply(u64 title_id, const char* mod_name, const u8 build_id[32],
                   u8* nso_mem, u64 nso_mem_sz, u32 text_sz) {
    if (!title_id || !mod_name || !build_id || !nso_mem || !text_sz)
        return false;
    if (strcmp(mod_name, "main") != 0)
        return false;

    char build[33];
    fmt_build16_lower(build_id, build);

    if (title_id == 0x0100a7c01b792000ull)
        return fix_md2_cache_storage(build, nso_mem, nso_mem_sz, text_sz);

    return false;
}
