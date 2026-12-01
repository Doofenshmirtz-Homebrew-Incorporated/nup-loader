// SPDX-License-Identifier: MIT
#include "caps.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool str_in_list(const char* s, const char* const* list, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(s, list[i]) == 0)
            return true;
    }
    return false;
}

static void append_service(char* services, size_t services_sz, const char* svc) {
    const size_t cur = strlen(services);
    const size_t add = strlen(svc);
    if (cur + add + 2 >= services_sz)
        return;
    if (cur > 0) {
        services[cur] = ',';
        memcpy(services + cur + 1, svc, add + 1);
    } else {
        memcpy(services, svc, add + 1);
    }
}

static const char* const k_legacy_svcs[] = {
    "nvdrv", "vi:u", "audren:u", "audout:u", "audin:u",
    "pcm", "mm:u", "bsdcfg", "ngct:u"
};
static const char* const k_sw2_svcs[] = {
    "aud:u", "auddmg:u", "audsmx:u", "imf",
    "chat:u", "stpl:u", "mnpp:app"
};

static bool scan_npdm_sac(const u8* npdm, size_t len, bool* out_legacy, bool* out_sw2,
                          u32* out_count, char* out_services, size_t out_services_sz,
                          char (*out_all_svcs)[9], u32* out_all_stored) {
    if (out_legacy) *out_legacy = false;
    if (out_sw2) *out_sw2 = false;
    if (out_count) *out_count = 0;
    if (out_services && out_services_sz) out_services[0] = '\0';
    if (out_all_stored) *out_all_stored = 0;
    if (!npdm || len < 0x78)
        return false;

    u32 aci0_off = 0, aci0_sz = 0;
    memcpy(&aci0_off, npdm + 0x70, 4);
    memcpy(&aci0_sz, npdm + 0x74, 4);
    const u64 aci0 = aci0_off;
    if (aci0 + 0x38 > len || aci0_sz < 0x38 || memcmp(npdm + aci0, "ACI0", 4) != 0)
        return false;

    u32 sac_off = 0, sac_sz = 0;
    memcpy(&sac_off, npdm + aci0 + 0x28, 4);
    memcpy(&sac_sz, npdm + aci0 + 0x2c, 4);
    const u64 sac_start = aci0 + sac_off;
    const u64 sac_end = sac_start + sac_sz;
    if (!sac_sz || sac_end > len)
        return false;

    u64 pos = sac_start;
    while (pos < sac_end) {
        const u8 ctrl = npdm[pos++];
        const bool is_server = (ctrl & 0x80u) != 0;
        const u32 nlen = (u32)(ctrl & 0x07u) + 1u;
        if (pos + nlen > sac_end)
            break;
        if (!is_server) {
            char svc[9] = {};
            memcpy(svc, npdm + pos, nlen);
            if (out_count) (*out_count)++;
            if (out_all_svcs && out_all_stored && *out_all_stored < NUP_MAX_SAC_SERVICES) {
                memcpy(out_all_svcs[*out_all_stored], svc, sizeof(svc));
                (*out_all_stored)++;
            }
            const bool legacy = str_in_list(svc, k_legacy_svcs,
                sizeof(k_legacy_svcs) / sizeof(k_legacy_svcs[0]));
            const bool sw2 = str_in_list(svc, k_sw2_svcs,
                sizeof(k_sw2_svcs) / sizeof(k_sw2_svcs[0]));
            if (legacy) {
                if (out_legacy) *out_legacy = true;
                if (out_services && out_services_sz) append_service(out_services, out_services_sz, svc);
            } else if (sw2) {
                if (out_sw2) *out_sw2 = true;
                if (out_services && out_services_sz) append_service(out_services, out_services_sz, svc);
            }
        }
        pos += nlen;
    }
    return true;
}

NupTargetStack nupNpdmDetectStack(const u8* npdm, size_t len) {
    bool legacy = false, sw2 = false;
    scan_npdm_sac(npdm, len, &legacy, &sw2, NULL, NULL, 0, NULL, NULL);
    if (legacy != sw2)
        return legacy ? NUP_STACK_SWITCH1 : NUP_STACK_SWITCH2;
    return NUP_STACK_UNKNOWN;
}

NupTargetStack nupTargetStackFromTitleId(u64 title_id) {
    const u8 prefix = (u8)(title_id >> 56);
    if (prefix == 0x01u) return NUP_STACK_SWITCH1;
    if (prefix == 0x04u) return NUP_STACK_SWITCH2;
    return NUP_STACK_UNKNOWN;
}

void nupCollectRuntimeCaps(NupRuntimeCapabilities* caps, NupArchive* nup,
                           const NupFileInfo* exefs, u32 exefs_count,
                           const ModuleSet* mods, u64 target_tid) {
    memset(caps, 0, sizeof(*caps));
    caps->target_tid = target_tid;
    caps->target_is_switch1 = (nupTargetStackFromTitleId(target_tid) == NUP_STACK_SWITCH1);

    svcGetInfo(&caps->donor_pid, InfoType_ProgramId, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&caps->donor_mem_used, InfoType_UsedMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&caps->donor_mem_total, InfoType_TotalMemorySize, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&caps->donor_sysres_used, InfoType_SystemResourceSizeUsed, CUR_PROCESS_HANDLE, 0);
    svcGetInfo(&caps->donor_sysres_total, InfoType_SystemResourceSizeTotal, CUR_PROCESS_HANDLE, 0);
    if (R_SUCCEEDED(svcGetInfo(&caps->donor_remote_total, 31, CUR_PROCESS_HANDLE, 0))) {
        caps->donor_remote_valid = true;
        svcGetInfo(&caps->donor_remote_used, 32, CUR_PROCESS_HANDLE, 0);
    }

    caps->donor_is_switch1 = ((caps->donor_pid >> 56) == 0x01);
    caps->vam_capable = (caps->donor_sysres_total > 0);
    caps->sysres_covers_declared = true;

    // Parse effective target main.npdm (META + ACI0 Service Access Control)
    const NupFileInfo* npdm_fi = NULL;
    for (u32 i = 0; i < exefs_count; i++) {
        if (strcmp(exefs[i].name, "main.npdm") == 0) {
            npdm_fi = &exefs[i];
            break;
        }
    }
    if (npdm_fi && npdm_fi->size >= 0x80) {
        const size_t rlen = npdm_fi->size < 0x2000 ? (size_t)npdm_fi->size : 0x2000;
        u8* npdm = (u8*)malloc(rlen);
        if (npdm) {
            memset(npdm, 0, rlen);
            if (R_SUCCEEDED(nupReadExefs(nup, npdm_fi, 0, npdm, rlen)) &&
                memcmp(npdm, "META", 4) == 0) {
                caps->target_npdm_valid = true;
                caps->target_npdm_flags = npdm[0x0c];
                caps->target_main_prio = npdm[0x0e];
                caps->target_main_core = npdm[0x0f];
                memcpy(&caps->target_remote_required, npdm + 0x10, 4);
                memcpy(&caps->target_sysres_required, npdm + 0x14, 4);
                memcpy(&caps->target_main_stack_size, npdm + 0x1c, 4);
                memcpy(caps->target_proc_name, npdm + 0x20, 16);
                caps->target_proc_name[16] = '\0';
                caps->is_64bit = (caps->target_npdm_flags & 1) != 0;
                caps->target_declares_vam = (caps->target_sysres_required > 0);
                caps->sysres_covers_declared = (caps->donor_sysres_total >= (u64)caps->target_sysres_required);

                // Parse ACI0 -> SAC (Service Access Control). The service stack is
                // authoritative for patched/homebrew title IDs (for example 05...),
                // which do not encode the original Switch 1 vs Switch 2 ABI.
                caps->target_sac_valid = scan_npdm_sac(
                    npdm, rlen,
                    &caps->target_declares_legacy_stack,
                    &caps->target_declares_sw2_stack,
                    &caps->target_sac_count,
                    caps->target_stack_services,
                    sizeof(caps->target_stack_services),
                    caps->target_sac_services,
                    &caps->target_sac_stored);
                if (caps->target_sac_valid &&
                    nupTargetStackFromTitleId(target_tid) == NUP_STACK_UNKNOWN &&
                    caps->target_declares_legacy_stack != caps->target_declares_sw2_stack) {
                    caps->target_is_switch1 = caps->target_declares_legacy_stack;
                }
            }
            free(npdm);
        }
    }

    caps->platform_stack_match = (caps->donor_is_switch1 == caps->target_is_switch1);

    if (mods) {
        for (u32 m = 0; m < mods->count; m++) {
            const LoadedModule* mod = &mods->mods[m];
            if (strcmp(mod->name, "compat1") == 0) caps->has_compat1 = true;
            if (strcmp(mod->name, "compat2") == 0) caps->has_compat2 = true;
            const u32 fw = mod->nso_base ? *(const u32*)(uintptr_t)mod->nso_base : 0;
            if (fw == 1 && mod->module_object_off) caps->has_modobj20 = true;
        }
        const u64 s5 = elfFindSymbolSkipCompat1(mods, "_ZN2nn4init5StartEmmPFvvES2_S2_");
        const u64 s4 = elfFindSymbolSkipCompat1(mods, "_ZN2nn4init5StartEmmPFvvES2_");
        snprintf(caps->entry_kind, sizeof(caps->entry_kind), "%s",
                 s5 ? "5arg" : (s4 ? "4arg" : "manual"));
    }
}

void nupLogRuntimeCaps(const NupRuntimeCapabilities* c) {
    const u64 donor_free = (c->donor_mem_total > c->donor_mem_used)
                               ? (c->donor_mem_total - c->donor_mem_used) : 0;
    const char* donor_stack = c->donor_is_switch1 ? "LEGACY (0100...)" : "NATIVE_SW2 (0400...)";
    const char* target_stack = c->target_is_switch1 ? "LEGACY (Switch 1 ABI)" : "NATIVE_SW2 (Switch 2 ABI)";
    const char* cpack = (c->has_compat1 && c->has_compat2) ? "ATTACHED (compat1+compat2)"
                      : (!c->target_is_switch1 ? "NOT NEEDED"
                      : "MISSING (Switch 1 ABI target requires legacy 0100 donor)");

    nupLogBufferedf("\n--- HOST / DONOR CAPABILITIES ---\n");
    nupLogBufferedf("  Donor ProgramId:           %016llx\n", (unsigned long long)c->donor_pid);
    nupLogBufferedf("  Platform stack:            %s\n", donor_stack);
    nupLogBufferedf("  Ordinary process memory:   used=0x%llx / total=0x%llx (free=%llu MiB, pre-shrink host heap)\n",
                    (unsigned long long)c->donor_mem_used, (unsigned long long)c->donor_mem_total,
                    (unsigned long long)(donor_free / (1024ULL * 1024ULL)));
    nupLogBufferedf("  System resource capacity:  %llu MiB (0x%llx, used=0x%llx)\n",
                    (unsigned long long)(c->donor_sysres_total / (1024ULL * 1024ULL)),
                    (unsigned long long)c->donor_sysres_total,
                    (unsigned long long)c->donor_sysres_used);
    if (c->donor_remote_valid) {
        nupLogBufferedf("  GPU remote memory:         %llu MiB (0x%llx, used=%llu MiB)\n",
                        (unsigned long long)(c->donor_remote_total / (1024ULL * 1024ULL)),
                        (unsigned long long)c->donor_remote_total,
                        (unsigned long long)(c->donor_remote_used / (1024ULL * 1024ULL)));
    }
    nupLogBufferedf("  VAM enabled:               %s\n", c->vam_capable ? "YES" : "NO");
    nupLogBufferedf("  CompatibilityPack:         %s\n", cpack);

    nupLogBufferedf("\n--- TARGET DECLARATIONS (effective main.npdm) ---\n");
    nupLogBufferedf("  Target ProgramId:          %016llx\n", (unsigned long long)c->target_tid);
    nupLogBufferedf("  Platform stack:            %s\n", target_stack);
    if (c->target_npdm_valid) {
        nupLogBufferedf("  Target main.npdm:          name='%s' flags=0x%02x (64bit=%d, addrspace=%u) prio=%u core=%u stack=0x%x\n",
                        c->target_proc_name, c->target_npdm_flags, c->is_64bit ? 1 : 0,
                        (c->target_npdm_flags >> 1) & 7, c->target_main_prio, c->target_main_core,
                        c->target_main_stack_size);
        nupLogBufferedf("  Declared system resource:  %u MiB (0x%x)\n",
                        c->target_sysres_required / (1024u * 1024u), c->target_sysres_required);
        nupLogBufferedf("  Declared GPU remote mem:   %u MiB (0x%x)\n",
                        c->target_remote_required / (1024u * 1024u), c->target_remote_required);
        if (c->target_sac_valid) {
            nupLogBufferedf("  Declared services (SAC):   %u client services (stack markers: %s)\n",
                            c->target_sac_count,
                            c->target_stack_services[0] ? c->target_stack_services : "none");
        }
    } else {
        nupLogBufferedf("  Target main.npdm:          NOT FOUND / UNREADABLE\n");
    }

    nupLogBufferedf("\n--- COMPATIBILITY NEGOTIATION ---\n");
    nupLogBufferedf("  Platform stack:            %s\n",
                    c->platform_stack_match ? "MATCH"
                    : "MISMATCH [HARD BLOCKER: pair 0100 with 0100 donor, 0400 with 0400 donor]");
    if (c->target_declares_vam && !c->vam_capable) {
        nupLogBufferedf("  VAM availability:          BLOCKER (donor sysres=0; flat fallback active)\n");
    } else if (!c->target_declares_vam && c->vam_capable) {
        nupLogBufferedf("  VAM availability:          PASS (note: nonzero donor enables SDK VAM path)\n");
    } else {
        nupLogBufferedf("  VAM availability:          %s\n", c->vam_capable ? "PASS" : "OFF");
    }
    nupLogBufferedf("  System resource:           RUNTIME-BOUNDED (donor=%llu MiB vs declared=%u MiB)\n",
                    (unsigned long long)(c->donor_sysres_total / (1024ULL * 1024ULL)),
                    c->target_sysres_required / (1024u * 1024u));
    nupLogBufferedf("  Ordinary process memory:   RUNTIME-BOUNDED (pre-shrink free=%llu MiB; host heap reclaimed at handoff)\n",
                    (unsigned long long)(donor_free / (1024ULL * 1024ULL)));
    if (c->donor_remote_valid) {
        const bool less = c->target_npdm_valid && c->donor_remote_total < (u64)c->target_remote_required;
        nupLogBufferedf("  GPU remote memory:         RUNTIME-BOUNDED (donor=%llu MiB, used=%llu MiB vs declared=%u MiB)%s\n",
                        (unsigned long long)(c->donor_remote_total / (1024ULL * 1024ULL)),
                        (unsigned long long)(c->donor_remote_used / (1024ULL * 1024ULL)),
                        c->target_remote_required / (1024u * 1024u),
                        less ? " [DONOR LOWER THAN DECLARED]" : "");
    } else {
        nupLogBufferedf("  GPU remote memory:         RUNTIME-BOUNDED (donor-inherited ceiling)\n");
    }
    nupLogBufferedf("  Service ACL:               DONOR-INHERITED + HEN SM proxy fallback (0x1015 logged)\n");
}
