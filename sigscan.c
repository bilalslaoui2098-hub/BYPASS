#include "sigscan.h"
#include <string.h>
#include <ctype.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdio.h>

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_pattern(const char *pattern, uint8_t *bytes, uint8_t *mask, int max) {
    int n = 0;
    const char *p = pattern;
    while (*p && n < max) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;
        if (*p == '?') {
            bytes[n] = 0; mask[n] = 0;
            p++;
            if (*p == '?') p++;
        } else {
            int hi = hexval(p[0]);
            int lo = p[1] ? hexval(p[1]) : -1;
            if (hi < 0 || lo < 0) return -1;
            bytes[n] = (uint8_t)((hi << 4) | lo);
            mask[n] = 0xFF;
            p += 2;
        }
        n++;
    }
    return n;
}

uintptr_t sigscan_range(const void *base, size_t size, const char *pattern) {
    uint8_t bytes[256], mask[256];
    int plen = parse_pattern(pattern, bytes, mask, 256);
    if (plen <= 0) return 0;

    const uint8_t *buf = (const uint8_t *)base;
    if (size < (size_t)plen) return 0;
    size_t end = size - (size_t)plen;

    for (size_t i = 0; i <= end; i++) {
        int ok = 1;
        for (int j = 0; j < plen; j++) {
            if (mask[j] && buf[i + j] != bytes[j]) { ok = 0; break; }
        }
        if (ok) return (uintptr_t)(buf + i);
    }
    return 0;
}

static int image_range(const char *name, const void **out_base, size_t *out_size) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *iname = _dyld_get_image_name(i);
        if (!iname) continue;
        if (name) {
            if (!strstr(iname, name)) continue;
        } else {
            if (i != 0) continue;
        }
        const struct mach_header *hdr = _dyld_get_image_header(i);
        if (!hdr) continue;

        int is64 = (hdr->magic == MH_MAGIC_64);
        size_t hdrsize = is64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header);
        const uint8_t *cur = (const uint8_t *)hdr + hdrsize;
        size_t total = 0;

        for (uint32_t c = 0; c < hdr->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cur;
            if (lc->cmd == LC_SEGMENT_64 && is64) {
                const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
                if (strcmp(sc->segname, "__TEXT") == 0) total = (size_t)sc->vmsize;
            } else if (lc->cmd == LC_SEGMENT && !is64) {
                const struct segment_command *sc = (const struct segment_command *)lc;
                if (strcmp(sc->segname, "__TEXT") == 0) total = (size_t)sc->vmsize;
            }
            cur += lc->cmdsize;
        }

        if (total) {
            *out_base = (const void *)hdr;
            *out_size = total;
            return 0;
        }
        *out_base = (const void *)hdr;
        *out_size = 0x1000000;
        return 0;
    }
    return -1;
}

uintptr_t sigscan_main_image(const char *pattern) {
    const void *base = NULL; size_t size = 0;
    if (image_range(NULL, &base, &size) != 0) return 0;
    return sigscan_range(base, size, pattern);
}

uintptr_t sigscan_image(const char *image_name, const char *pattern) {
    const void *base = NULL; size_t size = 0;
    if (image_range(image_name, &base, &size) != 0) return 0;
    return sigscan_range(base, size, pattern);
}