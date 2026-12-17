#ifndef SIGSCAN_H
#define SIGSCAN_H

#include <stdint.h>
#include <stddef.h>

/*
 * Pattern scanner over a Mach-O image in memory.
 *
 * Pattern format: space-separated hex bytes, '?' wildcard.
 *   "48 8B 05 ?? ?? ?? ?? C3"
 *
 * All functions return 0 when no match is found.
 */

uintptr_t sigscan_range(const void *base, size_t size, const char *pattern);
uintptr_t sigscan_main_image(const char *pattern);
uintptr_t sigscan_image(const char *image_name, const char *pattern);

#endif /* SIGSCAN_H */