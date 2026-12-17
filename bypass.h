#ifndef BYPASS_H
#define BYPASS_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

extern bool IgnoreBots;
extern bool IgnoreKnocked;
extern bool OnlyVisibleEnemies;

/* --- original API (preserved) --- */
bool ActiveCodePatch(void *addr, const void *data, size_t len);
bool DeactiveCodePatch(void *addr, const void *orig_data, size_t len);
void *calc_patch_hash(const void *data, size_t len);
void *find_hook_block(void *addr, size_t len);
bool hooked_sigcheck1(void);
bool hooked_sigcheck2(void);
bool hooked_sigcheck3(void);

void bypass_init(void);

/* --- new API --- */

/* Force re-run the anti-cheat hook pass. Call after loading FF modules. */
void bypass_rehook(void);

/* Resolve a function pointer via symbol, then pattern-scan fallback.
   `pattern` may be NULL to skip scanning. Returns 0 on failure. */
void *bypass_resolve(const char *symbol, const char *pattern);

/* Install a code patch at an offset relative to main image base.
   Returns true on success. `orig_out` receives the original bytes. */
bool bypass_patch_offset(uint64_t offset, const void *data, size_t len, void *orig_out);

/* Diagnostics: dump what got hooked / what failed. */
void bypass_dump_status(void);

#ifdef __cplusplus
}
#endif

#endif