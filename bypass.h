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

bool ActiveCodePatch(void *addr, const void *data, size_t len);
bool DeactiveCodePatch(void *addr, const void *orig_data, size_t len);
void *calc_patch_hash(const void *data, size_t len);
void *find_hook_block(void *addr, size_t len);

void bypass_init(void);

#ifdef __cplusplus
}
#endif

#endif
