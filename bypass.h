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

void FUNC_GHOST(void);
void FUNC_GHOST2(void);
void FUNC_GHOST3(void);
void FUNC_GHOST4(void);
void FUNC_GHOST5(void);
void FUNC_GHOST6(void);
void FUNC_GHOST7(void);
void hooked_check(void);
bool hooked_sigcheck1(void);
bool hooked_sigcheck2(void);
bool hooked_sigcheck3(void);

void bypass_init(void);

#ifdef __cplusplus
}
#endif

#endif
