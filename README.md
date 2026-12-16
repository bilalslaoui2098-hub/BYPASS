# bypass.a reimplementation

iOS arm64 static library. Hides jailbreak paths/symbols and spoofs device version info.

## Build (macOS + Xcode CLI tools)

    bash build.sh

Output: `bypass.a`

## Build (GitHub Actions)

Push folder to a repo — workflow at .github/workflows/build.yml builds on macos-latest and uploads bypass.a as artifact.

## Exported API

- `bool IgnoreBots`
- `bool IgnoreKnocked`
- `bool OnlyVisibleEnemies`
- `ActiveCodePatch(void*, const void*, size_t)`
- `DeactiveCodePatch(void*, const void*, size_t)`
- `calc_patch_hash(const void*, size_t)`
- `find_hook_block(void*, size_t)`
- `FUNC_GHOST` ... `FUNC_GHOST7`
- `hooked_sigcheck1/2/3`
- `hooked_check`
- `bypass_init` (called automatically via constructor)

## Add more hidden paths / symbols

Edit `kHiddenPaths[]` and `kHiddenSymbols[]` in `bypass.mm`.
