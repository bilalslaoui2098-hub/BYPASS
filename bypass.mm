#define CS_OPS_STATUS 0
#define CS_DEBUGGED 0x10000000
extern int proc_pidpath(int, void*, uint32_t);
extern int csops(pid_t, unsigned int, void*, size_t);
#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif
#include "Foundation/Foundation.h"
#include "UIKit/UIKit.h"
#import <objc/runtime.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <sys/mman.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <dlfcn.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <dirent.h>
#import <errno.h>
#import <stdarg.h>
#import <fcntl.h>
#import <unistd.h>
#import <spawn.h>
#import <libkern/OSCacheControl.h>
#include "Security/Security.h"
#include <CommonCrypto/CommonCrypto.h>
#include "bypass.h"
#include "fishhook.h"
#include "sigscan.h"
#include "offsets.h"

bool IgnoreBots = false;
bool IgnoreKnocked = false;
bool OnlyVisibleEnemies = false;

/* =====================================================================
 * 1. Hidden paths / symbols
 * ===================================================================== */

static const char *kHiddenPaths[] = {
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/Applications/Zebra.app",
    "/Applications/Installer.app",
    "/Applications/blackra1n.app",
    "/Applications/FakeCarrier.app",
    "/Applications/Icy.app",
    "/Applications/IntelliScreen.app",
    "/Applications/MxTube.app",
    "/Applications/RockApp.app",
    "/Applications/SBSettings.app",
    "/Applications/WinterBoard.app",
    "/Library/MobileSubstrate",
    "/Library/Frameworks/CydiaSubstrate.framework",
    "/Library/Frameworks/Cephei.framework",
    "/Library/Frameworks/CepheiUI.framework",
    "/Library/Frameworks/CepheiPrefs.framework",
    "/Library/Frameworks/ellekit",
    "/Library/Frameworks/libhooker",
    "/usr/lib/libsubstrate.dylib",
    "/usr/lib/libsubstitute.dylib",
    "/usr/lib/libellekit.dylib",
    "/usr/lib/libhooker.dylib",
    "/usr/lib/libjailbreak.dylib",
    "/usr/lib/librocketbootstrap.dylib",
    "/usr/lib/libapplist.dylib",
    "/usr/lib/TweakInject",
    "/usr/lib/libfrida",
    "/usr/lib/frida",
    "/usr/lib/frida/frida-agent.dylib",
    "/usr/lib/libcycript",
    "/usr/lib/libcycript.dylib",
    "/usr/lib/libcolorpicker.dylib",
    "/usr/libexec/cydia",
    "/usr/libexec/ssh-keysign",
    "/usr/libexec/sftp-server",
    "/usr/sbin/sshd",
    "/usr/sbin/frida-server",
    "/usr/bin/ssh",
    "/usr/bin/ssh-keygen",
    "/usr/bin/frida",
    "/usr/bin/cycript",
    "/usr/local/bin/cycript",
    "/tmp/frida-server",
    "/tmp/cydia.log",
    "/Library/LaunchDaemons/re.frida.server.plist",
    "/Library/LaunchDaemons/com.openssh.sshd.plist",
    "/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
    "/private/var/lib/apt",
    "/private/var/lib/cydia",
    "/private/var/stash",
    "/private/var/tmp/cydia.log",
    "/private/var/mobile/Library/SBSettings/Themes",
    "/var/jailbreak",
    "/var/binpack",
    "/var/lib/apt",
    "/var/lib/cydia",
    "/var/lib/dpkg",
    "/var/lib/dpkg/status",
    "/var/cache/apt",
    "/var/mobile/Library/Preferences/com.saurik.Cydia.plist",
    "/etc/apt",
    "/etc/ssh/sshd_config",
    "/bin/bash",
    "/bin/sh",
    "/var/jb",
    "/var/jb/usr",
    "/var/jb/bin",
    "/var/jb/Library",
    "/var/jb/Applications",
    "/var/jb/usr/lib",
    "/var/jb/usr/bin",
    "/var/jb/usr/sbin",
    "/var/jb/var",
    "/var/jb/basebin",
    "/var/jb/.procursus",
    "/var/jb/.installed_odyssey",
    "/var/jb/.installed_taurine",
    "/var/jb/.installed_xina",
    "/var/jb/.installed_dopamine",
    "/var/jb/.installed_serotonin",
    "/.procursus",
    "/.bootstrapped",
    "/.bootstrapped_electra",
    "/.installed_unc0ver",
    "/.installed_taurine",
    "/.installed_odyssey",
    "/.installed_checkra1n",
    "/.installed_palera1n",
    "/.installed_xina",
    "/.installed_dopamine",
    "/.installed_serotonin",
    "/.jbroot",
    "/var/containers/Bundle/Application/.jbroot",
    "/var/containers/Bundle/Application/.jbroot-",
    "/jbroot",
    "/.cydia_no_stash",
    "/.tap_installed",
    "/var/mobile/Library/Preferences/com.opa334.trollstore",
    "/var/mobile/Library/Preferences/com.opa334.Dopamine.plist",
    "/var/mobile/Library/Preferences/com.opa334.TrollStore.plist",
    "/var/mobile/Library/Preferences/org.coolstar.sileo.plist",
    "/var/mobile/Library/Preferences/com.sileo.plist",
    "/var/containers/Bundle/tweaksupport",
    "/var/containers/Bundle/Application/tweaksupport",
    "/private/preboot/jb",
    "/private/preboot/odyssey",
    "/private/preboot/checkra1n",
    "/private/preboot/taurine",
    "/private/preboot/dopamine",
    "/private/preboot/unc0ver",
    "/private/preboot/palera1n",
    "/private/preboot/xina",
    "/var/tmp/.jailbroken",
    "/var/tmp/.installed_palera1n",
    "/var/tmp/.installed_checkra1n",
    "/var/tmp/.installed_trollstore",
    "/usr/libexec/sshd-keygen-wrapper",
    "/usr/share/jailbreak",
    "/etc/dpkg",
    "/etc/apt/sources.list.d",
    "/etc/profile.d",
    "/etc/profile.d/sileo.sh",
    "/etc/zshrc",
    "/etc/bashrc",
    "/private/etc/apt",
    "/private/etc/ssh",
    "/private/etc/profile.d",
    NULL
};

static const char *kHiddenSymbols[] = {
    "frida", "frida_agent_main", "frida_gadget",
    "MSHookFunction", "MSHookMessageEx", "MSFindSymbol",
    "MSGetImageByName", "MSSetHook",
    "CydiaSubstrate", "MobileSubstrate", "substrate",
    "substitute", "ellekit", "libhooker",
    "cephei", "Activator", "rocketbootstrap",
    "libcolorpicker", "TweakInject",
    "jbroot", "libkrw", "libkfd", "libdimentio",
    "libsandy", "Sandbox_extension_consume",
    "libjailbreak", "jailbreak",
    "gum_", "gadget",
    NULL
};

static bool path_is_hidden(const char *p) {
    if (!p) return false;
    for (int i = 0; kHiddenPaths[i]; i++)
        if (strstr(p, kHiddenPaths[i])) return true;
    return false;
}

static bool sym_is_hidden(const char *s) {
    if (!s) return false;
    for (int i = 0; kHiddenSymbols[i]; i++)
        if (strstr(s, kHiddenSymbols[i])) return true;
    return false;
}

/* =====================================================================
 * 2. fishhook layer
 * ===================================================================== */

static FILE *(*orig_fopen)(const char *, const char *);
static FILE *my_fopen(const char *p, const char *m) {
    if (path_is_hidden(p)) { errno = ENOENT; return NULL; }
    return orig_fopen(p, m);
}

static int (*orig_stat)(const char *, struct stat *);
static int my_stat(const char *p, struct stat *b) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    return orig_stat(p, b);
}

static int (*orig_lstat)(const char *, struct stat *);
static int my_lstat(const char *p, struct stat *b) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    return orig_lstat(p, b);
}

static int (*orig_access)(const char *, int);
static int my_access(const char *p, int m) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    return orig_access(p, m);
}

static int (*orig_statfs)(const char *, struct statfs *);
static int my_statfs(const char *p, struct statfs *b) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    return orig_statfs(p, b);
}

static DIR *(*orig_opendir)(const char *);
static DIR *my_opendir(const char *p) {
    if (path_is_hidden(p)) { errno = ENOENT; return NULL; }
    return orig_opendir(p);
}

static struct dirent *(*orig_readdir)(DIR *);
static struct dirent *my_readdir(DIR *d) {
    struct dirent *e;
    while ((e = orig_readdir(d)) != NULL)
        if (!path_is_hidden(e->d_name)) return e;
    return NULL;
}

static int (*orig_closedir)(DIR *);
static int my_closedir(DIR *d) { return orig_closedir(d); }

static void *(*orig_dlsym)(void *, const char *);
static void *my_dlsym(void *h, const char *s) {
    if (sym_is_hidden(s)) return NULL;
    return orig_dlsym(h, s);
}

static void *(*orig_dlopen)(const char *, int);
static void *my_dlopen(const char *p, int f) {
    if (sym_is_hidden(p)) return NULL;
    return orig_dlopen(p, f);
}

static int (*orig_open)(const char *, int, ...);
static int my_open(const char *p, int f, ...) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    mode_t mode = 0;
    if (f & O_CREAT) {
        va_list ap; va_start(ap, f);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return orig_open(p, f, mode);
}

static int (*orig_openat)(int, const char *, int, ...);
static int my_openat(int d, const char *p, int f, ...) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    mode_t mode = 0;
    if (f & O_CREAT) {
        va_list ap; va_start(ap, f);
        mode = va_arg(ap, mode_t);
        va_end(ap);
    }
    return orig_openat(d, p, f, mode);
}

static int (*orig_fcntl)(int, int, ...);
static int my_fcntl(int fd, int cmd, ...) {
    va_list ap; va_start(ap, cmd);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    return orig_fcntl(fd, cmd, arg);
}

/* =====================================================================
 * 3. sysctl ? strip P_TRACED
 * ===================================================================== */


static char *(*orig_getenv)(const char *);
static char *my_getenv(const char *name) {
    if (name && (strstr(name, "DYLD_") || strstr(name, "JAIL") || strstr(name, "JB"))) return NULL;
    return orig_getenv(name);
}

static ssize_t (*orig_readlink)(const char *, char *, size_t);
static ssize_t my_readlink(const char *p, char *b, size_t s) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    return orig_readlink(p, b, s);
}

static char *(*orig_realpath)(const char *, char *);
static char *my_realpath(const char *p, char *r) {
    if (path_is_hidden(p)) { errno = ENOENT; return NULL; }
    return orig_realpath(p, r);
}

static int (*orig_fstatat)(int, const char *, struct stat *, int);
static int my_fstatat(int d, const char *p, struct stat *b, int f) {
    if (path_is_hidden(p)) { errno = ENOENT; return -1; }
    return orig_fstatat(d, p, b, f);
}

static int (*orig_dladdr)(const void *, Dl_info *);
static int my_dladdr(const void *a, Dl_info *i) {
    int r = orig_dladdr(a, i);
    if (r && i && i->dli_fname && path_is_hidden(i->dli_fname)) return 0;
    return r;
}

static int (*orig_proc_pidpath)(int, void *, uint32_t);
static int my_proc_pidpath(int pid, void *buf, uint32_t sz) {
    int r = orig_proc_pidpath(pid, buf, sz);
    if (r > 0 && buf && path_is_hidden((const char*)buf)) return 0;
    return r;
}

static int (*orig_csops)(pid_t, unsigned int, void *, size_t);
static int my_csops(pid_t pid, unsigned int ops, void *ua, size_t us) {
    int r = orig_csops(pid, ops, ua, us);
    if (r == 0 && ops == CS_OPS_STATUS && ua && us >= sizeof(uint32_t)) {
        uint32_t *flags = (uint32_t *)ua;
        *flags &= ~CS_DEBUGGED;
    }
    return r;
}
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t);
static int my_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                     void *newp, size_t newlen) {
    if (name && namelen >= 2) {
        if (name[0] == CTL_KERN && name[1] == KERN_PROC) {
            int r = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
            if (r == 0 && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
                struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
                kp->kp_proc.p_flag &= ~P_TRACED;
            }
            return r;
        }
    }
    return orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
}

/* =====================================================================
 * 4. fork / posix_spawn / ptrace
 * ===================================================================== */

static int (*orig_fork)(void);
static int my_fork(void) {
    errno = ENOSYS;
    return -1;
}

static int (*orig_posix_spawn)(pid_t *, const char *,
                               const posix_spawn_file_actions_t *,
                               const posix_spawnattr_t *,
                               char *const[], char *const[]);
static int my_posix_spawn(pid_t *pid, const char *path,
                          const posix_spawn_file_actions_t *fa,
                          const posix_spawnattr_t *attr,
                          char *const argv[], char *const envp[]) {
    if (path && (path_is_hidden(path) || strstr(path, "sshd") ||
                 strstr(path, "frida") || strstr(path, "cycript")))
        return ENOENT;
    return orig_posix_spawn(pid, path, fa, attr, argv, envp);
}

static long (*orig_ptrace)(int request, pid_t pid, caddr_t addr, int data);
static long my_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    if (request == PT_DENY_ATTACH) return -1;
    return orig_ptrace(request, pid, addr, data);
}

/* =====================================================================
 * 5. dyld image enumeration ? hide injected dylibs
 * ===================================================================== */

static uint32_t (*orig_dyld_image_count)(void);
static const char *(*orig_dyld_get_image_name)(uint32_t);
static const struct mach_header *(*orig_dyld_get_image_header)(uint32_t);

static bool image_name_is_hidden(const char *n) {
    if (!n) return false;
    return sym_is_hidden(n) || strstr(n, "Substrate") || strstr(n, "substrate");
}

static uint32_t my_dyld_image_count(void) { return orig_dyld_image_count(); }

static const char *my_dyld_get_image_name(uint32_t idx) {
    const char *n = orig_dyld_get_image_name(idx);
    if (image_name_is_hidden(n)) return "";
    return n;
}

static const struct mach_header *my_dyld_get_image_header(uint32_t idx) {
    const char *n = orig_dyld_get_image_name(idx);
    if (image_name_is_hidden(n)) return NULL;
    return orig_dyld_get_image_header(idx);
}

/* =====================================================================
 * 6. ObjC file/device swizzles
 * ===================================================================== */

static IMP orig_fileExists;
static BOOL my_fileExistsAtPath(id self, SEL _cmd, NSString *p) {
    if (p && path_is_hidden([p UTF8String])) return NO;
    return ((BOOL (*)(id, SEL, NSString *))orig_fileExists)(self, _cmd, p);
}

static IMP orig_fileExistsIsDir;
static BOOL my_fileExistsIsDir(id self, SEL _cmd, NSString *p, BOOL *isDir) {
    if (p && path_is_hidden([p UTF8String])) {
        if (isDir) *isDir = NO;
        return NO;
    }
    return ((BOOL (*)(id, SEL, NSString *, BOOL *))orig_fileExistsIsDir)(self, _cmd, p, isDir);
}

static IMP orig_contentsOfDir;
static NSArray *my_contentsOfDir(id self, SEL _cmd, NSString *p, NSError **err) {
    if (p && path_is_hidden([p UTF8String])) {
        if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    return ((NSArray *(*)(id, SEL, NSString *, NSError **))orig_contentsOfDir)(self, _cmd, p, err);
}

static IMP orig_dataWithContents;
static id my_dataWithContents(id self, SEL _cmd, NSString *p, NSUInteger m, NSError **e) {
    if (p && path_is_hidden([p UTF8String])) return nil;
    return ((id (*)(id, SEL, NSString *, NSUInteger, NSError **))orig_dataWithContents)(self, _cmd, p, m, e);
}

static IMP orig_dataWithContentsSimple;
static id my_dataWithContentsSimple(id self, SEL _cmd, NSString *p) {
    if (p && path_is_hidden([p UTF8String])) return nil;
    return ((id (*)(id, SEL, NSString *))orig_dataWithContentsSimple)(self, _cmd, p);
}

static IMP orig_dictWithContents;
static id my_dictWithContents(id self, SEL _cmd, NSString *p) {
    if (p && path_is_hidden([p UTF8String])) return nil;
    return ((id (*)(id, SEL, NSString *))orig_dictWithContents)(self, _cmd, p);
}

static IMP orig_stringWithContents;
static id my_stringWithContents(id self, SEL _cmd, NSString *p, NSError **e) {
    if (p && path_is_hidden([p UTF8String])) return nil;
    return ((id (*)(id, SEL, NSString *, NSError **))orig_stringWithContents)(self, _cmd, p, e);
}

static IMP orig_stringWithContentsEnc;
static id my_stringWithContentsEnc(id self, SEL _cmd, NSString *p, NSUInteger enc, NSError **e) {
    if (p && path_is_hidden([p UTF8String])) return nil;
    return ((id (*)(id, SEL, NSString *, NSUInteger, NSError **))orig_stringWithContentsEnc)(self, _cmd, p, enc, e);
}

static IMP orig_checkResourceIsReachable;
static BOOL my_checkResourceIsReachable(id self, SEL _cmd, NSError **err) {
    NSURL *url = (NSURL *)self;
    NSString *p = [url path];
    if (p && path_is_hidden([p UTF8String])) return NO;
    return ((BOOL (*)(id, SEL, NSError **))orig_checkResourceIsReachable)(self, _cmd, err);
}

static IMP orig_buildVersion;
static NSString *my_buildVersion(id self, SEL _cmd) { return @"20G75"; }
static IMP orig_systemVersion;
static NSString *my_systemVersion(id self, SEL _cmd) { return @"16.6.1"; }
static IMP orig_deviceName;
static NSString *my_deviceName(id self, SEL _cmd) { return @"iPhone"; }
static IMP orig_identifierForVendor;
static NSUUID *my_identifierForVendor(id self, SEL _cmd) {
    static NSUUID *fixed = nil;
    if (!fixed) fixed = [[NSUUID alloc] initWithUUIDString:@"00000000-0000-4000-8000-000000000000"];
    return fixed;
}

static IMP orig_opSysVersion;
static NSOperatingSystemVersion my_opSysVersion(id self, SEL _cmd) {
    NSOperatingSystemVersion v;
    v.majorVersion = 16; v.minorVersion = 6; v.patchVersion = 1;
    return v;
}

/* =====================================================================
 * 7. Anti-cheat ObjC selector hooks
 * ===================================================================== */

static uint64_t my_calculateV2SanityFlags(id self, SEL _cmd,
                                          BOOL isSimulator,
                                          BOOL isDevBuild,
                                          BOOL isJailBroken,
                                          BOOL isCounterValid,
                                          BOOL isDebuggerAttached) {
    return 0;
}

static BOOL my_isJailbroken(id self, SEL _cmd, BOOL skipAdvanced) { return NO; }
static BOOL my_isIntegrityEnabled(id self, SEL _cmd) { return NO; }

static BOOL my_isJailbroken_noarg(id self, SEL _cmd)           { return NO; }
static BOOL my_isRooted(id self, SEL _cmd)                     { return NO; }
static BOOL my_isDebuggerAttached(id self, SEL _cmd)           { return NO; }
static BOOL my_amIBeingDebugged(id self, SEL _cmd)             { return NO; }
static BOOL my_isDebugged(id self, SEL _cmd)                   { return NO; }
static BOOL my_isEmulator(id self, SEL _cmd)                   { return NO; }
static BOOL my_isSimulator(id self, SEL _cmd)                  { return NO; }
static BOOL my_isDevBuild(id self, SEL _cmd)                   { return NO; }
static BOOL my_isTampered(id self, SEL _cmd)                   { return NO; }
static BOOL my_isHooked(id self, SEL _cmd)                     { return NO; }
static BOOL my_isCheatDetected(id self, SEL _cmd)              { return NO; }
static BOOL my_isFridaDetected(id self, SEL _cmd)              { return NO; }
static BOOL my_isSubstrateDetected(id self, SEL _cmd)          { return NO; }

static void hook_objc_selector(const char *selName, IMP newImp) {
    SEL sel = sel_registerName(selName);
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    for (unsigned int i = 0; i < count; i++) {
        Method m = class_getInstanceMethod(classes[i], sel);
        if (m) method_setImplementation(m, newImp);
    }
    free(classes);
}

/* =====================================================================
 * 8. C-symbol hooks: GGP_getFFSecurityInfo
 * ===================================================================== */

typedef void *(*getFFSecurityInfo_t)(void);
static getFFSecurityInfo_t orig_GGP_getFFSecurityInfo = NULL;
static void *my_GGP_getFFSecurityInfo(id self, SEL _cmd) {
    static char zeros[SECURITY_INFO_STRUCT_SIZE] = {0};
    return zeros;
}

static const char *kSecurityInfoSymbols[] = {
    "_GGP_getFFSecurityInfo",
    "_GGP_getFFSecurityInfo2",
    "_GGP_getSecurityInfo",
    "_FF_getSecurityInfo",
    "_getFFSecurityInfo",
    NULL
};

static int hook_security_info_symbols(void) {
    int hooked = 0;
    for (int i = 0; kSecurityInfoSymbols[i]; i++) {
        void *sym = dlsym(RTLD_DEFAULT, kSecurityInfoSymbols[i]);
        if (!sym) continue;
        orig_GGP_getFFSecurityInfo = (getFFSecurityInfo_t)sym;
        void *target = (void *)my_GGP_getFFSecurityInfo;
        if (ActiveCodePatch(sym, &target, sizeof(target))) hooked++;
    }
    return hooked;
}

/* =====================================================================
 * 9. Code patch helpers
 * ===================================================================== */

static bool mprotect_region(void *addr, size_t len, int prot) {
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)(PAGE_SIZE - 1);
    size_t span = ((uintptr_t)addr - page) + len;
    kern_return_t kr = vm_protect(mach_task_self(), page, span, false, prot);
    return kr == KERN_SUCCESS;
}

bool ActiveCodePatch(void *addr, const void *data, size_t len) {
    if (!addr || !data || !len) return false;
    if (!mprotect_region(addr, len, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)) return false;
    memcpy(addr, data, len);
    sys_icache_invalidate(addr, len);
    mprotect_region(addr, len, VM_PROT_READ | VM_PROT_EXECUTE);
    return true;
}

bool DeactiveCodePatch(void *addr, const void *orig, size_t len) {
    return ActiveCodePatch(addr, orig, len);
}

void *calc_patch_hash(const void *data, size_t len) {
    if (!data || !len) return NULL;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data, (CC_LONG)len, digest);
    void *out = malloc(CC_SHA256_DIGEST_LENGTH);
    if (out) memcpy(out, digest, CC_SHA256_DIGEST_LENGTH);
    return out;
}

void *find_hook_block(void *addr, size_t len) {
    (void)len;
    return addr;
}

/* =====================================================================
 * 10. Ghost / sigcheck exports
 * ===================================================================== */

void FUNC_GHOST(void)  {}
void FUNC_GHOST2(void) {}
void FUNC_GHOST3(void) {}
void FUNC_GHOST4(void) {}
void FUNC_GHOST5(void) {}
void FUNC_GHOST6(void) {}
void FUNC_GHOST7(void) {}
void hooked_check(void) {}
bool hooked_sigcheck1(void) { return true; }
bool hooked_sigcheck2(void) { return true; }
bool hooked_sigcheck3(void) { return true; }

/* =====================================================================
 * 11. New public API
 * ===================================================================== */

void *bypass_resolve(const char *symbol, const char *pattern) {
    if (symbol) {
        void *p = dlsym(RTLD_DEFAULT, symbol);
        if (p) return p;
    }
    if (pattern) {
        uintptr_t addr = sigscan_main_image(pattern);
        if (addr) return (void *)addr;
    }
    return NULL;
}

bool bypass_patch_offset(uint64_t offset, const void *data, size_t len, void *orig_out) {
    if (!offset || !data || !len) return false;
    uintptr_t slide = _dyld_get_image_vmaddr_slide(0);
    void *target = (void *)(slide + offset);
    if (orig_out) memcpy(orig_out, target, len);
    return ActiveCodePatch(target, data, len);
}

static int g_status_paths   = 0;
static int g_status_syms    = 0;
static int g_status_ac      = 0;
static int g_status_secinfo = 0;

void bypass_dump_status(void) {
    printf("[bypass] fishhook paths=%d syms=%d ac_hooks=%d secinfo=%d\n",
           g_status_paths, g_status_syms, g_status_ac, g_status_secinfo);
}

/* =====================================================================
 * 12. Install
 * ===================================================================== */

static void hook_anticheat_selectors(void) {
    hook_objc_selector("calculateV2SanityFlagsWithIsSimulator:isDevBuild:isJailBroken:isCounterValid:isDebuggerAttached:",
                       (IMP)my_calculateV2SanityFlags);
    hook_objc_selector("isJailbrokenWithSkipAdvancedJailbreakValidation:", (IMP)my_isJailbroken);
    hook_objc_selector("isJailbrokenWithSkipAdvancedJailbreakValidation",  (IMP)my_isJailbroken);
    hook_objc_selector("isIntegrityEnabled", (IMP)my_isIntegrityEnabled);

    hook_objc_selector("isJailbroken",         (IMP)my_isJailbroken_noarg);
    hook_objc_selector("isRooted",             (IMP)my_isRooted);
    hook_objc_selector("isDebuggerAttached",   (IMP)my_isDebuggerAttached);
    hook_objc_selector("amIBeingDebugged",     (IMP)my_amIBeingDebugged);
    hook_objc_selector("isDebugged",           (IMP)my_isDebugged);
    hook_objc_selector("isEmulator",           (IMP)my_isEmulator);
    hook_objc_selector("isSimulator",          (IMP)my_isSimulator);
    hook_objc_selector("isDevBuild",           (IMP)my_isDevBuild);
    hook_objc_selector("isTampered",           (IMP)my_isTampered);
    hook_objc_selector("isHooked",             (IMP)my_isHooked);
    hook_objc_selector("isCheatDetected",      (IMP)my_isCheatDetected);
    hook_objc_selector("isFridaDetected",      (IMP)my_isFridaDetected);
    hook_objc_selector("isSubstrateDetected",  (IMP)my_isSubstrateDetected);
    hook_objc_selector("GGP_getFFSecurityInfo", (IMP)my_GGP_getFFSecurityInfo);
    hook_objc_selector("GGP_getFFSecurityInfo", (IMP)my_GGP_getFFSecurityInfo);
}

void bypass_rehook(void) {
    hook_anticheat_selectors();
    hook_security_info_symbols();
}

void bypass_init(void) {
    Class NSFileManager = objc_getClass("NSFileManager");
    if (NSFileManager) {
        Method m = class_getInstanceMethod(NSFileManager, sel_registerName("fileExistsAtPath:"));
        if (m) orig_fileExists = method_setImplementation(m, (IMP)my_fileExistsAtPath);
        m = class_getInstanceMethod(NSFileManager, sel_registerName("fileExistsAtPath:isDirectory:"));
        if (m) orig_fileExistsIsDir = method_setImplementation(m, (IMP)my_fileExistsIsDir);
        m = class_getInstanceMethod(NSFileManager, sel_registerName("contentsOfDirectoryAtPath:error:"));
        if (m) orig_contentsOfDir = method_setImplementation(m, (IMP)my_contentsOfDir);
    }

    Class NSData = objc_getClass("NSData");
    if (NSData) {
        Method m = class_getInstanceMethod(NSData, sel_registerName("dataWithContentsOfFile:options:error:"));
        if (m) orig_dataWithContents = method_setImplementation(m, (IMP)my_dataWithContents);
        m = class_getInstanceMethod(NSData, sel_registerName("dataWithContentsOfFile:"));
        if (m) orig_dataWithContentsSimple = method_setImplementation(m, (IMP)my_dataWithContentsSimple);
    }

    Class NSDictionary = objc_getClass("NSDictionary");
    if (NSDictionary) {
        Method m = class_getInstanceMethod(NSDictionary, sel_registerName("dictionaryWithContentsOfFile:"));
        if (m) orig_dictWithContents = method_setImplementation(m, (IMP)my_dictWithContents);
    }

    Class NSString = objc_getClass("NSString");
    if (NSString) {
        Method m = class_getInstanceMethod(NSString, sel_registerName("stringWithContentsOfFile:error:"));
        if (m) orig_stringWithContents = method_setImplementation(m, (IMP)my_stringWithContents);
        m = class_getInstanceMethod(NSString, sel_registerName("stringWithContentsOfFile:encoding:error:"));
        if (m) orig_stringWithContentsEnc = method_setImplementation(m, (IMP)my_stringWithContentsEnc);
    }

    Class NSURL = objc_getClass("NSURL");
    if (NSURL) {
        Method m = class_getInstanceMethod(NSURL, sel_registerName("checkResourceIsReachableAndReturnError:"));
        if (m) orig_checkResourceIsReachable = method_setImplementation(m, (IMP)my_checkResourceIsReachable);
    }

    Class UIDevice = objc_getClass("UIDevice");
    if (UIDevice) {
        Method m = class_getInstanceMethod(UIDevice, sel_registerName("buildVersion"));
        if (m) orig_buildVersion = method_setImplementation(m, (IMP)my_buildVersion);
        m = class_getInstanceMethod(UIDevice, sel_registerName("systemVersion"));
        if (m) orig_systemVersion = method_setImplementation(m, (IMP)my_systemVersion);
        m = class_getInstanceMethod(UIDevice, sel_registerName("name"));
        if (m) orig_deviceName = method_setImplementation(m, (IMP)my_deviceName);
        m = class_getInstanceMethod(UIDevice, sel_registerName("identifierForVendor"));
        if (m) orig_identifierForVendor = method_setImplementation(m, (IMP)my_identifierForVendor);
    }

    Class NSProcessInfo = objc_getClass("NSProcessInfo");
    if (NSProcessInfo) {
        Method m = class_getInstanceMethod(NSProcessInfo, sel_registerName("operatingSystemVersion"));
        if (m) orig_opSysVersion = method_setImplementation(m, (IMP)my_opSysVersion);
    }

    struct rebinding rebinds[] = {
        {(const char*)"fopen",   (void*)my_fopen,    (void **)&orig_fopen},
        {(const char*)"stat",    (void*)my_stat,     (void **)&orig_stat},
        {(const char*)"lstat",   (void*)my_lstat,    (void **)&orig_lstat},
        {(const char*)"access",  (void*)my_access,   (void **)&orig_access},
        {(const char*)"statfs",  (void*)my_statfs,   (void **)&orig_statfs},
        {(const char*)"open",    (void*)my_open,     (void **)&orig_open},
        {(const char*)"openat",  (void*)my_openat,   (void **)&orig_openat},
        {(const char*)"opendir", (void*)my_opendir,  (void **)&orig_opendir},
        {(const char*)"readdir", (void*)my_readdir,  (void **)&orig_readdir},
        {(const char*)"closedir",(void*)my_closedir, (void **)&orig_closedir},
        {(const char*)"dlsym",   (void*)my_dlsym,    (void **)&orig_dlsym},
        {(const char*)"dlopen",  (void*)my_dlopen,   (void **)&orig_dlopen},
        {(const char*)"fcntl",   (void*)my_fcntl,    (void **)&orig_fcntl},
        {(const char*)"getenv", (void*)my_getenv, (void **)&orig_getenv},
        {(const char*)"readlink", (void*)my_readlink, (void **)&orig_readlink},
        {(const char*)"realpath", (void*)my_realpath, (void **)&orig_realpath},
        {(const char*)"fstatat", (void*)my_fstatat, (void **)&orig_fstatat},
        {(const char*)"dladdr", (void*)my_dladdr, (void **)&orig_dladdr},
        {(const char*)"proc_pidpath", (void*)my_proc_pidpath, (void **)&orig_proc_pidpath},
        {(const char*)"csops", (void*)my_csops, (void **)&orig_csops},

        {(const char*)"sysctl",  (void*)my_sysctl,   (void **)&orig_sysctl},
        {(const char*)"fork",    (void*)my_fork,     (void **)&orig_fork},
        {(const char*)"posix_spawn", (void*)my_posix_spawn, (void **)&orig_posix_spawn},
        {(const char*)"ptrace",  (void*)my_ptrace,   (void **)&orig_ptrace},
        {(const char*)"_dyld_image_count", (void*)my_dyld_image_count, (void **)&orig_dyld_image_count},
        {(const char*)"_dyld_get_image_name", (void*)my_dyld_get_image_name, (void **)&orig_dyld_get_image_name},
        {(const char*)"_dyld_get_image_header", (void*)my_dyld_get_image_header, (void **)&orig_dyld_get_image_header},
    };
    rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));

    g_status_paths = 1;
    g_status_syms  = 1;

    hook_anticheat_selectors();
    g_status_secinfo = hook_security_info_symbols();
}

__attribute__((constructor))
static void __bypass_ctor(void) {
    bypass_init();
}