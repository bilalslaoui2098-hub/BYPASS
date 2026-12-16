#include "Foundation/Foundation.h"
#include "UIKit/UIKit.h"
#import <objc/runtime.h>
#import <mach/mach.h>
#import <sys/mman.h>
#import <dlfcn.h>
#import <string.h>
#import <stdio.h>
#import <stdlib.h>
#import <dirent.h>
#import <errno.h>
#import <stdarg.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <libkern/OSCacheControl.h>
#include "Security/Security.h"
#include <CommonCrypto/CommonCrypto.h>
#include "bypass.h"
#include "fishhook.h"

bool IgnoreBots = false;
bool IgnoreKnocked = false;
bool OnlyVisibleEnemies = false;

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
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/Library/MobileSubstrate/DynamicLibraries",
    "/Library/Frameworks/CydiaSubstrate.framework",
    "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
    "/Library/Frameworks/Cephei.framework",
    "/Library/Frameworks/CepheiUI.framework",
    "/Library/Frameworks/CepheiPrefs.framework",
    "/Library/Frameworks/substrate",
    "/Library/Frameworks/Substrate",
    "/Library/Frameworks/substitute",
    "/Library/Frameworks/ellekit",
    "/Library/Frameworks/libhooker",
    "/usr/lib/libsubstrate.dylib",
    "/usr/lib/libsubstitute.dylib",
    "/usr/lib/libellekit.dylib",
    "/usr/lib/libhooker.dylib",
    "/usr/lib/libjailbreak.dylib",
    "/usr/lib/libfrida",
    "/usr/lib/frida",
    "/usr/lib/frida/frida-agent.dylib",
    "/usr/lib/libcycript",
    "/usr/lib/libcycript.dylib",
    "/usr/lib/libcolorpicker.dylib",
    "/usr/lib/librocketbootstrap.dylib",
    "/usr/lib/libapplist.dylib",
    "/usr/lib/TweakInject",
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
    "/private/var/lib/apt",
    "/private/var/lib/apt/",
    "/private/var/lib/cydia",
    "/private/var/stash",
    "/private/var/tmp/cydia.log",
    "/private/var/mobile/Library/SBSettings/Themes",
    "/var/jailbreak",
    "/var/jb",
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
    "/tmp/frida-server",
    "/tmp/cydia.log",
    "/Library/LaunchDaemons/re.frida.server.plist",
    "/Library/LaunchDaemons/com.openssh.sshd.plist",
    "/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
    NULL
};

static const char *kHiddenSymbols[] = {
    "frida",
    "frida_agent_main",
    "MSHookFunction",
    "MSHookMessageEx",
    "MSFindSymbol",
    "MSGetImageByName",
    "CydiaSubstrate",
    "MobileSubstrate",
    "substrate",
    "substitute",
    "ellekit",
    "libhooker",
    "cephei",
    "Activator",
    "rocketbootstrap",
    "libcolorpicker",
    "TweakInject",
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

static FILE *(*orig_fopen)(const char *, const char *);
static FILE *my_fopen(const char *p, const char *m) {
    if (path_is_hidden(p)) return NULL;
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

static DIR *(*orig_opendir)(const char *);
static DIR *my_opendir(const char *p) {
    if (path_is_hidden(p)) { errno = ENOENT; return NULL; }
    return orig_opendir(p);
}

static struct dirent *(*orig_readdir)(DIR *);
static struct dirent *my_readdir(DIR *d) {
    struct dirent *e;
    while ((e = orig_readdir(d)) != NULL) {
        if (!path_is_hidden(e->d_name)) return e;
    }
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
    v.majorVersion = 16;
    v.minorVersion = 6;
    v.patchVersion = 1;
    return v;
}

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

void FUNC_GHOST(void) {}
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


// ===== anti-cheat bypass hooks =====
static uint64_t my_calculateV2SanityFlags(id self, SEL _cmd, BOOL isSimulator, BOOL isDevBuild, BOOL isJailBroken, BOOL isCounterValid, BOOL isDebuggerAttached) {
    return 0;
}
static BOOL my_isJailbroken(id self, SEL _cmd, BOOL skipAdvanced) {
    return NO;
}
static BOOL my_isIntegrityEnabled(id self, SEL _cmd) {
    return NO;
}
static void* (*orig_GGP_getFFSecurityInfo)(void);
static void* my_GGP_getFFSecurityInfo(void) {
    static char zeros[128] = {0};
    return zeros;
}
static void hook_objc_selector(const char* selName, IMP newImp) {
    SEL sel = sel_registerName(selName);
    unsigned int count;
    Class *classes = objc_copyClassList(&count);
    for (unsigned int i = 0; i < count; i++) {
        Method m = class_getInstanceMethod(classes[i], sel);
        if (m) method_setImplementation(m, newImp);
    }
    free(classes);
}
static void hook_all_anticheat(void) {
    hook_objc_selector("calculateV2SanityFlagsWithIsSimulator:isDevBuild:isJailBroken:isCounterValid:isDebuggerAttached:", (IMP)my_calculateV2SanityFlags);
    hook_objc_selector("isJailbrokenWithSkipAdvancedJailbreakValidation:", (IMP)my_isJailbroken);
    hook_objc_selector("isIntegrityEnabled", (IMP)my_isIntegrityEnabled);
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
        {(const char*)"fopen",  (void*)my_fopen,  (void **)&orig_fopen},
        {(const char*)"stat",   (void*)my_stat,   (void **)&orig_stat},
        {(const char*)"lstat",  (void*)my_lstat,  (void **)&orig_lstat},
        {(const char*)"access", (void*)my_access, (void **)&orig_access},
        {(const char*)"open",   (void*)my_open,   (void **)&orig_open},
        {(const char*)"openat", (void*)my_openat, (void **)&orig_openat},
        {(const char*)"opendir",(void*)my_opendir,(void **)&orig_opendir},
        {(const char*)"readdir",(void*)my_readdir,(void **)&orig_readdir},
        {(const char*)"closedir",(void*)my_closedir,(void **)&orig_closedir},
        {(const char*)"dlsym",  (void*)my_dlsym,  (void **)&orig_dlsym},
        {(const char*)"dlopen", (void*)my_dlopen, (void **)&orig_dlopen},
        {(const char*)"fcntl",  (void*)my_fcntl,  (void **)&orig_fcntl},
    };
    rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));
}

__attribute__((constructor))
static void __bypass_ctor(void) {
    bypass_init();
}











