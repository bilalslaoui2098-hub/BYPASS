#pragma once
#include <objc/objc.h>
#include <objc/runtime.h>
typedef signed char BOOL;
#define YES ((BOOL)1)
#define NO  ((BOOL)0)
#ifndef nil
#define nil ((id)0)
#endif
@interface NSObject { Class isa; } + (instancetype)alloc; - (instancetype)init; @end
@interface NSString : NSObject - (const char*)UTF8String; @end
@interface NSError : NSObject + (instancetype)errorWithDomain:(NSString*)d code:(long)c userInfo:(id)u; @end
@interface NSArray : NSObject @end
@interface NSDictionary : NSObject @end
@interface NSData : NSObject @end
@interface NSURL : NSObject - (NSString*)path; @end
@interface NSUUID : NSObject - (instancetype)initWithUUIDString:(NSString*)s; @end
typedef struct { long majorVersion; long minorVersion; long patchVersion; } NSOperatingSystemVersion;
extern NSString *NSCocoaErrorDomain;
enum { NSFileNoSuchFileError = 4 };
