#pragma once
#import <Foundation/Foundation.h>
@interface UIDevice : NSObject + (instancetype)currentDevice; - (NSString*)name; - (NSString*)systemVersion; - (NSString*)buildVersion; - (NSUUID*)identifierForVendor; @end
@interface NSProcessInfo : NSObject + (instancetype)processInfo; - (NSOperatingSystemVersion)operatingSystemVersion; @end
