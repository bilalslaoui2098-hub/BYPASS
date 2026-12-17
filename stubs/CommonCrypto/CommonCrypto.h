#pragma once
#include <stddef.h>
#define CC_SHA256_DIGEST_LENGTH 32
int CC_SHA256(const void *data, unsigned long len, unsigned char *md);
