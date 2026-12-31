/*
 * Copyright 2010-2026 Branimir Karadzic. All rights reserved.
 * License: https://github.com/bkaradzic/bnet/blob/master/LICENSE
 */

#ifndef BNET_TLS_MBEDTLS_CONFIG_H_HEADER_GUARD
#define BNET_TLS_MBEDTLS_CONFIG_H_HEADER_GUARD

// mbedtls's user config (MBEDTLS_USER_CONFIG_FILE, scripts/bnet.lua).
#if defined(_MSC_VER) && !defined(__cplusplus)
#	pragma warning(disable : 4127) // conditional expression is constant
#	pragma warning(disable : 4200) // nonstandard extension used: zero-sized array in struct/union
#	pragma warning(disable : 4244) // conversion, possible loss of data
#	pragma warning(disable : 4245) // conversion, signed/unsigned mismatch
#	pragma warning(disable : 4295) // array is too small to include a terminating null character
#	pragma warning(disable : 4389) // '==': signed/unsigned mismatch
#	pragma warning(disable : 4701) // potentially uninitialized local variable used
#endif // defined(_MSC_VER) && !defined(__cplusplus)

#include <stddef.h>

#if defined(__cplusplus)
extern "C" {
#endif // defined(__cplusplus)

void* bnetTlsCalloc(size_t _num, size_t _size);
void  bnetTlsFree(void* _ptr);

#if defined(__cplusplus)
} // extern "C"
#endif // defined(__cplusplus)

#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_PLATFORM_CALLOC_MACRO bnetTlsCalloc
#define MBEDTLS_PLATFORM_FREE_MACRO   bnetTlsFree

#endif // BNET_TLS_MBEDTLS_CONFIG_H_HEADER_GUARD
