/* SPDX-License-Identifier: GPL-2.0 */
/**
 * Copyright(C), 2023, Wuxi Stars Micro System Technologies Co., Ltd.
 *
 * @file     shca_endian.h
 * @author   yantong
 * @date     2023.3.28
 * @brief    大小端转换函数
 * @note     创建文件
 */

#ifndef __SHCA_ENDIAN_H__
#define __SHCA_ENDIAN_H__

#include "shca_types.h"

#ifdef __KERNEL__

#include <linux/bitops.h>

#define SHCA_HOST_TO_BE_16(value) ((U16)cpu_to_be16(value))
#define SHCA_HOST_TO_BE_32(value) ((U32)cpu_to_be32(value))
#define SHCA_HOST_TO_BE_64(value) ((U64)cpu_to_be64(value))

#define SHCA_HOST_TO_LE_16(value) ((U16)cpu_to_le16(value))
#define SHCA_HOST_TO_LE_32(value) ((U32)cpu_to_le32(value))
#define SHCA_HOST_TO_LE_64(value) ((U64)cpu_to_le64(value))

#define SHCA_BE_16_TO_HOST(value) ((U16)be16_to_cpu(value))
#define SHCA_BE_32_TO_HOST(value) ((U32)be32_to_cpu(value))
#define SHCA_BE_64_TO_HOST(value) ((U64)be64_to_cpu(value))

#define SHCA_LE_16_TO_HOST(value) ((U16)le16_to_cpu(value))
#define SHCA_LE_32_TO_HOST(value) ((U32)le32_to_cpu(value))
#define SHCA_LE_64_TO_HOST(value) ((U64)le64_to_cpu(value))

#else

#include <endian.h>

#define SHCA_HOST_TO_BE_16(value) ((U16)htobe16(value))
#define SHCA_HOST_TO_BE_32(value) ((U32)htobe32(value))
#define SHCA_HOST_TO_BE_64(value) ((U64)htobe64(value))

#define SHCA_HOST_TO_LE_16(value) ((U16)htole16(value))
#define SHCA_HOST_TO_LE_32(value) ((U32)htole32(value))
#define SHCA_HOST_TO_LE_64(value) ((U64)htole64(value))

#define SHCA_BE_16_TO_HOST(value) ((U16)be16toh(value))
#define SHCA_BE_32_TO_HOST(value) ((U32)be32toh(value))
#define SHCA_BE_64_TO_HOST(value) ((U64)be64toh(value))

#define SHCA_LE_16_TO_HOST(value) ((U16)le16toh(value))
#define SHCA_LE_32_TO_HOST(value) ((U32)le32toh(value))
#define SHCA_LE_64_TO_HOST(value) ((U64)le64toh(value))

#endif

#define SHCA_BYTE_SWAP_16(value) ((U16)__builtin_bswap16(value))
#define SHCA_BYTE_SWAP_32(value) ((U32)__builtin_bswap32(value))
#define SHCA_BYTE_SWAP_64(value) ((U64)__builtin_bswap64(value))

#define SHCA_HOST_TO_NETWORK_16(value) SHCA_HOST_TO_BE_16(value)
#define SHCA_HOST_TO_NETWORK_32(value) SHCA_HOST_TO_BE_32(value)
#define SHCA_HOST_TO_NETWORK_64(value) SHCA_HOST_TO_BE_64(value)

#define SHCA_NETWORK_TO_HOST16(value) SHCA_BE_16_TO_HOST(value)
#define SHCA_NETWORK_TO_HOST32(value) SHCA_BE_32_TO_HOST(value)
#define SHCA_NETWORK_TO_HOST64(value) SHCA_BE_64_TO_HOST(value)

#ifndef __KERNEL__

#define SWAP_BYTE_ORDER_WORD(val)                                   \
	((((val)&0x000000FF) << 24) + (((val)&0x0000FF00) << 8) +   \
	(((val)&0x00FF0000) >> 8) + (((val)&0xFF000000) >> 24))



#ifndef __bitwise__
#ifdef __CHECKER__
#define __bitwise__ __attribute__((bitwise))
#else
#define __bitwise__
#endif
#endif

#ifndef __bitwise
#ifdef __CHECK_ENDIAN__
#error not support __CHECK_ENDIAN__
#define __bitwise
#else
#define __bitwise __bitwise__
#endif
#endif

typedef U16 __bitwise __le16;
typedef U16 __bitwise __be16;
typedef U32 __bitwise __le32;
typedef U32 __bitwise __be32;
typedef U64 __bitwise __le64;
typedef U64 __bitwise __be64;
typedef U16 __bitwise __sum16;
typedef U32 __bitwise __wsum;
#endif

#endif
