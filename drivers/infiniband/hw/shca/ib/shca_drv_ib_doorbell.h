/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef __SHCA_DRV_IB_DOORBELL_H__
#define __SHCA_DRV_IB_DOORBELL_H__

#include <asm/io.h>
#include <asm/bitsperlong.h>
#include "shca_types.h"
#include <linux/compiler.h>
#include "shca_drv_log.h"

#define SHCA_BF_OFFSET	 (0x800)
#define SHCA_CQ_DOORBELL (0x20)

static inline void shca_drv_ib_write64(U32 val[2], void __iomem *dest)
{
	SHCA_BUG_ON((ULong)val % 4 != 0);
	SHCA_BUG_ON((ULong)dest % 4 != 0);
#if BITS_PER_LONG == 64
	__raw_writeq(*(U64 *)val, dest);
#else
	__raw_writel((__force U32)val[0], dest);
	__raw_writel((__force U32)val[1], dest + 4);
#endif
}

#endif
