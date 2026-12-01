/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SHCA_CSV_MFG_H__
#define __SHCA_CSV_MFG_H__

#include "shca_types.h"

#define SHCA_CSV_MFG_VERSION          (0)
enum {
	SHCA_VENDOR_INFO_TLVID = 1,
	SHCA_VENDOR_INFO_EXT_TLVID = 2,
};

#pragma pack(4)
struct shca_vendor_info {
	U32 magic;
	U32 size;
	U32 checksum;
	U32 reserve;
	S8 partNumber[16];
	S8 serialNumber[16];
	U32 mfgDate;
	S8 revision[4];
	U32 reworkDate;
	U32 pad;
	U64 guid;
	S8 extra1[8];
	S8 psid[16];
	S8 uuid[32];
};

struct shca_vendor_info_ext {
	S8 extra4[64];
	S8 extra5[64];
};
#pragma pack()

#endif
