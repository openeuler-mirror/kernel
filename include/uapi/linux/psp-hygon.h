/* SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note */
/*
 * Userspace interface for HYGON Platform Security Processor (PSP)
 * commands.
 *
 * Copyright (C) 2024 Hygon Info Technologies Ltd.
 *
 * Author: Liyang Han <hanliyang@hygon.cn>
 */

#ifndef __PSP_HYGON_USER_H__
#define __PSP_HYGON_USER_H__

#include <linux/ioctl.h>
#include <linux/types.h>

/*****************************************************************************/
/***************************** CSV interface *********************************/
/*****************************************************************************/

/**
 * CSV guest/platform commands
 */
enum {
	CSV_PLATFORM_INIT = 101,
	CSV_PLATFORM_SHUTDOWN = 102,
	CSV_DOWNLOAD_FIRMWARE = 128,
	CSV_HGSC_CERT_IMPORT = 201,

	CSV_MAX,
};

/**
 * struct csv_user_data_hgsc_cert_import - HGSC_CERT_IMPORT command parameters
 *
 * @hgscsk_cert_address: HGSCSK certificate chain
 * @hgscsk_cert_len: length of HGSCSK certificate
 * @hgsc_cert_address: HGSC certificate chain
 * @hgsc_cert_len: length of HGSC certificate
 */
struct csv_user_data_hgsc_cert_import {
	__u64 hgscsk_cert_address;		/* In */
	__u32 hgscsk_cert_len;			/* In */
	__u64 hgsc_cert_address;		/* In */
	__u32 hgsc_cert_len;			/* In */
} __packed;

/**
  * struct csv_user_data_download_firmware - DOWNLOAD_FIRMWARE command parameters
  *
  * @address: physical address of CSV firmware image
  * @length: length of the CSV firmware image
  */
struct csv_user_data_download_firmware {
	__u64 address;				/* In */
	__u32 length;				/* In */
} __packed;

/**
 * struct csv_guest_user_data_attestation - ATTESTATION command parameters
 *
 * @user_data: user specified data for the attestation report
 * @monce: user's random nonce
 * @hash: sm3 hash of the @user_data and @monce
 */
struct csv_guest_user_data_attestation {
	__u8 user_data[64];			/* In */
	__u8 monce[16];				/* In */
	__u8 hash[32];				/* In */
} __packed;

/* The length of the extended attestation request buffer. */
#define CSV_ATTESTATION_USER_DATA_EXT_LEN	132U

#define CSV_ATTESTATION_MAGIC_LEN		16
#define CSV_ATTESTATION_MAGIC_STRING		"ATTESTATION_EXT"

#define CSV_ATTESTATION_FLAG_REPORT_EXT_BIT	0
#define CSV_ATTESTATION_FLAG_REPORT_EXT		(1U << CSV_ATTESTATION_FLAG_REPORT_EXT_BIT)

/**
 * struct csv_guest_user_data_attestation_ext - extended ATTESTATION parameters
 *
 * In the extended attestation, the size of tee info portion of the
 * attestation report is 0x490. The tee info contains rtmr by default.
 *
 * Currently, the extended attestation is only supported for CSV3 guest.
 *
 * @user_data: user defined data, it's suggest that contains challenge data
 *	       from the relying party.
 * @mnonce: user's random nonce, just for anti-replay attack protection.
 * @hash: the sm3 hash of the @user_data and @mnonce.
 * @magic: the magic string indicates this is an extended attestation aware
 *	   request. Due to historical reasons, users always provide a buffer
 *	   that is much larger than the size of structure
 *	   csv_guest_user_data_attestation_ext. The magic string will be used to
 *	   determine whether the user space uses the extended attestation aware
 *	   request. If the user space is using such a request, the flags field
 *	   will be used to indicate the format of the attestation report.
 * @flags: the bit flags used to indicate how to extend the attestation report.
 */
struct csv_guest_user_data_attestation_ext {
	__u8  user_data[64];			/* In */
	__u8  mnonce[16];			/* In */
	__u8  hash[32];				/* In */
	__u8  magic[CSV_ATTESTATION_MAGIC_LEN];	/* In */
	__u32 flags;				/* In */
} __packed;

/* The CSV RTMR version in the kernel */
#define CSV_RTMR_VERSION_MAX	1U
#define CSV_RTMR_VERSION_MIN	1U

/* The size of CSV RTMR register. */
#define CSV_RTMR_REG_SIZE	32 /* SM3 */

/* The size of the CSV RTMR extend data. */
#define CSV_RTMR_EXTEND_LEN	CSV_RTMR_REG_SIZE

/**
 * The number of the CSV RTMR registers.
 *
 * For version 1, the number of RTMR registers for a guest is 5. The mapping
 * from TPM2 PCR index to RTMR index is shown as follows:
 *
 *   +---------------+--------------------------------------+---------+
 *   | TPM PCR Index | Event Log Measurement Register Index |  RTMR   |
 *   |---------------|--------------------------------------|-------- |
 *   |    0          |    0                                 | RTMR[0] |
 *   |    1,7        |    1                                 | RTMR[1] |
 *   |    2~6        |    2                                 | RTMR[2] |
 *   |    8~15       |    3                                 | RTMR[3] |
 *   |    16,23      |    4                                 | RTMR[4] |
 *   +---------------+--------------------------------------+---------+
 */
#define CSV_RTMR_REG_NUM	5

/* The maximum index of the CSV RTMR registers. */
#define CSV_RTMR_REG_INDEX_MAX	(CSV_RTMR_REG_NUM - 1)

/**
 * enum csv_guest_user_rtmr_state - the states of the CSV RTMR
 *
 * @CSV_RTMR_STATE_UNINIT: the CSV3 guest context has just been created
 * @CSV_RTMR_STATE_INIT: the CSV3 guest has negotiated the RTMR version
 * @CSV_RTMR_STATE_WORKING: at least one RTMR register has been extended
 */
enum csv_guest_user_rtmr_state {
	CSV_RTMR_STATE_UNINIT	= 0x0,
	CSV_RTMR_STATE_INIT	= 0x1,
	CSV_RTMR_STATE_WORKING	= 0x2,
};

/**
 * enum csv_guest_user_rtmr_subcmd - the subcommands of CSV_CMD_RTMR
 *
 * @CSV_GUEST_USER_RTMR_STATUS: query the RTMR version and state
 * @CSV_GUEST_USER_RTMR_START: negotiate and start the RTMR
 * @CSV_GUEST_USER_RTMR_READ: read the RTMR registers set in the bitmap
 * @CSV_GUEST_USER_RTMR_EXTEND: extend an RTMR register
 */
enum csv_guest_user_rtmr_subcmd {
	CSV_GUEST_USER_RTMR_STATUS	= 0x1,
	CSV_GUEST_USER_RTMR_START	= 0x2,
	CSV_GUEST_USER_RTMR_READ	= 0x3,
	CSV_GUEST_USER_RTMR_EXTEND	= 0x4,
};

/**
 * struct csv_guest_user_rtmr_status - RTMR_STATUS subcommand parameters
 *
 * @version: the RTMR version used in the guest. When the RTMR is in
 *	     CSV_RTMR_STATE_INIT, the version is fixed.
 * @state: the state of the guest's RTMR, one of enum
 *	   csv_guest_user_rtmr_state.
 */
struct csv_guest_user_rtmr_status {
	__u16 version;	/* Out */
	__u8  state;	/* Out */
} __packed;

/**
 * struct csv_guest_user_rtmr_start - RTMR_START subcommand parameters
 *
 * @version: the RTMR version requested by the guest.
 */
struct csv_guest_user_rtmr_start {
	__u16 version;	/* In,Out */
} __packed;

/**
 * struct csv_guest_user_rtmr_read - RTMR_READ subcommand parameters
 *
 * @bitmap: the bitmap that specifies the RTMR registers to read.
 * @data: the values of the RTMR registers returned by the firmware. The
 *	  buffer must be large enough to hold the value of every register
 *	  set in @bitmap: the @len field of struct csv_rtmr_req must be
 *	  sizeof(@bitmap) + N * sizeof(@data), where N is the number of
 *	  registers set in @bitmap.
 */
struct csv_guest_user_rtmr_read {
	__u32 bitmap;
	__u8  data[CSV_RTMR_REG_SIZE];
} __packed;

/**
 * struct csv_guest_user_rtmr_extend - RTMR_EXTEND subcommand parameters
 *
 * @index: the index for extending the RTMR register.
 * @rsvd: reserved, just for alignment.
 * @data_len: the length of the data to be extended.
 * @data: the data to be extended to the RTMR register.
 */
struct csv_guest_user_rtmr_extend {
	__u8  index;
	__u8  rsvd;
	__u16 data_len;
	__u8  data[CSV_RTMR_EXTEND_LEN];
} __packed;

/**
 * struct csv_rtmr_req - RTMR request command
 *
 * @buf: the RTMR subcommand buffer.
 * @len: the length of the RTMR subcommand buffer.
 * @subcmd_id: the identifier of the RTMR subcommand.
 * @rsvd: reserved, just for alignment.
 * @fw_error_code: the return code that a RTMR subcommand returned by the
 *		   firmware.
 */
struct csv_rtmr_req {
	__u64 buf;		/* In */
	__u64 len;		/* In,Out */
	__u16 subcmd_id;	/* In */
	__u16 rsvd;		/* Reserved */
	__u32 fw_error_code;	/* Out */
} __packed;

/*
 * CSV_CMD_RTMR - RTMR request with user data using secure call.
 *
 * Returns 0 on success, and standard errno on other failures.
 */
#define CSV_CMD_RTMR	_IOWR('D', 2, struct csv_rtmr_req)

#endif	/* __PSP_HYGON_USER_H__ */
