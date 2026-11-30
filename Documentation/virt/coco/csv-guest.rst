.. SPDX-License-Identifier: GPL-2.0

===================================================================
CSV Guest API Documentation
===================================================================

1. General description
======================

The CSV guest driver exposes IOCTL interfaces via the /dev/csv-guest misc
device to allow userspace to get certain CSV guest-specific details.

2. API description
==================

In this section, for each supported IOCTL, the following information is
provided along with a generic description.

:Input parameters: Parameters passed to the IOCTL and related details.
:Output: Details about output data and return value (with details about
         the non common error values).

2.1 CSV_CMD_GET_REPORT
-----------------------

:Input parameters: struct csv_report_req
:Output: Upon successful execution, CSV_REPORT data is copied to
         csv_report_req.report_data and return 0. Return -EINVAL for invalid
         operands, -EIO on VMMCALL failure or standard error number on other
         common failures.

The CSV_CMD_GET_REPORT IOCTL can be used by the attestation software to get
the CSV_REPORT from the CSV module using VMMCALL[KVM_HC_VM_ATTESTATION].

2.2 CSV_CMD_RTMR
----------------

:Input parameters: struct csv_rtmr_req
:Output: Return 0 on success. Upon success, the subcommand response is
         copied to the user buffer described by csv_rtmr_req.buf and
         csv_rtmr_req.len, and csv_rtmr_req.fw_error_code is set to the
         return code reported by the firmware. Return -ENOTTY if the guest
         is not running under CSV3, -ENODEV if the firmware does not support
         RTMR, -EINVAL for invalid operands, -EFAULT on failed user memory
         access, -ENOMEM on memory allocation failure, or standard error
         number on other common failures.

The CSV_CMD_RTMR IOCTL is used to query and maintain the RTMR (Runtime
Measurement Register) of a CSV3 guest. The csv_rtmr_req.subcmd_id field
selects the subcommand to run, and csv_rtmr_req.buf points to the buffer of
the subcommand-specific structure.

2.2.1 CSV_GUEST_USER_RTMR_STATUS
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Query the RTMR version and state.

:Input parameters: struct csv_guest_user_rtmr_status
:Output: Return 0 on success. The version field is set to the RTMR version in
         use. Once the RTMR is in the CSV_RTMR_STATE_INIT or a later state,
         the version is fixed. The state field is set to one of enum
         csv_guest_user_rtmr_state. Return -EINVAL if csv_rtmr_req.len does
         not equal the size of struct csv_guest_user_rtmr_status.

2.2.2 CSV_GUEST_USER_RTMR_START
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Negotiate and start the RTMR with the requested version.

:Input parameters: struct csv_guest_user_rtmr_start
:Output: Return 0 on success. Return -EINVAL if the requested version is not
         supported, in which case the version field is updated to
         CSV_RTMR_VERSION_MAX, or if csv_rtmr_req.len does not equal the size
         of struct csv_guest_user_rtmr_start.

2.2.3 CSV_GUEST_USER_RTMR_READ
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Read the values of the RTMR registers specified by the bitmap field.

:Input parameters: struct csv_guest_user_rtmr_read
:Output: Return 0 on success. The bitmap field is updated to indicate the
         registers that were read, and the data field holds their values.
         When N registers are specified, csv_rtmr_req.len must be
         sizeof(bitmap) + N * sizeof(data), where sizeof(data) is
         CSV_RTMR_REG_SIZE. Return -EINVAL if no register is specified, if
         csv_rtmr_req.len is smaller than the size required by the bitmap
         (the required size is then stored in csv_rtmr_req.len), or if
         csv_rtmr_req.len exceeds the size needed to read all the RTMR
         registers.

2.2.4 CSV_GUEST_USER_RTMR_EXTEND
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Extend the RTMR register selected by the index field with the supplied data.

:Input parameters: struct csv_guest_user_rtmr_extend
:Output: Return 0 on success. Return -EINVAL if the index is out of the
         valid range [3, CSV_RTMR_REG_INDEX_MAX], in which case the index
         field is updated to the nearest valid value, if data_len does not
         equal the size of the data field, or if csv_rtmr_req.len does not
         equal the size of struct csv_guest_user_rtmr_extend.
