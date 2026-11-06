/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2025-2026. All rights reserved.
 *
 * Description: ubcore H2D host-side query interfaces
 * Author: Xu Chao
 * Create: 2026-11-03
 * Note:
 * History: 2026-11-03: Create file
 * History: 2026-11-06: Remove all structures and interfaces
 * History: 2026-11-06: Host the h2d set_log_level interface
 * History: 2026-11-06: Add the ubcore_h2d_query_dev_info interface
 * History: 2026-11-09: Rename to ubcore_h2d_query_npu_res
 * History: 2026-11-09: Include ubcore_cmd.h for struct ubcore_cmd_query_res
 */

#ifndef UBCORE_H2D_QUERY_H
#define UBCORE_H2D_QUERY_H

#include <linux/types.h>

#include "ubcore_cmd.h"

/* Host-Side Interfaces */
int ubcore_h2d_set_log_level(uint32_t npu_id, uint32_t level);

/*
 * Query resource info of the npu-side device addressed by npu_id: same
 * contract as the local ubcore_query_dev_info(), arg / res_len and the
 * returned buffer (kfree by the caller, NULL on failure) are identical.
 */
void *ubcore_h2d_query_npu_res(uint32_t npu_id,
				struct ubcore_cmd_query_res *arg,
				uint32_t res_len);

#endif /* UBCORE_H2D_QUERY_H */
