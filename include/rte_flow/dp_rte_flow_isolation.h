// SPDX-FileCopyrightText: Contributors to the IronCore project
// SPDX-License-Identifier: Apache-2.0

#ifndef __INCLUDE_DP_RTE_FLOW_ISOLATION_H__
#define __INCLUDE_DP_RTE_FLOW_ISOLATION_H__

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

int dp_install_isolated_mode(uint16_t port_id);

#ifdef __cplusplus
}
#endif

#endif
