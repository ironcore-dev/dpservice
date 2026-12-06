// SPDX-FileCopyrightText: Contributors to the IronCore project
// SPDX-License-Identifier: Apache-2.0

#ifndef __INCLUDE_DP_RTE_FLOW_ASYNC_FLOW_ISOLATION_H__
#define __INCLUDE_DP_RTE_FLOW_ASYNC_FLOW_ISOLATION_H__

#ifdef __cplusplus
extern "C" {
#endif

#include "dp_port.h"

int dp_create_pf_async_isolation_templates(struct dp_port *port);

int dp_create_pf_async_isolation_rules(struct dp_port *port);

#ifdef __cplusplus
}
#endif

#endif
