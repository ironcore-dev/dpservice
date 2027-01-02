// SPDX-FileCopyrightText: Contributors to the IronCore project
// SPDX-License-Identifier: Apache-2.0

#ifndef __INCLUDE_DP_DHCPV6_H__
#define __INCLUDE_DP_DHCPV6_H__

#include <stdint.h>
#include <rte_ether.h>
#include "nodes/dhcp_node.h"

#define	DHCPV6_CLIENT_PORT	546
#define	DHCPV6_SERVER_PORT	547

#define DHCPV6_INFINITY 0xffffffff
#define DHCPV6_BOOT_FILE_BUF_LEN 96

/*
 * Message types
 */
#define DHCPV6_SOLICIT		1
#define DHCPV6_ADVERTISE	2
#define DHCPV6_REQUEST		3
#define DHCPV6_CONFIRM		4
#define DHCPV6_RENEW		5
#define DHCPV6_REBIND		6
#define DHCPV6_REPLY		7
#define DHCPV6_RELEASE		8
#define DHCPV6_DECLINE		9
#define DHCPV6_RECONFIGURE	10

/*
 * Status Codes
 */
#define DHCPV6_STATUS_SUCCESS		0
#define DHCPV6_STATUS_UNSPECFAIL	1
#define DHCPV6_STATUS_NOADDRSAVAIL	2
#define DHCPV6_STATUS_NOBINDING		3
#define DHCPV6_STATUS_NOTONLINK		4

/*
 * DUID types
 */
#define DHCPV6_DUID_LLT		1
#define DHCPV6_DUID_EN		2
#define DHCPV6_DUID_LL		3
#define DHCPV6_DUID_UUID	4

/*
 * Option codes
 */
#define DHCPV6_OPT_CLIENTID		1
#define DHCPV6_OPT_SERVERID		2
#define DHCPV6_OPT_IA_NA		3
#define DHCPV6_OPT_IA_TA		4
#define DHCPV6_OPT_IAADDR		5
#define DHCPV6_OPT_STATUS_CODE	13
#define DHCPV6_OPT_RAPID_COMMIT	14
#define DHCPV6_OPT_USER_CLASS	15
#define DHCPV6_OPT_VENDOR_CLASS	16
#define DHCPV6_OPT_DNS			23
#define DHCPV6_OPT_IA_PD		25
#define DHCPV6_OPT_IAPREFIX		26
#define DHCPV6_OPT_BOOT_FILE	59

// General definitions as per RFC
struct __rte_packed_begin dhcpv6_packet {
	uint8_t msg_type;
	uint8_t transaction_id[3];
	uint8_t options[];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_option {
	rte_be16_t op_code;
	rte_be16_t op_len;
	uint8_t data[];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_opt_dns_servers {
	uint16_t opt_code;
	uint16_t opt_len;
	struct in6_addr dns_server_addrs[]; // Array of IPv6 addresses
} __rte_packed_end;

// client id can be of any type, this is the maximum size allowed
struct __rte_packed_begin dhcpv6_opt_client_id {
	rte_be16_t op_code;
	rte_be16_t op_len;
	uint8_t id[128];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_ia_na {
	rte_be32_t iaid;
	rte_be32_t t1;
	rte_be32_t t2;
	struct dhcpv6_option options[];
} __rte_packed_end;

struct dhcpv6_opt_ia_na {
	rte_be16_t op_code;
	rte_be16_t op_len;
	struct dhcpv6_ia_na ia_na;
} __rte_packed_end;

/**
 * DHCPv6 VENDOR_CLASS option (RFC 8415, Section 21.16).
 *
 * data contains a sequence of vendor-class-data records. Each record consists
 * of a 16-bit length in network byte order, followed by its opaque data.
 * https://www.rfc-editor.org/rfc/rfc8415#section-21.16
 */
struct __rte_packed_begin dhcpv6_opt_vnd_cls {
	rte_be16_t op_code;
	rte_be16_t op_len;
	rte_be32_t entp_id;
	uint8_t data[];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_opt_usr_cls {
	rte_be16_t op_code;
	rte_be16_t op_len;
	rte_be16_t sub_opt_len;
	uint8_t sub_opt_data[];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_ia_addr {
	uint8_t  ipv6[16];
	rte_be32_t preferred_lifetime;
	rte_be32_t valid_lifetime;
	struct dhcpv6_option options[];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_opt_ia_addr {
	rte_be16_t op_code;
	rte_be16_t op_len;
	struct dhcpv6_ia_addr addr;
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_opt_status_code {
	rte_be16_t op_code;
	rte_be16_t op_len;
	rte_be16_t status;
} __rte_packed_end;

struct dhcpv6_duid_ll {
	rte_be16_t type;
	rte_be16_t hw_type;
	struct rte_ether_addr mac;
};

// Specific definitions for easier work with options in dp-service

struct dhcpv6_opt_server_id_ll {
	rte_be16_t op_code;
	rte_be16_t op_len;
	struct dhcpv6_duid_ll id;
};

struct __rte_packed_begin dhcpv6_ia_addr_status {
	uint8_t  ipv6[16];
	rte_be32_t preferred_lifetime;
	rte_be32_t valid_lifetime;
	struct dhcpv6_opt_status_code options[1];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_opt_ia_addr_status {
	rte_be16_t op_code;
	rte_be16_t op_len;
	struct dhcpv6_ia_addr_status addr;
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_ia_na_single_addr_status {
	rte_be32_t iaid;
	rte_be32_t t1;
	rte_be32_t t2;
	struct dhcpv6_opt_ia_addr_status options[1];
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_opt_ia_na_single_addr_status {
	rte_be16_t op_code;
	rte_be16_t op_len;
	struct dhcpv6_ia_na_single_addr_status ia_na;
} __rte_packed_end;

struct __rte_packed_begin dhcpv6_opt_boot_file_url {
	rte_be16_t op_code;
	rte_be16_t op_len;
	char boot_file_url[DHCPV6_BOOT_FILE_BUF_LEN];
} __rte_packed_end;

#endif
