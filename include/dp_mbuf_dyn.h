// SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef __INCLUDE_DP_MBUF_DYN_H__
#define __INCLUDE_DP_MBUF_DYN_H__

#include <assert.h>
#include <rte_common.h>
#include <rte_flow.h>
#include <rte_atomic.h>
#include "dpdk_layer.h"
#include "dp_error.h"
#ifdef ENABLE_VIRTSVC
#	include "dp_virtsvc.h"
#endif
#include "dp_vnf.h"

#define DP_MBUF_PRIV_DATA_SIZE (RTE_CACHE_LINE_SIZE * 2)

#ifdef __cplusplus
extern "C" {
#endif

enum __rte_packed_begin dp_flow_type {
	DP_FLOW_WEST_EAST,
	DP_FLOW_SOUTH_NORTH,
} __rte_packed_end;

enum __rte_packed_begin dp_pkt_offload_state {
	DP_FLOW_NON_OFFLOAD,
	DP_FLOW_OFFLOAD_INSTALL,
	DP_FLOW_OFFLOADED,
} __rte_packed_end;

enum __rte_packed_begin dp_flow_dir {
	DP_FLOW_DIR_ORG,
	DP_FLOW_DIR_REPLY,
} __rte_packed_end;
#define DP_FLOW_DIR_CAPACITY 2

enum __rte_packed_begin dp_nat_type {
	DP_NAT_CHG_NONE,
	DP_NAT_CHG_SRC_IP,
	DP_NAT_CHG_DST_IP,
	DP_CHG_UL_DST_IP,
	DP_LB_RECIRC,
	DP_NAT_64_CHG_SRC_IP,
	DP_NAT_64_CHG_DST_IP,
} __rte_packed_end;

struct dp_flow {
	enum dp_flow_type			flow_type : 1;
	enum dp_nat_type			nat_type : 3;
	enum dp_flow_dir			flow_dir : 1;		// store the direction of each packet
	enum dp_pkt_offload_state	offload_state : 2;	// store the offload status of each packet
	enum dp_vnf_type			vnf_type : 3;
	// Whether dp_vnf_resolve_tunnel_dst() has already filled in the three fields below that
	// describe where this tunnel packet is going: dst_vni, vnf_type and nxt_hop. It lives here
	// rather than in dp_pkt_mark because it describes this struct, and a recirculated packet
	// gets a fresh one of these while its packet mark survives.
	bool						tun_dst_resolved : 1;

	uint16_t	l3_type;  //layer-3 for inner packets. it can be crafted or extracted from raw frames
	uint32_t	l3_payload_length;  //layer-3 playload length for inner packets.
	union {
		union dp_ipv6	dst_addr6;
		rte_be32_t		dst_addr;
	} dst;
	union {
		union dp_ipv6	src_addr6;
		rte_be32_t		src_addr;
	} src;
	rte_be32_t	nat_addr;
	uint16_t	nat_port;

	uint8_t					l4_type;
	union {
		struct {
			rte_be16_t		dst_port;
			rte_be16_t		src_port;
		} trans_port;
		struct {
			uint8_t			icmp_type;
			uint8_t			icmp_code;
			rte_be16_t		icmp_identifier;
		} icmp_field;
	} l4_info;

	uint32_t		dp_flow_hash;  // this can be brought down to 1-bit if needed (only chooses PF0/PF1 in ipv4_lookup)

	struct {
		union dp_ipv6	ul_src_addr6;
		union dp_ipv6	ul_dst_addr6;
		uint16_t		l3_type;	//layer-3 type in ethernet header of outer packets
		uint8_t			proto_id;	//proto_id in outer ipv6 header
		uint32_t		dst_vni;
	} tun_info;

	uint16_t		nxt_hop;  // this can be brought down to only one byte (low DP_MAX_PORTS)
	// the lower half of the ESP sequence number, ipsec_decap only; it fills the hole before
	// conntrack, as in tun_info its padding would push the struct past DP_MBUF_PRIV_DATA_SIZE
	uint32_t		esp_seq;

	struct flow_value	*conntrack;
#ifdef ENABLE_VIRTSVC
	struct dp_virtsvc	*virtsvc;
#endif
};

struct dp_pkt_mark {
	uint32_t id;
	struct {
		bool is_recirc : 1;
		bool crypto_failed : 1;
	} flags;
	// check the init function if adding more,
	// due to this being small, memset has not been used
};

static_assert(sizeof(struct dp_flow) + sizeof(struct dp_pkt_mark) <= DP_MBUF_PRIV_DATA_SIZE,
			  "packet private data is too big to fit in packet");
static_assert((1 << (sizeof(((struct dp_flow *)0)->nxt_hop) * 8)) >= DP_MAX_PORTS,
			  "struct dp_flow::nxt_hop cannot hold all possible port_ids");

extern rte_atomic32_t dp_pkt_id_counter;
// from monitoring/dp_graphtrace.h, which cannot be included here (it includes this header)
extern bool _dp_graphtrace_enabled;

static __rte_always_inline struct dp_flow *dp_get_flow_ptr(struct rte_mbuf *m)
{
	assert(m);
	return (struct dp_flow *)(m + 1);
}

static __rte_always_inline struct dp_flow *dp_init_flow_ptr(struct rte_mbuf *m)
{
	struct dp_flow *df = dp_get_flow_ptr(m);

	memset((void *)df, 0, sizeof(*df));  // explicit cast to stop compiler warning about clearing a struct with 'const' members

	return df;
}

static __rte_always_inline struct dp_pkt_mark *dp_get_pkt_mark(struct rte_mbuf *m)
{
	return (struct dp_pkt_mark *)(dp_get_flow_ptr(m) + 1);
}

static __rte_always_inline void dp_init_pkt_mark(struct rte_mbuf *m)
{
	struct dp_pkt_mark *mark = dp_get_pkt_mark(m);

#ifdef ENABLE_PYTEST
	// graphtrace debug logging prints the id even without graphtrace enabled
	mark->id = rte_atomic32_add_return(&dp_pkt_id_counter, 1);
#else
	// only graphtrace uses the id, spare the atomic operation otherwise
	mark->id = _dp_graphtrace_enabled ? rte_atomic32_add_return(&dp_pkt_id_counter, 1) : 0;
#endif
	mark->flags.is_recirc = false;
	mark->flags.crypto_failed = false;
}


static __rte_always_inline void dp_extract_ipv4_header(struct dp_flow *df, const struct rte_ipv4_hdr *ipv4_hdr)
{
	df->src.src_addr = ipv4_hdr->src_addr;
	df->dst.dst_addr = ipv4_hdr->dst_addr;
	df->l4_type = ipv4_hdr->next_proto_id;
}

static __rte_always_inline void dp_extract_ipv6_header(struct dp_flow *df, const struct rte_ipv6_hdr *ipv6_hdr)
{
	dp_copy_ipv6(&df->dst.dst_addr6, dp_get_dst_ipv6(ipv6_hdr));
	dp_copy_ipv6(&df->src.src_addr6, dp_get_src_ipv6(ipv6_hdr));
	df->l4_type = ipv6_hdr->proto;
}

static __rte_always_inline int dp_extract_l4_header(struct dp_flow *df, const void *l4_hdr)
{
	if (df->l4_type == IPPROTO_TCP) {
		df->l4_info.trans_port.dst_port = ((const struct rte_tcp_hdr *)l4_hdr)->dst_port;
		df->l4_info.trans_port.src_port = ((const struct rte_tcp_hdr *)l4_hdr)->src_port;
		return DP_OK;
	} else if (df->l4_type == IPPROTO_UDP) {
		df->l4_info.trans_port.dst_port = ((const struct rte_udp_hdr *)l4_hdr)->dst_port;
		df->l4_info.trans_port.src_port = ((const struct rte_udp_hdr *)l4_hdr)->src_port;
		return DP_OK;
	} else if (df->l4_type == IPPROTO_ICMP || df->l4_type == IPPROTO_ICMPV6) {
		df->l4_info.icmp_field.icmp_type = ((const struct rte_icmp_hdr *)l4_hdr)->icmp_type;
		df->l4_info.icmp_field.icmp_code = ((const struct rte_icmp_hdr *)l4_hdr)->icmp_code;
		df->l4_info.icmp_field.icmp_identifier = ((const struct rte_icmp_hdr *)l4_hdr)->icmp_ident;
		return DP_OK;
	}

	return DP_ERROR;
}

static __rte_always_inline void dp_extract_underlay_header(struct dp_flow *df, const struct rte_ipv6_hdr *ipv6_hdr)
{
	dp_copy_ipv6(&df->tun_info.ul_src_addr6, dp_get_src_ipv6(ipv6_hdr));
	dp_copy_ipv6(&df->tun_info.ul_dst_addr6, dp_get_dst_ipv6(ipv6_hdr));
	df->tun_info.proto_id = ipv6_hdr->proto;
}


static __rte_always_inline struct rte_ipv4_hdr *dp_get_ipv4_hdr(struct rte_mbuf *m)
{
	return rte_pktmbuf_mtod_offset(m, struct rte_ipv4_hdr *, sizeof(struct rte_ether_hdr));
}

static __rte_always_inline struct rte_ipv6_hdr *dp_get_ipv6_hdr(struct rte_mbuf *m)
{
	return rte_pktmbuf_mtod_offset(m, struct rte_ipv6_hdr *, sizeof(struct rte_ether_hdr));
}

#ifdef __cplusplus
}
#endif
#endif
