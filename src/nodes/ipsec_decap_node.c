// SPDX-FileCopyrightText: 2023 SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

#include <rte_common.h>
#include <rte_esp.h>
#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_ipsec.h>
#include <rte_mbuf.h>
#include "dp_error.h"
#include "dp_ipsec.h"
#include "dp_log.h"
#include "dp_mbuf_dyn.h"
#include "dp_vnf.h"
#include "nodes/common_node.h"
#include "nodes/ipsec_node.h"

#define NEXT_NODES(NEXT) \
	NEXT(IPSEC_DECAP_NEXT_IPIP_DECAP, "ipip_decap")
DP_NODE_REGISTER_NOINIT(IPSEC_DECAP, ipsec_decap, NEXT_NODES);

// Enough to hold the outer header and the ESP header the SPI is read out of
#define IPSEC_DECAP_MIN_LEN ((uint32_t)(sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv6_hdr) \
									    + sizeof(struct rte_esp_hdr)))

// The inbound Security Association is named by the packet itself: the SPI it carries plus the
// underlay addresses it arrived with. A packet too short to hold an ESP header gets a zeroed
// key, which cannot match, because a stored association always carries this instance's own
// underlay prefix on its local side.
static __rte_always_inline void ipsec_decap_build_key(union rte_ipsec_sad_key *key, struct rte_mbuf *m)
{
	const struct rte_ether_hdr *ether_hdr = rte_pktmbuf_mtod(m, const struct rte_ether_hdr *);
	const struct rte_ipv6_hdr *ipv6_hdr = (const struct rte_ipv6_hdr *)(ether_hdr + 1);
	const struct rte_esp_hdr *esp_hdr = (const struct rte_esp_hdr *)(ipv6_hdr + 1);

	if (unlikely(rte_pktmbuf_pkt_len(m) < IPSEC_DECAP_MIN_LEN)) {
		memset(key, 0, sizeof(*key));
		return;
	}

	// gone from the packet by the time the frame is known to be authentic
	dp_get_flow_ptr(m)->esp_seq = ntohl(esp_hdr->seq);

	dp_ipsec_build_key(key, ntohl(esp_hdr->spi),
					   dp_get_src_ipv6(ipv6_hdr), dp_get_dst_ipv6(ipv6_hdr));
}

// librte_ipsec has already taken ESP back out and restored what the outer header used to carry,
// leaving exactly what ipip_encap would have produced on the sending side. What it cannot know
// is dpservice's own view of the packet, which cls could not fill in before it was decrypted.
static __rte_always_inline int ipsec_decap_restore_flow(struct rte_node *node, struct rte_mbuf *m)
{
	const struct rte_ether_hdr *ether_hdr = rte_pktmbuf_mtod(m, const struct rte_ether_hdr *);
	const struct rte_ipv6_hdr *ipv6_hdr = (const struct rte_ipv6_hdr *)(ether_hdr + 1);
	struct dp_flow *df = dp_get_flow_ptr(m);

	switch (ipv6_hdr->proto) {
	case IPPROTO_IPIP:
		df->l3_type = RTE_ETHER_TYPE_IPV4;
		break;
	case IPPROTO_IPV6:
		df->l3_type = RTE_ETHER_TYPE_IPV6;
		break;
	default:
		DPNODE_LOG_WARNING(node, "Invalid tunnel type in ESP trailer", DP_LOG_VALUE(ipv6_hdr->proto));
		return DP_ERROR;
	}
	df->tun_info.proto_id = ipv6_hdr->proto;

	return DP_OK;
}

static __rte_always_inline rte_edge_t get_next_index(__rte_unused struct rte_node *node, struct rte_mbuf *m)
{
	if (unlikely(dp_get_pkt_mark(m)->flags.crypto_failed))
		return IPSEC_DECAP_NEXT_DROP;

	return IPSEC_DECAP_NEXT_IPIP_DECAP;
}
// An association protects one VNI's traffic, and every underlay address on this host masks to the
// same prefix, so what stops a peer from addressing its frames at another tenant's endpoint is this
// comparison and nothing else. Both halves are known before a single crypto cycle is spent, so it is
// made here. Silent for the same reason a miss is: reaching this point costs no key, only a guessed
// SPI and a spoofed source prefix, so anything logged here would be forgeable at line rate. See
// "Ingress associations are bound to their VNI" in docs/concepts/ipsec.md.
static __rte_always_inline bool ipsec_decap_admit(struct rte_mbuf *m, struct dp_ipsec_sa *sa)
{
	if (unlikely(!dp_vnf_resolve_tunnel_dst(m) || dp_get_flow_ptr(m)->tun_info.dst_vni != sa->vni))
		return false;
	if (unlikely(sa->blocked)) {
		dp_ipsec_count_blocked_drop();
		return false;
	}
	return true;
}

// Only an authenticated frame gets here, see dp_ipsec_seq_sync_count_ingress()
static __rte_always_inline bool ipsec_decap_accept(struct rte_node *node, struct rte_mbuf *m, struct dp_ipsec_sa *sa)
{
	dp_ipsec_seq_sync_count_ingress(sa, dp_get_flow_ptr(m)->esp_seq);
	return DP_SUCCESS(ipsec_decap_restore_flow(node, m));
}

static const struct dp_ipsec_node_dir ipsec_decap_dir = {
	.build_key = ipsec_decap_build_key,
	.admit = ipsec_decap_admit,
	.accept = ipsec_decap_accept,
	.get_next_index = get_next_index,
	// nothing has been decrypted yet, so this is the anti-replay window rejecting the sequence
	// number, or a frame too short to be ESP at all
	.prepare_failed = "Cannot accept packet for decryption",
	.crypto_failed = "Cannot decrypt packet",
	.finalize_failed = "Cannot finalize decrypted packet",
};

static uint16_t ipsec_decap_node_process(struct rte_graph *graph,
										 struct rte_node *node,
										 void **objs,
										 uint16_t nb_objs)
{
	return dp_ipsec_node_process(graph, node, objs, nb_objs, &ipsec_decap_dir);
}
