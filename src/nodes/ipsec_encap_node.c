// SPDX-FileCopyrightText: 2023 SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

#include "nodes/ipsec_encap_node.h"
#include <rte_common.h>
#include <rte_graph.h>
#include <rte_graph_worker.h>
#include <rte_ipsec.h>
#include <rte_mbuf.h>
#include "dp_ipsec.h"
#include "dp_mbuf_dyn.h"
#include "dp_port.h"
#include "nodes/common_node.h"
#include "nodes/ipsec_node.h"

DP_NODE_REGISTER_NOINIT(IPSEC_ENCAP, ipsec_encap, DP_NODE_DEFAULT_NEXT_ONLY);

static uint16_t next_tx_index[DP_MAX_PORTS];

int ipsec_encap_node_append_pf_tx(uint16_t port_id, const char *tx_node_name)
{
	return dp_node_append_pf_tx(DP_NODE_GET_SELF(ipsec_encap), next_tx_index, port_id, tx_node_name);
}

// There is no security policy database, so the outbound Security Association is selected by
// the underlay addresses ipip_encap has already written plus the VNI this packet belongs to,
// which is what an egress association is filed under (see "The lookup SPI is not the wire SPI"
// in docs/concepts/ipsec.md; the SPI it writes into the ESP header is a separate field). The route's target VNI is deliberately not used: it is
// zero for every route created without one, which would key every association alike.
static __rte_always_inline void ipsec_encap_build_key(union rte_ipsec_sad_key *key, struct rte_mbuf *m)
{
	const struct rte_ether_hdr *ether_hdr = rte_pktmbuf_mtod(m, const struct rte_ether_hdr *);
	const struct rte_ipv6_hdr *ipv6_hdr = (const struct rte_ipv6_hdr *)(ether_hdr + 1);

	dp_ipsec_build_key(key, dp_get_in_port(m)->iface.vni,
					   dp_get_src_ipv6(ipv6_hdr), dp_get_dst_ipv6(ipv6_hdr));
}

static __rte_always_inline rte_edge_t get_next_index(__rte_unused struct rte_node *node, struct rte_mbuf *m)
{
	struct dp_flow *df = dp_get_flow_ptr(m);

	if (unlikely(dp_get_pkt_mark(m)->flags.crypto_failed))
		return IPSEC_ENCAP_NEXT_DROP;

	return next_tx_index[df->nxt_hop];
}
// This Active does not know how far the association has counted, see "Sequence sync" in
// docs/concepts/ipsec.md. The reason was logged once, on activation.
static __rte_always_inline bool ipsec_encap_admit(__rte_unused struct rte_mbuf *m, struct dp_ipsec_sa *sa)
{
	if (unlikely(sa->blocked)) {
		dp_ipsec_count_blocked_drop();
		return false;
	}
	dp_ipsec_seq_sync_count_egress(sa);
	return true;
}

static const struct dp_ipsec_node_dir ipsec_encap_dir = {
	.build_key = ipsec_encap_build_key,
	.admit = ipsec_encap_admit,
	.accept = NULL,
	.get_next_index = get_next_index,
	// nothing has been encrypted yet, so this is a packet that cannot fit its ESP overhead, or a
	// sequence number space that has run out
	.prepare_failed = "Cannot frame packet for encryption",
	.crypto_failed = "Cannot encrypt packet",
	.finalize_failed = "Cannot finalize encrypted packet",
};

static uint16_t ipsec_encap_node_process(struct rte_graph *graph,
										 struct rte_node *node,
										 void **objs,
										 uint16_t nb_objs)
{
	return dp_ipsec_node_process(graph, node, objs, nb_objs, &ipsec_encap_dir);
}
