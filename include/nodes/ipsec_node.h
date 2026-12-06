// SPDX-FileCopyrightText: 2023 SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

#ifndef __INCLUDE_IPSEC_NODE_H__
#define __INCLUDE_IPSEC_NODE_H__

#include <stdbool.h>
#include <rte_common.h>
#include <rte_crypto.h>
#include <rte_ether.h>
#include <rte_graph.h>
#include <rte_ip.h>
#include <rte_ipsec.h>
#include <rte_ipsec_group.h>
#include <rte_mbuf.h>
#include "dp_error.h"
#include "dp_ipsec.h"
#include "dp_log.h"
#include "dp_mbuf_dyn.h"
#include "nodes/common_node.h"

#ifdef __cplusplus
extern "C" {
#endif

// What one direction adds to the burst both IPsec nodes run, see dp_ipsec_node_process(). Each
// node passes a static const instance, which the always-inlined caller folds back into direct
// calls, so none of this costs an indirect call per packet.
struct dp_ipsec_node_dir {
	// The key the packet's Security Association is filed under in the SAD
	void (*build_key)(union rte_ipsec_sad_key *key, struct rte_mbuf *m);
	// Whether a packet that has an association may use it. A refused packet is dropped without
	// a word from here, so whatever the direction wants to say about it, it says itself.
	bool (*admit)(struct rte_mbuf *m, struct dp_ipsec_sa *sa);
	// The last word on a packet librte_ipsec has finished with. A refused one is dropped, again
	// with whatever logging the direction does itself. NULL accepts everything.
	bool (*accept)(struct rte_node *node, struct rte_mbuf *m, struct dp_ipsec_sa *sa);
	rte_edge_t (*get_next_index)(struct rte_node *node, struct rte_mbuf *m);
	// One warning for each of the three places a packet can be lost in after admission
	const char *prepare_failed;
	const char *crypto_failed;
	const char *finalize_failed;
};

// Hand the packet to librte_ipsec, which builds the operation that does the crypto, and on the way
// out also inserts the ESP header in-between the outer IPv6 header and what it tunnels, and appends
// the padding and the trailer. The association is in transport mode, so it needs to be told where
// that outer header ends: ipip_encap deliberately leaves l2_len describing the packet inside it,
// and nothing sets it on a packet received from a PF.
static __rte_always_inline int dp_ipsec_node_prepare(struct rte_mbuf *m,
													 struct rte_crypto_op **op,
													 struct dp_ipsec_sa *sa)
{
	m->l2_len = sizeof(struct rte_ether_hdr);
	m->l3_len = sizeof(struct rte_ipv6_hdr);

	if (unlikely(rte_ipsec_pkt_crypto_prepare(&sa->ipsec_session, &m, op, 1) != 1))
		return DP_ERROR;

	return DP_OK;
}

// The process function of both IPsec nodes. Unlike the other nodes, crypto is a burst operation,
// so the whole burst has to be submitted before any of its packets can be forwarded. Only the
// edge assignment is left to dp_foreach_graph_packet(), which is also what keeps graphtrace
// working here.
//
// A packet can be lost in three structurally different places, and each one says something
// different, so each gets its own line: before any crypto, in the crypto itself, and in what
// librte_ipsec does with the result afterwards. Production wants a counter for all three,
// one warning per bad packet is a flood risk.
static __rte_always_inline uint16_t dp_ipsec_node_process(struct rte_graph *graph,
														  struct rte_node *node,
														  void **objs,
														  uint16_t nb_objs,
														  const struct dp_ipsec_node_dir *dir)
{
	union rte_ipsec_sad_key keys[RTE_GRAPH_BURST_SIZE];
	const union rte_ipsec_sad_key *keyptrs[RTE_GRAPH_BURST_SIZE];
	struct dp_ipsec_sa *sas[RTE_GRAPH_BURST_SIZE];
	struct rte_crypto_op *ops[RTE_GRAPH_BURST_SIZE];
	struct rte_crypto_op *done[RTE_GRAPH_BURST_SIZE];
	const struct rte_crypto_op *readonly[RTE_GRAPH_BURST_SIZE];
	struct rte_mbuf *grouped[RTE_GRAPH_BURST_SIZE];
	struct rte_ipsec_group groups[RTE_GRAPH_BURST_SIZE];
	struct rte_mbuf *m;
	uint16_t nb_ops = 0;
	uint16_t nb_done;
	uint16_t nb_groups;

	// this is all-or-nothing, it does not allocate a smaller amount
	if (unlikely(rte_crypto_op_bulk_alloc(dp_ipsec_get_op_pool(), RTE_CRYPTO_OP_TYPE_SYMMETRIC,
										  ops, nb_objs) == 0)) {
		DPNODE_LOG_WARNING(node, "Cannot allocate crypto operations", DP_LOG_VALUE(nb_objs));
		for (uint16_t i = 0; i < nb_objs; ++i)
			dp_get_pkt_mark((struct rte_mbuf *)objs[i])->flags.crypto_failed = true;
		dp_foreach_graph_packet(graph, node, objs, nb_objs, DP_GRAPH_NO_SPECULATED_NODE, dir->get_next_index);
		return nb_objs;
	}

	for (uint16_t i = 0; i < nb_objs; ++i) {
		m = (struct rte_mbuf *)objs[i];
		// fail closed: only a completed operation clears this again
		dp_get_pkt_mark(m)->flags.crypto_failed = true;
		keyptrs[i] = &keys[i];
		dir->build_key(&keys[i], m);
	}

	dp_ipsec_lookup_sa(keyptrs, sas, nb_objs);

	for (uint16_t i = 0; i < nb_objs; ++i) {
		m = (struct rte_mbuf *)objs[i];
		// No Security Association, so there is nothing to do the crypto with and the packet is
		// dropped: on the way out rather than leaving the fabric in the clear, on the way in
		// because it is not for any association held here. Deliberately silent: on the way out
		// this is the expected state until the control plane has provisioned one, on the way in
		// it costs nothing but a guessed SPI, and in both a line per packet would bury the
		// failures that do matter. Production wants a counter here.
		if (!sas[i] || !dir->admit(m, sas[i]))
			continue;
		if (unlikely(DP_FAILED(dp_ipsec_node_prepare(m, &ops[nb_ops], sas[i])))) {
			DPNODE_LOG_WARNING(node, dir->prepare_failed, DP_LOG_RET(-rte_errno));
			continue;
		}
		++nb_ops;
	}

	if (likely(nb_ops > 0)) {
		rte_memcpy(done, ops, nb_ops * sizeof(*done));
		nb_done = dp_ipsec_process_burst(done, nb_ops);

		// the grouping below only records *that* an operation failed, so the status is reported
		// from here, where it is still at hand
		for (uint16_t i = 0; i < nb_done; ++i) {
			if (unlikely(done[i]->status != RTE_CRYPTO_OP_STATUS_SUCCESS))
				DPNODE_LOG_WARNING(node, dir->crypto_failed, DP_LOG_VALUE(done[i]->status));
			// the grouping only reads the operations, but takes them as pointers to const,
			// which C does not convert to on its own
			readonly[i] = done[i];
		}

		// Operations come back in completion order, which is not the order they were submitted
		// in, and librte_ipsec finalizes one association at a time. Both are what this regroups.
		nb_groups = rte_ipsec_pkt_crypto_group(readonly, grouped, groups, nb_done);
		for (uint16_t i = 0; i < nb_groups; ++i) {
			struct rte_ipsec_group *grp = &groups[i];
			struct dp_ipsec_sa *sa = container_of((struct rte_ipsec_session *)grp->id.ptr,
												  struct dp_ipsec_sa, ipsec_session);
			uint16_t nb_ok;

			// failures are moved to the end of the group, so everything before this succeeded
			nb_ok = rte_ipsec_pkt_process(grp->id.ptr, grp->m, (uint16_t)grp->cnt);
			for (uint16_t j = 0; j < (uint16_t)grp->cnt; ++j) {
				m = grp->m[j];
				if (j < nb_ok) {
					if (!dir->accept || dir->accept(node, m, sa))
						dp_get_pkt_mark(m)->flags.crypto_failed = false;
				} else if (!(m->ol_flags & RTE_MBUF_F_RX_SEC_OFFLOAD_FAILED)) {
					// failed crypto was reported above, with its status; what is left is a
					// malformed trailer or a sequence number repeated inside this very burst
					DPNODE_LOG_WARNING(node, dir->finalize_failed);
				}
				// receive-side flags the grouping raised, which no node after this one is
				// meant to see
				m->ol_flags &= ~(RTE_MBUF_F_RX_SEC_OFFLOAD | RTE_MBUF_F_RX_SEC_OFFLOAD_FAILED);
			}
		}
	}

	// Freeing via the untouched array, the processed one is in completion order. This frees
	// operations the device has not returned as well, which only a synchronous PMD makes safe,
	// see dp_ipsec_process_burst().
	for (uint16_t i = 0; i < nb_objs; ++i)
		rte_crypto_op_free(ops[i]);

	dp_foreach_graph_packet(graph, node, objs, nb_objs, DP_GRAPH_NO_SPECULATED_NODE, dir->get_next_index);
	return nb_objs;
}

#ifdef __cplusplus
}
#endif

#endif
