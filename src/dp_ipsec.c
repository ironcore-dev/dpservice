// SPDX-FileCopyrightText: 2023 SAP SE or an SAP affiliate company and IronCore contributors
// SPDX-License-Identifier: Apache-2.0

#include "dp_ipsec.h"
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <rte_cryptodev.h>
#include <rte_cycles.h>
#include <rte_dev.h>
#include <rte_ipsec.h>
#include <rte_ipsec_sad.h>
#include <rte_malloc.h>
#include "dp_conf.h"
#include "dp_error.h"
#include "dp_log.h"
#include "dp_sync.h"
#include "grpc/dp_grpc_responder.h"

// Software crypto device driving the initial implementation. This is the only usable software
// PMD in the supported environments: the ipsec_mb family is x86-only and crypto_null is
// disabled in the DPDK build this project uses. Hardware devices (crypto_mlx5) will need
// this to become a configuration option.
#define DP_IPSEC_CRYPTODEV_NAME		"crypto_openssl0"
// The only driver dp_ipsec_create_device() accepts: it completes every operation inside the
// enqueue call, which the IPsec nodes rely on, see dp_ipsec_process_burst()
#define DP_IPSEC_CRYPTODEV_DRIVER	"crypto_openssl"

#define DP_IPSEC_SESSION_POOL_NAME	"ipsec_session_pool"
#define DP_IPSEC_OP_POOL_NAME		"ipsec_op_pool"
#define DP_IPSEC_SAD_NAME			"ipsec_sad"

#define DP_IPSEC_QUEUE_PAIR			0
#define DP_IPSEC_NB_QUEUE_PAIRS		1	// only one graph worker exists
#define DP_IPSEC_QP_DESCRIPTORS		2048
// One per Security Association, plus the one a replacement holds while the association it
// replaces is still encrypting, see dp_ipsec_update_sa()
#define DP_IPSEC_NB_SESSIONS		(DP_IPSEC_MAX_SA + 1)
#define DP_IPSEC_OP_POOL_SIZE		1024
#define DP_IPSEC_OP_CACHE_SIZE		64
// The software PMD completes inside the enqueue call, this is only here so that a device
// that never completes an operation cannot hang the graph worker forever. Anything still in the
// device after these is freed regardless, see dp_ipsec_process_burst().
#define DP_IPSEC_DEQUEUE_RETRIES	32

// Sequence sync, see "Sequence sync" in docs/concepts/ipsec.md
#define DP_IPSEC_SEQ_SYNC_INTERVAL_S	1
// What a new Active jumps by for a clean shutdown, where the old one releases the lock before its
// worker has stopped
#define DP_IPSEC_SEQ_JUMP_FLOOR			(1ULL << 20)
// The most an association could have sent per second since the value was read. This is a physical
// bound: above the 380 Mpps of minimum-size ESP frames that two 200 Gb/s uplinks can carry. A faster
// NIC means changing this and the age limit with it.
#define DP_IPSEC_SEQ_MAX_RATE			(1ULL << 29)
// The jump has to stay below 2^32 or peers reconstruct the upper half of the number wrongly, which at
// the rate above is 8 seconds. Anything older is not used.
#define DP_IPSEC_SEQ_MAX_AGE_NS			(7ULL * NS_PER_S)

// librte_ipsec keeps the salt as one opaque word and copies it into every nonce verbatim
static_assert(sizeof(uint32_t) == DP_IPSEC_MAX_SALT_LEN,
			  "The IPsec salt has to fit rte_security_ipsec_xform.salt");

// Everything that varies between ciphers, so that adding one only means adding a row here
static const struct dp_ipsec_algo_spec {
	enum rte_crypto_aead_algorithm	aead_algo;
	uint16_t						key_len;
	uint16_t						salt_len;
	uint16_t						icv_len;
} dp_ipsec_algos[DP_IPSEC_ALGO_MAX] = {
	[DP_IPSEC_ALGO_AES_128_GCM] = {
		.aead_algo = RTE_CRYPTO_AEAD_AES_GCM,
		.key_len = 16,
		.salt_len = 4,
		.icv_len = DP_IPSEC_ICV_LEN,
	},
	// Same cipher, same nonce and ICV geometry, twice the key. Nothing on the wire distinguishes
	// the two beyond the key length both ends were configured with (RFC 4106).
	[DP_IPSEC_ALGO_AES_256_GCM] = {
		.aead_algo = RTE_CRYPTO_AEAD_AES_GCM,
		.key_len = 32,
		.salt_len = 4,
		.icv_len = DP_IPSEC_ICV_LEN,
	},
};

// The table above is what every key length in this file is read from, so a row that was forgotten
// has to fail the build rather than hand a zero-length key to the PMD
static_assert(RTE_DIM(dp_ipsec_algos) == DP_IPSEC_ALGO_MAX,
			  "Not every dp_ipsec_algo has a row in dp_ipsec_algos");

static uint8_t dp_ipsec_dev_id;
static struct rte_mempool *dp_ipsec_session_pool;
static struct rte_mempool *dp_ipsec_op_pool;
static bool dp_ipsec_active;

// The Security Association Database. Created without RTE_IPSEC_SAD_FLAG_RW_CONCURRENCY on
// purpose: gRPC requests are processed by rx_periodic (see dp_process_request()), which is a
// source node of the one graph dp_graph_init() allows, so the only writer to this table is
// the very thread that reads it. That flag would take an rte_rwlock on every datapath lookup
// to protect against a threading model this codebase refuses to start in. It is also why
// dp_ipsec_delete_sa() can free an entry right away instead of deferring it - no lookup
// result outlives the node call that obtained it. Both stop being true the day a second
// graph worker is allowed.
static struct rte_ipsec_sad *dp_ipsec_sad;
// Owning references to what the SAD points at, so that shutdown and the capacity check do not
// need an iterator the SAD does not offer. Holes are NULL.
static struct dp_ipsec_sa *dp_ipsec_sas[DP_IPSEC_MAX_SA];

bool dp_ipsec_seq_sync_on;
static bool dp_ipsec_seq_sync_requested;
static uint64_t dp_ipsec_seq_sync_next_cycles;
static uint64_t dp_ipsec_blocked_drops;

struct rte_mempool *dp_ipsec_get_op_pool(void)
{
	return dp_ipsec_op_pool;
}

int dp_ipsec_get_key_len(enum dp_ipsec_algo algo)
{
	if (unlikely(algo >= DP_IPSEC_ALGO_MAX))
		return DP_ERROR;

	return dp_ipsec_algos[algo].key_len;
}

int dp_ipsec_get_salt_len(enum dp_ipsec_algo algo)
{
	if (unlikely(algo >= DP_IPSEC_ALGO_MAX))
		return DP_ERROR;

	return dp_ipsec_algos[algo].salt_len;
}

int dp_ipsec_get_key_fingerprint(const struct dp_ipsec_sa *sa, uint8_t fingerprint[DP_IPSEC_KEY_FINGERPRINT_LEN])
{
	const struct dp_ipsec_algo_spec *spec = &dp_ipsec_algos[sa->algo];
	unsigned int len = 0;
	EVP_MD_CTX *ctx;
	int ret = DP_ERROR;

	static_assert(DP_IPSEC_KEY_FINGERPRINT_LEN == 32, "The key fingerprint is a SHA-256 digest");

	ctx = EVP_MD_CTX_new();
	if (!ctx)
		return DP_ERROR;

	if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL)
		&& EVP_DigestUpdate(ctx, sa->key, spec->key_len)
		&& EVP_DigestUpdate(ctx, sa->salt, spec->salt_len)
		&& EVP_DigestFinal_ex(ctx, fingerprint, &len)
		&& len == DP_IPSEC_KEY_FINGERPRINT_LEN)
		ret = DP_OK;

	EVP_MD_CTX_free(ctx);
	return ret;
}

static int dp_ipsec_create_device(int socket_id)
{
	struct rte_cryptodev_config config = {
		.socket_id = socket_id,
		.nb_queue_pairs = DP_IPSEC_NB_QUEUE_PAIRS,
	};
	struct rte_cryptodev_qp_conf qp_conf = {
		.nb_descriptors = DP_IPSEC_QP_DESCRIPTORS,
		.mp_session = NULL,  // sessions are created up-front, never sessionless
	};
	struct rte_cryptodev_info info;
	int ret;

	// rte_vdev_init() lives in the vdev bus driver, which a shared DPDK build does not
	// offer for linking; this is the public API that the driver itself ends up calling
	ret = rte_eal_hotplug_add("vdev", DP_IPSEC_CRYPTODEV_NAME, "");
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot create crypto device, is the PMD built?",
					DP_LOG_NAME(DP_IPSEC_CRYPTODEV_NAME), DP_LOG_RET(ret));
		return DP_ERROR;
	}

	ret = rte_cryptodev_get_dev_id(DP_IPSEC_CRYPTODEV_NAME);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Crypto device not found after creation",
					DP_LOG_NAME(DP_IPSEC_CRYPTODEV_NAME), DP_LOG_RET(ret));
		return DP_ERROR;
	}
	dp_ipsec_dev_id = (uint8_t)ret;

	// The IPsec nodes free every operation of a burst once dp_ipsec_process_burst() returns,
	// including one a device is still working on. Only a driver that completes inside the enqueue
	// call makes that safe, an asynchronous one needs the nodes to wait for their operations.
	rte_cryptodev_info_get(dp_ipsec_dev_id, &info);
	if (!info.driver_name || strcmp(info.driver_name, DP_IPSEC_CRYPTODEV_DRIVER) != 0) {
		DPS_LOG_ERR("Crypto driver is not synchronous like crypto_openssl, IPsec needs a rework to use it",
					DP_LOG_NAME(DP_IPSEC_CRYPTODEV_NAME));
		return DP_ERROR;
	}

	ret = rte_cryptodev_configure(dp_ipsec_dev_id, &config);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot configure crypto device", DP_LOG_RET(ret));
		return DP_ERROR;
	}

	ret = rte_cryptodev_queue_pair_setup(dp_ipsec_dev_id, DP_IPSEC_QUEUE_PAIR, &qp_conf, socket_id);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot setup crypto queue pair", DP_LOG_RET(ret));
		return DP_ERROR;
	}

	return DP_OK;
}

// AES-GCM encryption and decryption are separate transforms, so a transform belongs to exactly
// one direction, which is why a Security Association only ever needs one of them.
// The very same transform describes the session the PMD executes and the association
// librte_ipsec builds on top of it, so it is built once and handed to both - librte_ipsec takes
// the offset it writes the nonce at straight from this transform's iv.offset.
static void dp_ipsec_fill_xform(struct rte_crypto_sym_xform *xform, const struct dp_ipsec_sa *sa)
{
	const struct dp_ipsec_algo_spec *spec = &dp_ipsec_algos[sa->algo];

	xform->next = NULL;
	xform->type = RTE_CRYPTO_SYM_XFORM_AEAD;
	xform->aead.op = sa->dir == DP_IPSEC_DIR_EGRESS ? RTE_CRYPTO_AEAD_OP_ENCRYPT
													: RTE_CRYPTO_AEAD_OP_DECRYPT;
	xform->aead.algo = spec->aead_algo;
	// the salt is not a part of the key, it is prepended to every nonce
	xform->aead.key.data = sa->key;
	xform->aead.key.length = spec->key_len;
	xform->aead.iv.offset = DP_IPSEC_IV_OFFSET;
	xform->aead.iv.length = spec->salt_len + DP_IPSEC_IV_LEN;
	xform->aead.digest_length = spec->icv_len;
	// what librte_ipsec will put in the block it builds, which is four bytes longer once the
	// upper half of the sequence number is authenticated too
	xform->aead.aad_length = sa->esn ? DP_IPSEC_AAD_LEN_ESN : DP_IPSEC_AAD_LEN;
}

// What librte_ipsec is told about this association. 'first_seq' is the number the first egress frame
// takes or where the ingress window starts, and zero is what it means by "from the beginning".
static void dp_ipsec_fill_prm(struct rte_ipsec_sa_prm *out, const struct dp_ipsec_sa *sa,
							  struct rte_crypto_sym_xform *xform, uint64_t first_seq)
{
	struct rte_ipsec_sa_prm prm = {
		.ipsec_xform = {
			.spi = sa->spi,
			.proto = RTE_SECURITY_IPSEC_SA_PROTO_ESP,
			// The header being protected is the outer one ipip_encap already built, which is
			// what transport mode means here. Tunnel mode would build that header itself, from
			// a fixed per-association template that cannot express a per-VF source and a full
			// 128-bit destination - see "ESP framing uses transport mode" in
			// docs/concepts/ipsec.md.
			.mode = RTE_SECURITY_IPSEC_SA_MODE_TRANSPORT,
			.direction = sa->dir == DP_IPSEC_DIR_EGRESS ? RTE_SECURITY_IPSEC_SA_DIR_EGRESS
														: RTE_SECURITY_IPSEC_SA_DIR_INGRESS,
			// No direction test: an egress association is refused at creation unless this
			// is zero, which is the only value librte_ipsec would have honoured there anyway
			.replay_win_sz = sa->replay_window,
			// This widens the sequence number to 64 bits and, with it, what the ICV covers.
			// librte_ipsec derives the rest on its own: the counter's mask, the value the anti-replay
			// window starts at, and the additional authenticated data it fills per packet - the only
			// thing it takes from us is the room for it, in the transform above.
			.options = { .esn = sa->esn ? 1 : 0 },
			.esn = { .value = first_seq },
		},
		.crypto_xform = xform,
		// This names the protocol of the header being protected, not of what it carries: it is
		// what makes librte_ipsec parse the outer header as IPv6. The tunneled protocol is read
		// from that header on the way out and from the ESP trailer on the way in, so one
		// association still carries both IPv4 and IPv6 packets.
		.trs.proto = IPPROTO_IPV6,
	};

	rte_memcpy(&prm.ipsec_xform.salt, sa->salt, sizeof(prm.ipsec_xform.salt));
	*out = prm;
}

// Puts the state librte_ipsec keeps for an association in place, in memory already allocated, and
// ties it to the crypto session the PMD executes.
static int dp_ipsec_init_ipsec_sa(struct dp_ipsec_sa *sa, const struct rte_ipsec_sa_prm *prm, uint32_t size)
{
	int ret;

	ret = rte_ipsec_sa_init(sa->ipsec_sa, prm, size);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot initialize the IPsec Security Association", DP_LOG_RET(ret));
		return DP_ERROR;
	}

	sa->ipsec_session.sa = sa->ipsec_sa;
	// The PMD does the crypto and librte_ipsec everything around it. The other action types
	// hand the whole association to hardware that does not exist under TAP.
	sa->ipsec_session.type = RTE_SECURITY_ACTION_TYPE_NONE;
	sa->ipsec_session.crypto.ses = sa->session;

	ret = rte_ipsec_session_prepare(&sa->ipsec_session);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot prepare the IPsec session", DP_LOG_RET(ret));
		return DP_ERROR;
	}

	return DP_OK;
}

// Everything librte_ipsec needs to own the ESP framing for this association: the association
// itself, and a session tying it to the crypto one the PMD executes.
static int dp_ipsec_create_ipsec_sa(struct dp_ipsec_sa *sa, struct rte_crypto_sym_xform *xform)
{
	struct rte_ipsec_sa_prm prm;
	int size;

	dp_ipsec_fill_prm(&prm, sa, xform, 0);

	size = rte_ipsec_sa_size(&prm);
	if (DP_FAILED(size)) {
		DPS_LOG_ERR("Cannot size the IPsec Security Association", DP_LOG_RET(size));
		return DP_ERROR;
	}

	sa->ipsec_sa = rte_zmalloc("rte_ipsec_sa", (size_t)size, RTE_CACHE_LINE_SIZE);
	if (!sa->ipsec_sa) {
		DPS_LOG_ERR("Cannot allocate the IPsec Security Association", DP_LOG_VALUE(size));
		return DP_ERROR;
	}
	sa->ipsec_sa_size = (uint32_t)size;

	return dp_ipsec_init_ipsec_sa(sa, &prm, sa->ipsec_sa_size);
}

// Starts librte_ipsec's state for this association over at 'first_seq', keeping its crypto session
// and its entry in the database. Nothing else can be using it: this runs on the one thread that does.
static int dp_ipsec_restart_at(struct dp_ipsec_sa *sa, uint64_t first_seq)
{
	struct rte_crypto_sym_xform xform;
	struct rte_ipsec_sa_prm prm;

	dp_ipsec_fill_xform(&xform, sa);
	dp_ipsec_fill_prm(&prm, sa, &xform, first_seq);
	rte_ipsec_sa_fini(sa->ipsec_sa);

	return dp_ipsec_init_ipsec_sa(sa, &prm, sa->ipsec_sa_size);
}

// Undo dp_ipsec_create_sa(), whether it got all the way through or not
static void dp_ipsec_free_sa(struct dp_ipsec_sa *sa)
{
	if (sa->ipsec_sa) {
		rte_ipsec_sa_fini(sa->ipsec_sa);
		rte_free(sa->ipsec_sa);
	}
	if (sa->session)
		rte_cryptodev_sym_session_free(dp_ipsec_dev_id, sa->session);
	rte_free(sa);
}

static int dp_ipsec_create_pools(int socket_id)
{
	uint32_t session_size;

	session_size = rte_cryptodev_sym_get_private_session_size(dp_ipsec_dev_id);

	dp_ipsec_session_pool = rte_cryptodev_sym_session_pool_create(DP_IPSEC_SESSION_POOL_NAME,
																  DP_IPSEC_NB_SESSIONS, session_size,
																  0, 0, socket_id);
	if (!dp_ipsec_session_pool) {
		DPS_LOG_ERR("Cannot create crypto session pool", DP_LOG_RET(rte_errno));
		return DP_ERROR;
	}

	// The private data holds the nonce and the authenticated data, see dp_ipsec_prepare_op()
	dp_ipsec_op_pool = rte_crypto_op_pool_create(DP_IPSEC_OP_POOL_NAME, RTE_CRYPTO_OP_TYPE_SYMMETRIC,
												 DP_IPSEC_OP_POOL_SIZE, DP_IPSEC_OP_CACHE_SIZE,
												 DP_IPSEC_OP_PRIV_SIZE, socket_id);
	if (!dp_ipsec_op_pool) {
		DPS_LOG_ERR("Cannot create crypto operation pool", DP_LOG_RET(rte_errno));
		return DP_ERROR;
	}

	return DP_OK;
}

static int dp_ipsec_create_sad(int socket_id)
{
	struct rte_ipsec_sad_conf conf = {
		.socket_id = socket_id,
		.max_sa = {
			// Every specific rule also gets an entry in the SPI-only table, one per distinct
			// SPI, so that one has to be sized too or adds would fail past its default of 8
			[RTE_IPSEC_SAD_SPI_ONLY] = DP_IPSEC_MAX_SA,
			[RTE_IPSEC_SAD_SPI_DIP_SIP] = DP_IPSEC_MAX_SA,
		},
		.flags = RTE_IPSEC_SAD_FLAG_IPV6,
	};

	dp_ipsec_sad = rte_ipsec_sad_create(DP_IPSEC_SAD_NAME, &conf);
	if (!dp_ipsec_sad) {
		DPS_LOG_ERR("Cannot create the Security Association Database", DP_LOG_RET(rte_errno));
		return DP_ERROR;
	}

	return DP_OK;
}

int dp_ipsec_init(int socket_id)
{
	int ret;

	if (!dp_conf_is_ipsec_enabled())
		return DP_OK;

	if (DP_FAILED(dp_ipsec_create_device(socket_id))
		|| DP_FAILED(dp_ipsec_create_pools(socket_id))
		|| DP_FAILED(dp_ipsec_create_sad(socket_id)))
		return DP_ERROR;

	ret = rte_cryptodev_start(dp_ipsec_dev_id);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot start crypto device", DP_LOG_RET(ret));
		return DP_ERROR;
	}

	dp_ipsec_active = true;
	dp_ipsec_seq_sync_on = dp_conf_is_sync_enabled();
	DPS_LOG_INFO("IPsec enabled", DP_LOG_NAME(DP_IPSEC_CRYPTODEV_NAME));
	return DP_OK;
}

bool dp_ipsec_is_enabled(void)
{
	return dp_ipsec_active;
}

void dp_ipsec_free(void)
{
	if (dp_ipsec_active) {
		rte_cryptodev_stop(dp_ipsec_dev_id);
		dp_ipsec_active = false;
	}

	for (size_t i = 0; i < RTE_DIM(dp_ipsec_sas); ++i) {
		if (!dp_ipsec_sas[i])
			continue;
		dp_ipsec_free_sa(dp_ipsec_sas[i]);
		dp_ipsec_sas[i] = NULL;
	}

	if (dp_ipsec_sad) {
		rte_ipsec_sad_destroy(dp_ipsec_sad);
		dp_ipsec_sad = NULL;
	}

	if (dp_ipsec_op_pool)
		rte_mempool_free(dp_ipsec_op_pool);
	if (dp_ipsec_session_pool)
		rte_mempool_free(dp_ipsec_session_pool);
}

void dp_ipsec_build_key(union rte_ipsec_sad_key *key,
						uint32_t lookup_spi, const union dp_ipv6 *src, const union dp_ipv6 *dst)
{
	// The SAD matches all sixteen bytes, so the prefix length lives in the keys handed to it
	union dp_ipv6 masked_src = { ._prefix = src->_prefix, ._suffix = 0 };
	union dp_ipv6 masked_dst = { ._prefix = dst->_prefix, ._suffix = 0 };

	static_assert(DP_IPSEC_ADDR_PREFIX_LEN == 64, "dp_ipsec_build_key() only masks at 64 bits");

	key->v6.spi = lookup_spi;
	dp_ipv6_to_rte(&masked_dst, &key->v6.dip);
	dp_ipv6_to_rte(&masked_src, &key->v6.sip);
}

void dp_ipsec_lookup_sa(const union rte_ipsec_sad_key *keys[], struct dp_ipsec_sa *sas[], uint16_t count)
{
	// Entries that do not match are set to NULL by the lookup itself
	rte_ipsec_sad_lookup(dp_ipsec_sad, keys, (void **)sas, count);
}

// An inbound association is named by what the packet carries, because that is all ipsec_decap has
// to go on. An outbound one is named by the VNI whose traffic it protects - ipsec_encap cannot
// read an SPI off a packet that is not ESP yet - which leaves its wire SPI free to be whatever
// the two ends agreed on, and free to change without moving the entry. See "The lookup SPI is
// not the wire SPI" in docs/concepts/ipsec.md.
static uint32_t dp_ipsec_get_lookup_spi(const struct dp_ipsec_sa_spec *spec)
{
	return spec->dir == DP_IPSEC_DIR_EGRESS ? spec->vni : spec->spi;
}

static struct dp_ipsec_sa *dp_ipsec_lookup_one(const struct dp_ipsec_sa_spec *spec)
{
	union rte_ipsec_sad_key key;
	const union rte_ipsec_sad_key *keyptr = &key;
	struct dp_ipsec_sa *sa = NULL;

	dp_ipsec_build_key(&key, dp_ipsec_get_lookup_spi(spec), &spec->src, &spec->dst);
	dp_ipsec_lookup_sa(&keyptr, &sa, 1);

	return sa;
}

// The lookup above only matched what the direction is keyed on, and the addresses only to their
// prefix. The rest of the identity is checked here so that an association named by a stale field
// is not found at all, rather than resolving to the entry that happens to share its key.
static struct dp_ipsec_sa *dp_ipsec_find_sa(const struct dp_ipsec_sa_spec *spec)
{
	struct dp_ipsec_sa *sa = dp_ipsec_lookup_one(spec);

	if (!sa)
		return NULL;

	if (sa->dir != spec->dir || sa->vni != spec->vni || sa->spi != spec->spi)
		return NULL;

	return sa;
}

// Every underlay address this instance generates takes its first 64 bits from the configured
// underlay address (see dp_generate_ul_ipv6()), so a Security Association whose local side
// says anything else could never match a packet. Refusing it at creation turns a swapped pair
// of addresses into an error instead of a tunnel that silently drops everything.
static bool dp_ipsec_is_local_side_valid(const struct dp_ipsec_sa *request)
{
	const union dp_ipv6 *local = request->dir == DP_IPSEC_DIR_EGRESS ? &request->src : &request->dst;

	return local->_prefix == dp_conf_get_underlay_ip()->_prefix;
}

// An outbound association has no anti-replay window: librte_ipsec only sizes a replay bitmap for
// the inbound direction and ignores the field entirely otherwise. Refusing a non-zero value there
// keeps dp_ipsec_get_sa() from reporting a number that protects nothing, the same reason
// dp_ipsec_is_local_side_valid() refuses a swapped address pair. The upper bound is dpservice's
// own, see DP_IPSEC_REPLAY_WINDOW_MAX.
static bool dp_ipsec_is_replay_window_valid(const struct dp_ipsec_sa *request)
{
	if (request->dir == DP_IPSEC_DIR_EGRESS)
		return request->replay_window == 0;

	return request->replay_window <= DP_IPSEC_REPLAY_WINDOW_MAX;
}

// Everything a request asks for, built into an association that is ready to be filed: its own
// crypto session and its own librte_ipsec state, with the addresses already masked to what the
// SAD matches. Nothing here is published anywhere, so a failure leaves the database untouched -
// which is what lets dp_ipsec_update_sa() build a replacement while the old one keeps encrypting.
static int dp_ipsec_build_sa(const struct dp_ipsec_sa *request, uint32_t lookup_spi,
							 struct dp_ipsec_sa **out)
{
	union rte_ipsec_sad_key key;
	struct rte_crypto_sym_xform xform;
	struct dp_ipsec_sa *sa;

	// rte_ipsec_sad_add() requires the stored pointer to be at least 4-byte aligned
	sa = rte_zmalloc("ipsec_sa", sizeof(*sa), RTE_CACHE_LINE_SIZE);
	if (!sa) {
		DPS_LOG_ERR("Cannot allocate Security Association");
		return DP_GRPC_ERR_OUT_OF_MEMORY;
	}

	// union dp_ipv6 has const members, so the struct cannot be assigned as a whole
	rte_memcpy(sa, request, sizeof(*sa));
	sa->salt_len = (uint16_t)dp_ipsec_algos[sa->algo].salt_len;
	sa->ipsec_sa = NULL;
	sa->session = NULL;
	// librte_ipsec starts an egress association at 1, and an ingress one has authenticated nothing
	sa->seq = sa->dir == DP_IPSEC_DIR_EGRESS ? 1 : 0;
	sa->synced_seq = 0;
	sa->synced_at_ns = 0;
	sa->blocked = false;

	dp_ipsec_fill_xform(&xform, sa);

	sa->session = rte_cryptodev_sym_session_create(dp_ipsec_dev_id, &xform, dp_ipsec_session_pool);
	if (!sa->session) {
		DPS_LOG_ERR("Cannot create crypto session", DP_LOG_RET(rte_errno));
		dp_ipsec_free_sa(sa);
		return DP_GRPC_ERR_SA_CREATE;
	}

	if (DP_FAILED(dp_ipsec_create_ipsec_sa(sa, &xform))) {
		dp_ipsec_free_sa(sa);
		return DP_GRPC_ERR_SA_CREATE;
	}

	dp_ipsec_build_key(&key, lookup_spi, &sa->src, &sa->dst);
	// Store what is actually matched, so that a later lookup or delete needs no re-masking
	dp_ipv6_from_rte(&sa->src, &key.v6.sip);
	dp_ipv6_from_rte(&sa->dst, &key.v6.dip);

	*out = sa;
	return DP_GRPC_OK;
}

// The slot the association occupies in dp_ipsec_sas[], which is the owning reference the SAD
// itself does not give back. RTE_DIM(dp_ipsec_sas) if it is not there, which cannot happen.
static size_t dp_ipsec_get_slot(const struct dp_ipsec_sa *sa)
{
	size_t slot;

	for (slot = 0; slot < RTE_DIM(dp_ipsec_sas); ++slot)
		if (dp_ipsec_sas[slot] == sa)
			break;

	return slot;
}

int dp_ipsec_create_sa(const struct dp_ipsec_sa *request)
{
	struct dp_ipsec_sa_spec spec = {
		.spi = request->spi,
		.vni = request->vni,
		.dir = request->dir,
		.src = request->src,
		.dst = request->dst,
	};
	union rte_ipsec_sad_key key;
	struct dp_ipsec_sa *sa;
	size_t slot;
	int ret;

	if (!dp_ipsec_sad)
		return DP_GRPC_ERR_IPSEC_DISABLED;

	if (request->algo >= DP_IPSEC_ALGO_MAX)
		return DP_GRPC_ERR_SA_ALGO;

	if (!dp_ipsec_is_local_side_valid(request))
		return DP_GRPC_ERR_SA_BAD_ADDR;

	if (!dp_ipsec_is_replay_window_valid(request))
		return DP_GRPC_ERR_SA_REPLAY_WINDOW;

	// The SAD would silently overwrite the entry and leak what it used to point at, because
	// rte_hash_add_key_with_hash_data() updates an existing key and reports success.
	// Deliberately dp_ipsec_lookup_one() and not dp_ipsec_find_sa(): what cannot be held twice
	// is one lookup SPI, so an egress association collides with one already filed under the same
	// VNI and peer however different the rest of its identity is. Replacing that one is what
	// dp_ipsec_update_sa() is for.
	if (dp_ipsec_lookup_one(&spec))
		return DP_GRPC_ERR_SA_EXISTS;

	for (slot = 0; slot < RTE_DIM(dp_ipsec_sas); ++slot)
		if (!dp_ipsec_sas[slot])
			break;
	if (slot == RTE_DIM(dp_ipsec_sas))
		return DP_GRPC_ERR_LIMIT_REACHED;

	ret = dp_ipsec_build_sa(request, dp_ipsec_get_lookup_spi(&spec), &sa);
	if (DP_FAILED(ret))
		return ret;

	dp_ipsec_build_key(&key, dp_ipsec_get_lookup_spi(&spec), &sa->src, &sa->dst);

	ret = rte_ipsec_sad_add(dp_ipsec_sad, &key, RTE_IPSEC_SAD_SPI_DIP_SIP, sa);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot add Security Association to the database", DP_LOG_RET(ret));
		dp_ipsec_free_sa(sa);
		return DP_GRPC_ERR_SA_CREATE;
	}

	dp_ipsec_sas[slot] = sa;
	dp_ipsec_seq_sync_request();
	return DP_GRPC_OK;
}

int dp_ipsec_update_sa(const struct dp_ipsec_sa_spec *spec, const struct dp_ipsec_sa *request)
{
	union rte_ipsec_sad_key key;
	struct dp_ipsec_sa *old_sa;
	struct dp_ipsec_sa *new_sa;
	size_t slot;
	int ret;

	if (!dp_ipsec_sad)
		return DP_GRPC_ERR_IPSEC_DISABLED;

	// An ingress association is filed under the SPI its frames carry, so replacing one in place
	// could not change that SPI without moving the entry - and rotating its key in place would be
	// worse than what the inbound path already offers, which is a second association alongside the
	// old one for as long as both are needed. See "Egress associations are rekeyed by
	// replacement" in docs/concepts/ipsec.md.
	if (spec->dir != DP_IPSEC_DIR_EGRESS)
		return DP_GRPC_ERR_SA_DIRECTION;

	if (request->algo >= DP_IPSEC_ALGO_MAX)
		return DP_GRPC_ERR_SA_ALGO;

	if (!dp_ipsec_is_local_side_valid(request))
		return DP_GRPC_ERR_SA_BAD_ADDR;

	if (!dp_ipsec_is_replay_window_valid(request))
		return DP_GRPC_ERR_SA_REPLAY_WINDOW;

	// The full identity is matched, exactly as Get and Delete match it, so a caller naming the
	// association by a wire SPI it no longer carries replaces nothing instead of replacing
	// whatever took its place.
	old_sa = dp_ipsec_find_sa(spec);
	if (!old_sa)
		return DP_GRPC_ERR_SA_NOT_FOUND;

	slot = dp_ipsec_get_slot(old_sa);
	if (slot == RTE_DIM(dp_ipsec_sas)) {
		DPS_LOG_ERR("Security Association is in the database but owned by nothing");
		return DP_GRPC_ERR_SA_NOT_FOUND;
	}

	// Built before anything is published, so that a failure here is indistinguishable from a
	// request that was never sent: the association below is still the one the SAD points at,
	// still encrypting, with its sequence number untouched.
	ret = dp_ipsec_build_sa(request, dp_ipsec_get_lookup_spi(spec), &new_sa);
	if (DP_FAILED(ret))
		return ret;

	// The lookup SPI of an egress association is its VNI and the addresses are matched on their
	// prefix, so this is the key the old association is already filed under. rte_ipsec_sad_add()
	// overwrites an existing key and reports success - the very behaviour dp_ipsec_create_sa()
	// has to guard against is what a replacement wants, and it is what closes the gap that
	// deleting first would open. It does not disturb the entry if it fails.
	dp_ipsec_build_key(&key, dp_ipsec_get_lookup_spi(spec), &new_sa->src, &new_sa->dst);

	ret = rte_ipsec_sad_add(dp_ipsec_sad, &key, RTE_IPSEC_SAD_SPI_DIP_SIP, new_sa);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot replace Security Association in the database", DP_LOG_RET(ret));
		dp_ipsec_free_sa(new_sa);
		return DP_GRPC_ERR_SA_CREATE;
	}

	// The replacement takes over the slot rather than asking for one, so a host holding the
	// maximum number of associations can still rekey every one of them
	dp_ipsec_sas[slot] = new_sa;
	// Safe for the reason dp_ipsec_delete_sa() can free right away: the only thread that could
	// be holding this pointer is the one running here
	dp_ipsec_free_sa(old_sa);
	dp_ipsec_seq_sync_request();

	return DP_GRPC_OK;
}

int dp_ipsec_delete_sa(const struct dp_ipsec_sa_spec *spec)
{
	union rte_ipsec_sad_key key;
	struct dp_ipsec_sa *sa;
	size_t slot;
	int ret;

	if (!dp_ipsec_sad)
		return DP_GRPC_ERR_IPSEC_DISABLED;

	sa = dp_ipsec_find_sa(spec);
	if (!sa)
		return DP_GRPC_ERR_SA_NOT_FOUND;

	dp_ipsec_build_key(&key, dp_ipsec_get_lookup_spi(spec), &spec->src, &spec->dst);
	ret = rte_ipsec_sad_del(dp_ipsec_sad, &key, RTE_IPSEC_SAD_SPI_DIP_SIP);
	if (DP_FAILED(ret)) {
		DPS_LOG_ERR("Cannot remove Security Association from the database", DP_LOG_RET(ret));
		return DP_GRPC_ERR_SA_NOT_FOUND;
	}

	// Freeing right away is safe: the only thread that can be holding this pointer is the one
	// running here, and no lookup result outlives the node call that obtained it
	slot = dp_ipsec_get_slot(sa);
	if (slot < RTE_DIM(dp_ipsec_sas))
		dp_ipsec_sas[slot] = NULL;
	dp_ipsec_free_sa(sa);
	dp_ipsec_seq_sync_request();

	return DP_GRPC_OK;
}

int dp_ipsec_get_sa(const struct dp_ipsec_sa_spec *spec, struct dp_ipsec_sa *out)
{
	struct dp_ipsec_sa *sa;

	if (!dp_ipsec_sad)
		return DP_GRPC_ERR_IPSEC_DISABLED;

	sa = dp_ipsec_find_sa(spec);
	if (!sa)
		return DP_GRPC_ERR_SA_NOT_FOUND;

	rte_memcpy(out, sa, sizeof(*out));
	return DP_GRPC_OK;
}

int dp_ipsec_list_sas(struct dp_grpc_responder *responder)
{
	struct dpgrpc_ipsec_sa_id *reply;
	const struct dp_ipsec_sa *sa;

	if (!dp_ipsec_sad)
		return DP_GRPC_ERR_IPSEC_DISABLED;

	dp_grpc_set_multireply(responder, sizeof(*reply));

	for (size_t i = 0; i < RTE_DIM(dp_ipsec_sas); ++i) {
		sa = dp_ipsec_sas[i];
		if (!sa)
			continue;

		reply = dp_grpc_add_reply(responder);
		if (!reply)
			return DP_GRPC_ERR_OUT_OF_MEMORY;

		reply->spi = sa->spi;
		reply->vni = sa->vni;
		reply->dir = sa->dir;
		// the stored addresses are the masked ones, i.e. what is actually being matched
		dp_copy_ipv6(&reply->src, &sa->src);
		dp_copy_ipv6(&reply->dst, &sa->dst);
	}

	return DP_GRPC_OK;
}

static uint64_t dp_ipsec_monotonic_ns(void)
{
	struct timespec now;

	// cannot fail with a valid clock and a valid pointer
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * NS_PER_S + (uint64_t)now.tv_nsec;
}

static const union dp_ipv6 *dp_ipsec_get_peer(const struct dp_ipsec_sa *sa)
{
	return sa->dir == DP_IPSEC_DIR_EGRESS ? &sa->dst : &sa->src;
}

void dp_ipsec_seq_sync_request(void)
{
	dp_ipsec_seq_sync_requested = true;
}

void dp_ipsec_seq_sync_tick(void)
{
	struct dp_sync_ipsec_seq_entry entries[DP_SYNC_IPSEC_SEQ_MAX_ENTRIES];
	uint16_t count = 0;
	uint64_t cycles;
	uint64_t timestamp_ns;

	if (!dp_ipsec_seq_sync_on)
		return;

	cycles = rte_get_timer_cycles();
	if (!dp_ipsec_seq_sync_requested && cycles < dp_ipsec_seq_sync_next_cycles)
		return;

	dp_ipsec_seq_sync_requested = false;
	dp_ipsec_seq_sync_next_cycles = cycles + DP_IPSEC_SEQ_SYNC_INTERVAL_S * rte_get_timer_hz();

	// before any counter is read, so that this can only make them look older than they are
	timestamp_ns = dp_ipsec_monotonic_ns();

	for (size_t i = 0; i < RTE_DIM(dp_ipsec_sas); ++i) {
		const struct dp_ipsec_sa *sa = dp_ipsec_sas[i];
		struct dp_sync_ipsec_seq_entry *entry = &entries[count];

		if (!sa)
			continue;

		entry->seq = sa->seq;
		entry->vni = sa->vni;
		entry->spi = sa->spi;
		entry->dir = (uint8_t)sa->dir;
		rte_memcpy(entry->peer, dp_ipsec_get_peer(sa)->bytes, sizeof(entry->peer));

		if (++count == RTE_DIM(entries)) {
			dp_sync_send_ipsec_seq(timestamp_ns, entries, count);  // a lost frame only ages its entries
			count = 0;
		}
	}

	if (count)
		dp_sync_send_ipsec_seq(timestamp_ns, entries, count);  // a lost frame only ages its entries
}

void dp_ipsec_seq_sync_receive(const struct dp_sync_msg_ipsec_seq *msg, size_t len)
{
	if (!dp_ipsec_seq_sync_on)
		return;

	if (len < sizeof(*msg) || len < sizeof(*msg) + msg->count * sizeof(msg->entries[0])) {
		DPS_LOG_WARNING("Invalid sync IPsec message length", DP_LOG_VALUE(len));
		return;
	}

	for (uint16_t i = 0; i < msg->count; ++i) {
		const struct dp_sync_ipsec_seq_entry *entry = &msg->entries[i];

		for (size_t j = 0; j < RTE_DIM(dp_ipsec_sas); ++j) {
			struct dp_ipsec_sa *sa = dp_ipsec_sas[j];

			if (sa && sa->vni == entry->vni && sa->spi == entry->spi && (uint8_t)sa->dir == entry->dir
				&& !memcmp(dp_ipsec_get_peer(sa)->bytes, entry->peer, sizeof(entry->peer))) {
				sa->synced_seq = entry->seq;
				sa->synced_at_ns = msg->timestamp_ns;
				break;
			}
		}
	}
}

static void dp_ipsec_activate_egress(struct dp_ipsec_sa *sa, uint64_t now_ns)
{
	uint64_t age_ns = now_ns > sa->synced_at_ns ? now_ns - sa->synced_at_ns : 0;
	uint64_t first_seq;

	if (!sa->esn) {
		// Its counter is 32 bits wide, and it may not wrap
		DPS_LOG_ERR("Blocking egress Security Association, it cannot continue without extended sequence numbers",
					DP_LOG_VNI(sa->vni), DP_LOG_VALUE(sa->spi));
		sa->blocked = true;
		return;
	}

	if (!sa->synced_at_ns || age_ns > DP_IPSEC_SEQ_MAX_AGE_NS) {
		DPS_LOG_ERR("Blocking egress Security Association until a rekey, how far it has counted is unknown",
					DP_LOG_VNI(sa->vni), DP_LOG_VALUE(sa->spi), DP_LOG_VALUE(age_ns));
		sa->blocked = true;
		return;
	}

	// age_ns is at most 7 seconds, so this does not overflow
	first_seq = sa->synced_seq + DP_IPSEC_SEQ_JUMP_FLOOR + age_ns * DP_IPSEC_SEQ_MAX_RATE / NS_PER_S;

	if (DP_FAILED(dp_ipsec_restart_at(sa, first_seq))) {
		DPS_LOG_ERR("Blocking egress Security Association until a rekey, it cannot be moved to its new position",
					DP_LOG_VNI(sa->vni), DP_LOG_VALUE(sa->spi));
		sa->blocked = true;
		return;
	}
	sa->seq = first_seq;
}

// A stale position cannot repeat a nonce, as the sender picks those, so this does not look at its age
static void dp_ipsec_activate_ingress(struct dp_ipsec_sa *sa)
{
	if (!sa->esn || !sa->synced_at_ns)
		return;

	// The restart has already wiped librte_ipsec's state for it, so it cannot simply stay where it was
	if (DP_FAILED(dp_ipsec_restart_at(sa, sa->synced_seq))) {
		DPS_LOG_ERR("Blocking ingress Security Association until it is replaced, it cannot be moved to its last position",
					DP_LOG_VNI(sa->vni), DP_LOG_VALUE(sa->spi));
		sa->blocked = true;
		return;
	}
	sa->seq = sa->synced_seq;
}

void dp_ipsec_seq_sync_activate(void)
{
	uint64_t now_ns;

	if (!dp_ipsec_seq_sync_on)
		return;

	now_ns = dp_ipsec_monotonic_ns();

	for (size_t i = 0; i < RTE_DIM(dp_ipsec_sas); ++i) {
		struct dp_ipsec_sa *sa = dp_ipsec_sas[i];

		if (!sa)
			continue;

		if (sa->dir == DP_IPSEC_DIR_EGRESS)
			dp_ipsec_activate_egress(sa, now_ns);
		else
			dp_ipsec_activate_ingress(sa);
	}

	// a new Standby should hear of the new values as soon as it is back
	dp_ipsec_seq_sync_request();
}

void dp_ipsec_count_blocked_drop(void)
{
	__atomic_add_fetch(&dp_ipsec_blocked_drops, 1, __ATOMIC_RELAXED);
}

uint64_t dp_ipsec_get_blocked_drops(void)
{
	return __atomic_load_n(&dp_ipsec_blocked_drops, __ATOMIC_RELAXED);
}

uint16_t dp_ipsec_process_burst(struct rte_crypto_op *ops[], uint16_t count)
{
	uint16_t enqueued;
	uint16_t dequeued = 0;

	enqueued = rte_cryptodev_enqueue_burst(dp_ipsec_dev_id, DP_IPSEC_QUEUE_PAIR, ops, count);
	if (unlikely(enqueued < count))
		DPS_LOG_WARNING("Cannot enqueue all crypto operations", DP_LOG_VALUE(enqueued), DP_LOG_MAX(count));

	for (int i = 0; i < DP_IPSEC_DEQUEUE_RETRIES && dequeued < enqueued; ++i)
		dequeued += rte_cryptodev_dequeue_burst(dp_ipsec_dev_id, DP_IPSEC_QUEUE_PAIR,
												&ops[dequeued], enqueued - dequeued);

	if (unlikely(dequeued < enqueued))
		DPS_LOG_WARNING("Crypto operations did not complete", DP_LOG_VALUE(dequeued), DP_LOG_MAX(enqueued));

	return dequeued;
}
