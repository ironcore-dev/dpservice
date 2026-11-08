# SPDX-FileCopyrightText: SAP SE or an SAP affiliate company and IronCore contributors
# SPDX-License-Identifier: Apache-2.0

import ipaddress
import json
import socket
import struct
import time

import pytest

from helpers import *
from ipsec_peer import IpsecPeer, assert_esp_framing

# Sequence sync, see "Sequence sync" in docs/concepts/ipsec.md. Both instances hold the same
# associations, and each test here has the secondary one take over from what the primary reported.
#
# The primary keeps running when the secondary takes over, as become_active() only releases the
# lock pytest holds for it, so each has its own TAPs and the frames each sends can be told apart.
# Every test puts the primary's associations back at the end, as it outlives them. The secondary is
# started anew for each test.
#
# It all has to run on extended sequence numbers, which is the only thing a new Active continues on.

udp_sport = 1234
udp_dport = 12345
udp_payload = b"sequence sync"
ipip_proto = 4
neigh_ov_ip = f"{neigh_vni1_ov_ip_prefix}.147"

# as in src/dp_ipsec.c, which these tests hold it to
jump_floor = 1 << 20
max_rate = 1 << 29
two32 = 1 << 32
# longer than the age limit there
block_after = 7.5

# how long a batch can take: one is sent per second, and this waits for the next
batch_wait = 1.5

# DP_IPSEC_MAX_SA
sa_table_size = 64

egress_args = (vni1, ipsec_spi_egress, "egress", local_ul_ipv6, neigh_vni1_ul_ipv6)
ingress_args = (vni1, ipsec_spi_ingress, "ingress", neigh_vni1_ul_ipv6, local_ul_ipv6)


def is_test_udp_pkt(pkt):
	return UDP in pkt and pkt[UDP].dport == udp_dport


def install_esn_pair(grpc_client):
	grpc_client.delsa(*egress_args)
	grpc_client.delsa(*ingress_args)
	grpc_client.addsa(*egress_args, ipsec_key_esn_egress, ipsec_salt_esn_egress, esn=True)
	grpc_client.addsa(*ingress_args, ipsec_key_esn_ingress, ipsec_salt_esn_ingress,
					  replay_window=ipsec_replay_window, esn=True)


def restore_pair(grpc_client):
	grpc_client.delsa(*egress_args)
	grpc_client.delsa(*ingress_args)
	grpc_client.addsa(*egress_args, ipsec_key_egress, ipsec_salt_egress)
	grpc_client.addsa(*ingress_args, ipsec_key_ingress, ipsec_salt_ingress, replay_window=ipsec_replay_window)


# What the Active reports on the sync bridge. dpservice's own struct dp_sync_msg_ipsec_seq, as
# nothing else says how far an association has counted: a few frames are lost in the jump, whose age
# alone comes to hundreds of millions, and an association would need to send more than the floor for
# a wrong count to show up in anything a peer sees.
sync_ethertype = 0x88B5
sync_msg_ipsec_seq = 6
sync_entry_format = "<QIIB16s"
sync_entry_len = struct.calcsize(sync_entry_format)
dir_ingress, dir_egress = 0, 1


def is_seq_batch(pkt):
	return pkt[Ether].type == sync_ethertype and raw(pkt[Ether].payload)[0] == sync_msg_ipsec_seq


def batch_entries(pkt):
	payload = raw(pkt[Ether].payload)
	timestamp_ns, count = struct.unpack_from("<QH", payload, 1)
	entries = {}
	for i in range(count):
		seq, vni, spi, direction, peer = struct.unpack_from(sync_entry_format, payload, 11 + i * sync_entry_len)
		entries[(vni, spi, direction, socket.inet_ntop(socket.AF_INET6, peer))] = seq
	return timestamp_ns, entries


def next_batch_entries():
	# the next full one, as one may already be on its way with the older values
	pkts = sniff(count=2, lfilter=is_seq_batch, iface=sync_tap_a, timeout=3)
	assert len(pkts) == 2, \
		"The Active did not send a batch every second"
	return batch_entries(pkts[-1])[1]


def peer_of(ul_ipv6):
	return str(ipaddress.IPv6Network(f"{ul_ipv6}/64", strict=False).network_address)


# The peer's side of it
def peer_decrypt(pkt, key=ipsec_key_esn_egress, salt=ipsec_salt_esn_egress, spi=ipsec_spi_egress):
	sa = IpsecPeer._sa(spi, key, salt, esn=True)
	return sa.decrypt(pkt[IPv6].copy())


def send_from_vm(vm_tap, pf_tap):
	frame = (Ether(dst=PF0.mac, src=VM1.mac) /
			 IP(dst=neigh_ov_ip, src=VM1.ip) /
			 UDP(sport=udp_sport, dport=udp_dport) /
			 Raw(udp_payload))
	threading.Thread(target=delayed_sendp, args=(frame, vm_tap)).start()
	return sniff(count=1, lfilter=is_esp_pkt, iface=pf_tap, timeout=sniff_short_timeout)


def send_seen_on_wire(vm_tap, pf_tap):
	pkts = send_from_vm(vm_tap, pf_tap)
	assert len(pkts) == 1, \
		f"No ESP frame left through {pf_tap}"
	return pkts[0]


def peer_frame(seq, upper, ul_dst):
	sa = IpsecPeer._sa(ipsec_spi_ingress, ipsec_key_esn_ingress, ipsec_salt_esn_ingress, esn=True)
	tunneled = (IPv6(src=neigh_vni1_ul_ipv6, dst=ul_dst, nh=ipip_proto) /
				IP(dst=neigh_ov_ip, src=VM1.ip) /
				UDP(sport=udp_sport, dport=udp_dport) /
				Raw(udp_payload))
	return Ether(dst=PF0.mac, src=PF0.mac) / sa.encrypt(tunneled, seq_num=seq, esn_en=True, esn=upper)


def is_delivered(frame, pf_tap, vm_tap):
	threading.Thread(target=delayed_sendp, args=(frame, pf_tap)).start()
	return len(sniff(count=1, lfilter=is_test_udp_pkt, iface=vm_tap, timeout=sniff_short_timeout)) == 1


# Losing every batch from here on, while the primary goes on
class SyncCut:

	def __enter__(self):
		run_command(f"ip link set {sync_tap_a} nomaster")
		return self

	def __exit__(self, *args):
		run_command(f"ip link set {sync_tap_a} master {sync_bridge}")


# Asked of the secondary's telemetry socket directly, as test_telemetry.py does: the tester image
# carries DPDK's libraries but none of its scripts, dpdk-telemetry.py included
def blocked_drops():
	request = "/dp_service/ipsec/blocked_drops"

	with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
		client.connect("/var/run/dpdk/hatest/dpdk_telemetry.v2")
		client.recv(1024)
		client.send(request.encode())
		return json.loads(client.recv(1024).decode())[request]["dropped"]


@pytest.fixture
def esn_pairs(prepare_ifaces, prepare_ifaces_b, grpc_client, grpc_client_b):
	install_esn_pair(grpc_client)
	install_esn_pair(grpc_client_b)
	yield
	restore_pair(grpc_client)


# A new Active continues above what the old one reported, by the floor and by the age of the report,
# under the same key and salt. The peer decrypts it with what it has held all along.
def test_ipsec_ha_egress_jumps_as_the_formula_says(esn_pairs, dp_service_b):
	for _ in range(3):
		last = send_seen_on_wire(VM1.tap, PF0.tap)[ESP].seq
	sent_at = time.monotonic()
	time.sleep(batch_wait)

	dp_service_b.become_active()
	pkt = send_seen_on_wire(VM1.tap_b, PF0.tap_b)
	age = time.monotonic() - sent_at

	first = pkt[ESP].seq
	assert first >= last + 1 + jump_floor, \
		f"New Active went on at {first}, after the old one's {last}, which is below the floor"
	assert first <= last + 1 + jump_floor + int((age + 1) * max_rate), \
		f"New Active went on at {first}, after the old one's {last}, which is above the formula for {age:.1f}s"

	tunneled = peer_decrypt(pkt)
	assert tunneled[IP].dst == neigh_ov_ip, \
		"New Active's frame does not decrypt to what was sent"
	assert_esp_framing(pkt[ESP], tunneled)

	following = send_seen_on_wire(VM1.tap_b, PF0.tap_b)[ESP].seq
	assert following == first + 1, \
		f"New Active went on from {first} to {following}"


# A lost batch only ages what the Standby knows, and the jump grows with that
def test_ipsec_ha_lost_batch_makes_a_larger_jump(esn_pairs, dp_service_b):
	last = send_seen_on_wire(VM1.tap, PF0.tap)[ESP].seq
	time.sleep(batch_wait)

	with SyncCut():
		cut_at = time.monotonic()
		# These are what the lost batches would have told
		for _ in range(3):
			last = send_seen_on_wire(VM1.tap, PF0.tap)[ESP].seq
		time.sleep(2.5)

		dp_service_b.become_active()
		pkt = send_seen_on_wire(VM1.tap_b, PF0.tap_b)
		cut_for = time.monotonic() - cut_at

	first = pkt[ESP].seq
	assert first >= last + 1 + jump_floor + int(cut_for * max_rate) - max_rate // 4, \
		f"New Active went on at {first}, which does not cover the {cut_for:.1f}s since its last batch"
	assert first < two32, \
		f"New Active's jump to {first} would have peers reconstruct the upper half wrongly"
	assert peer_decrypt(pkt)[IP].dst == neigh_ov_ip, \
		"New Active's frame does not decrypt to what was sent"


# With a value too old to trust, nothing may leave under the old association, as anything could have
# been sent since. A rekey is what ends it, and nothing needs restarting for that.
def test_ipsec_ha_old_value_blocks_until_a_rekey(esn_pairs, dp_service_b, grpc_client_b):
	send_seen_on_wire(VM1.tap, PF0.tap)
	time.sleep(batch_wait)

	with SyncCut():
		time.sleep(block_after)
		dp_service_b.become_active()

		assert len(send_from_vm(VM1.tap_b, PF0.tap_b)) == 0, \
			"New Active sent under an association whose value is too old"
		assert blocked_drops() >= 1, \
			"The dropped frame was not counted"

		# ingress is not concerned, it cannot repeat a nonce
		assert is_delivered(peer_frame(1000, 0, VM2.ul_ipv6_b), PF0.tap_b, VM2.tap_b), \
			"New Active does not accept frames while its egress is blocked"

		grpc_client_b.updatesa(*egress_args, ipsec_spi_rekeyed_egress, ipsec_key_rekeyed_egress, ipsec_salt_rekeyed_egress, esn=True)

		pkt = send_seen_on_wire(VM1.tap_b, PF0.tap_b)

	assert pkt[ESP].spi == ipsec_spi_rekeyed_egress, \
		"Frame did not leave under the new association"
	assert pkt[ESP].seq == 1, \
		f"A new association starts at 1, not {pkt[ESP].seq}"
	assert peer_decrypt(pkt, ipsec_key_rekeyed_egress, ipsec_salt_rekeyed_egress, ipsec_spi_rekeyed_egress)[IP].dst == neigh_ov_ip, \
		"Frame under the new association does not decrypt to what was sent"


# An association the Active never reported has no value at all
def test_ipsec_ha_missing_value_blocks(prepare_ifaces, prepare_ifaces_b, grpc_client, grpc_client_b, dp_service_b):
	install_esn_pair(grpc_client)
	try:
		with SyncCut():
			install_esn_pair(grpc_client_b)
			dp_service_b.become_active()
			assert len(send_from_vm(VM1.tap_b, PF0.tap_b)) == 0, \
				"New Active sent under an association it knows nothing about"
	finally:
		restore_pair(grpc_client)


# Without extended sequence numbers the counter is 32 bits wide and may not wrap, so there is no jump
# to make, however fresh the value
def test_ipsec_ha_no_esn_blocks(prepare_ifaces, prepare_ifaces_b, grpc_client, dp_service_b):
	# the secondary's fixture installed the plain pair
	send_seen_on_wire(VM1.tap, PF0.tap)
	time.sleep(batch_wait)
	dp_service_b.become_active()
	assert len(send_from_vm(VM1.tap_b, PF0.tap_b)) == 0, \
		"New Active sent under an association that has no extended sequence numbers"


# Only the lower half travels, so an ingress association has to know the upper half to authenticate
# anything. No frame can be sent past 2^32 from the start, so this walks the window over the edge on
# the primary, which is what an association that lived long enough would have done.
#
# It goes on well past the edge: right after it, a window that lost the upper half still gets it
# right, since it takes a low number following a high one for the wrap that it is.
past_edge = 0x90000000

def cross_2_32_on_primary():
	assert is_delivered(peer_frame(0xfffffff0, 0, VM2.ul_ipv6), PF0.tap, VM2.tap), \
		"Frame just below 2^32 was not delivered"
	assert is_delivered(peer_frame(5, 1, VM2.ul_ipv6), PF0.tap, VM2.tap), \
		"Frame just above 2^32 was not delivered"
	assert is_delivered(peer_frame(past_edge, 1, VM2.ul_ipv6), PF0.tap, VM2.tap), \
		"Frame well past 2^32 was not delivered"


def test_ipsec_ha_new_active_accepts_frames_past_2_32(esn_pairs, dp_service_b):
	cross_2_32_on_primary()
	time.sleep(batch_wait)

	dp_service_b.become_active()

	assert is_delivered(peer_frame(past_edge + 1, 1, VM2.ul_ipv6_b), PF0.tap_b, VM2.tap_b), \
		"New Active does not accept a frame past 2^32"
	assert is_delivered(peer_frame(past_edge + 2, 1, VM2.ul_ipv6_b), PF0.tap_b, VM2.tap_b), \
		"New Active stopped accepting frames past 2^32"
	# the window came over too, not only the upper half
	assert not is_delivered(peer_frame(past_edge - 1000, 1, VM2.ul_ipv6_b), PF0.tap_b, VM2.tap_b), \
		"New Active accepted a frame far below where the old one had got to"


# What the above would come to without the sync, or it would prove nothing
def test_ipsec_ha_without_the_sync_frames_past_2_32_fail(esn_pairs, dp_service_b):
	with SyncCut():
		cross_2_32_on_primary()
		dp_service_b.become_active()

		assert not is_delivered(peer_frame(past_edge + 1, 1, VM2.ul_ipv6_b), PF0.tap_b, VM2.tap_b), \
			"A window that never heard of the upper half authenticated a frame past 2^32"


# The values themselves, exactly: the number the next frame takes on egress, and the highest number
# authenticated on ingress, upper half included.
def test_ipsec_ha_batch_reports_exact_values(esn_pairs):
	for _ in range(3):
		last = send_seen_on_wire(VM1.tap, PF0.tap)[ESP].seq
	assert is_delivered(peer_frame(0xfffffff0, 0, VM2.ul_ipv6), PF0.tap, VM2.tap)
	assert is_delivered(peer_frame(5, 1, VM2.ul_ipv6), PF0.tap, VM2.tap)

	entries = next_batch_entries()
	egress_key = (vni1, ipsec_spi_egress, dir_egress, peer_of(neigh_vni1_ul_ipv6))
	ingress_key = (vni1, ipsec_spi_ingress, dir_ingress, peer_of(neigh_vni1_ul_ipv6))
	assert entries.get(egress_key) == last + 1, \
		f"Reported {entries.get(egress_key)} for egress, after sending {last}"
	assert entries.get(ingress_key) == two32 + 5, \
		f"Reported {entries.get(ingress_key)} for ingress, after authenticating {two32 + 5}"


# A forged frame must not move what a new Active would continue from
def test_ipsec_ha_unauthenticated_frame_moves_nothing(esn_pairs):
	assert is_delivered(peer_frame(1000, 0, VM2.ul_ipv6), PF0.tap, VM2.tap)

	sa = IpsecPeer._sa(ipsec_spi_ingress, ipsec_key_wrong, ipsec_salt_esn_ingress, esn=True)
	tunneled = (IPv6(src=neigh_vni1_ul_ipv6, dst=VM2.ul_ipv6, nh=ipip_proto) /
				IP(dst=neigh_ov_ip, src=VM1.ip) / UDP(sport=udp_sport, dport=udp_dport) / Raw(udp_payload))
	forged = Ether(dst=PF0.mac, src=PF0.mac) / sa.encrypt(tunneled, seq_num=500000, esn_en=True, esn=0)
	assert not is_delivered(forged, PF0.tap, VM2.tap), \
		"Frame with a wrong key was delivered"

	entries = next_batch_entries()
	assert entries[(vni1, ipsec_spi_ingress, dir_ingress, peer_of(neigh_vni1_ul_ipv6))] == 1000, \
		"An unauthenticated frame moved the reported position"


# A Standby needs to hear of a new association before the next tick, as it blocks without a value
def test_ipsec_ha_batch_follows_a_change_at_once(esn_pairs, grpc_client):
	spi = 0x7777
	got = []
	sniffer = threading.Thread(target=lambda: got.extend(
		sniff(count=1, iface=sync_tap_a, timeout=0.6,
			  lfilter=lambda pkt: is_seq_batch(pkt) and (vni1, spi, dir_ingress, peer_of(neigh_vni1_ul_ipv6)) in batch_entries(pkt)[1])))
	# right after one, so that the next one by the clock is nearly a second away
	sniff(count=1, lfilter=is_seq_batch, iface=sync_tap_a, timeout=3)
	sniffer.start()
	time.sleep(0.05)
	grpc_client.addsa(vni1, spi, "ingress", neigh_vni1_ul_ipv6, local_ul_ipv6, ipsec_key_esn_ingress, ipsec_salt_esn_ingress,
					  replay_window=ipsec_replay_window, esn=True)
	try:
		sniffer.join()
		assert got, \
			"No batch followed the new association within its own second"
	finally:
		grpc_client.delsa(vni1, spi, "ingress", neigh_vni1_ul_ipv6, local_ul_ipv6)


# With every association there can be, a batch takes more than one frame, each fitting the MTU and
# standing alone. dp_service.py's pair and this come to the limit of the association table.
def test_ipsec_ha_full_table_fits_frames(esn_pairs, grpc_client):
	spis = [0x8000 + i for i in range(sa_table_size - 2)]
	for spi in spis:
		grpc_client.addsa(vni1, spi, "ingress", neigh_vni1_ul_ipv6, local_ul_ipv6, ipsec_key_esn_ingress, ipsec_salt_esn_ingress,
						  replay_window=ipsec_replay_window, esn=True)
	try:
		time.sleep(0.1)
		pkts = sniff(count=6, lfilter=is_seq_batch, iface=sync_tap_a, timeout=4)
		sizes = [len(pkt) for pkt in pkts]
		assert max(sizes) <= 1514, \
			f"Batch frames do not fit the MTU: {sizes}"
		timestamps = {}
		for pkt in pkts:
			timestamp_ns, entries = batch_entries(pkt)
			timestamps.setdefault(timestamp_ns, {}).update(entries)
		assert any(len(entries) == sa_table_size for entries in timestamps.values()), \
			f"No batch reported all {sa_table_size} associations: {[len(e) for e in timestamps.values()]}"
	finally:
		for spi in spis:
			grpc_client.delsa(vni1, spi, "ingress", neigh_vni1_ul_ipv6, local_ul_ipv6)
