# SPDX-FileCopyrightText: Contributors to the IronCore project
# SPDX-License-Identifier: Apache-2.0

from helpers import *
from scapy.layers.dhcp6 import *
import pytest

PXE_MODE = 0
IPXE_MODE = 1

class SubOptionField(Packet):
	name = "SubOptionField"
	fields_desc = [
		ShortField("subopt_len", None),  # 2 bytes for suboption length
		StrLenField("subopt_data", "", length_from=lambda pkt: pkt.subopt_len)
	]
	def extract_padding(self, p):
		return "", p

# Via library provided DHCP6OptUserClass doesnt consider suboption length, so extend it
class DHCP6OptUserClassWithSubOption(DHCP6OptUserClass):
	fields_desc = [
		ShortEnumField("optcode", 15, dhcp6opts),
		ShortField("optlen", None),
		PacketListField("user_class_data", [], SubOptionField,
						length_from=lambda pkt: pkt.optlen)
	]
	def post_build(self, p, pay):
		if self.optlen is None:
			length = len(p) - 4
			p = p[:2] + struct.pack("!H", length) + p[4:]
		return p + pay

def request_ipv6(vm, pxe_mode):
	DUID = DUID_LL(lladdr=vm.mac)
	IAID = 0x18702501
	pxe_class = None
	expected_url = None
	#Encode the two byte length in the opaque data as per RFC 3315 22.16
	vendor_class_data = b'\x00\x20PXEClient:Arch:00007:UNDI:003016'
	user_class_data = b'iPXE'

	eth = Ether(dst=ipv6_multicast_mac)
	ip6 = IPv6(dst=gateway_ipv6)
	udp = UDP()

	rc_op = DHCP6OptRapidCommit()
	opreq = DHCP6OptOptReq()
	et_op = DHCP6OptElapsedTime()
	cid_op = DHCP6OptClientId(duid=DUID)
	iana_op = DHCP6OptIA_NA(iaid=IAID, T1=0, T2=0)
	if pxe_mode == PXE_MODE:
		pxe_class = DHCP6OptVendorClass(enterprisenum=343, vcdata=vendor_class_data)
	elif pxe_mode == IPXE_MODE:
		suboption_field = SubOptionField(subopt_len=len(user_class_data), subopt_data=user_class_data)
		pxe_class = DHCP6OptUserClassWithSubOption(user_class_data=[suboption_field])
	else:
		assert True, "Unknown pxe mode"

	opt_req = DHCP6OptOptReq(reqopts=[59])

	sol = DHCP6_Solicit(trid=random.randint(0, 16777215))
	pkt = eth / ip6 / udp / sol / iana_op / rc_op / et_op / cid_op / opt_req / pxe_class
	answer = srp1(pkt, iface=vm.tap, type=ETH_P_IPV6, timeout=sniff_timeout)
	validate_checksums(answer)
	duid = answer[DHCP6OptClientId].duid
	assert duid == DUID, \
		f"Bad duid in DHCPv6 Solicit ({duid})"
	assert answer[DHCP6OptIA_NA].iaid == IAID, \
		f"Bad IA id in DHCPv6 Solicit"

	# Extracting the DNS servers from the DHCPv6 reply
	dns_servers = None
	if DHCP6OptDNSServers in answer:
		dns_servers = answer[DHCP6OptDNSServers].dnsservers

	# Check if DNS servers option is in DHCPv6 reply
	assert dns_servers is not None, \
		f"No DNS servers option in DHCPv6 reply"

	# Check if the correct DNS servers are specified in the DHCPv6 reply
	assert dhcpv6_dns1 in dns_servers and dhcpv6_dns2 in dns_servers, \
		f"DHCPv6 reply does not specify the correct DNS servers: {dns_servers} instead of {dhcpv6_dns1} and {dhcpv6_dns2}"

	boot_file_url_option = answer.getlayer(DHCP6OptBootFileUrl)
	assert boot_file_url_option is not None, "Boot File URL option not in DHCPv6 reply"
	boot_file_url = boot_file_url_option.optdata
	if pxe_mode == PXE_MODE:
		expected_url = f"tftp://[{pxe_server}]/{pxe_file_name}"
	else:
		expected_url = f"http://[{pxe_server}]/{ipxe_file_name}"
	assert boot_file_url.decode('utf-8') == expected_url, f"Received Boot File URL is incorrect: {boot_file_url.decode('utf-8')}"

	req = DHCP6_Request()
	iana_op = DHCP6OptIA_NA(iaid=IAID, T1=0, T2=0, ianaopts=[answer[DHCP6OptIAAddress]])
	pkt = eth / ip6 / udp / req / iana_op / rc_op / et_op / cid_op / opreq / pxe_class
	answer = srp1(pkt, iface=vm.tap, type=ETH_P_IPV6, timeout=sniff_timeout)
	validate_checksums(answer)
	duid == answer[DHCP6OptClientId].duid
	assert duid == DUID, \
		f"Bad duid in DHCPv6 Request ({duid})"
	assert answer[DHCP6OptIA_NA].iaid == IAID, \
		f"Bad IA id in DHCPv6 Request"
	assigned_ipv6 = answer[DHCP6OptIAAddress].addr
	assert assigned_ipv6 == vm.ipv6, \
		f"Wrong address assigned ({assigned_ipv6})"

	req = DHCP6_Confirm()
	pkt = eth / ip6 / udp / req / et_op
	answer = srp1(pkt, iface=vm.tap, type=ETH_P_IPV6, timeout=sniff_timeout)
	validate_checksums(answer)
	assert DHCP6_Reply in answer, \
		f"No proper reply to DHCPv6 confirm packet"


def test_dhcpv6_vf0(prepare_ifaces):
	request_ipv6(VM1, PXE_MODE)

def test_dhcpv6_vf1(prepare_ifaces):
	request_ipv6(VM2, IPXE_MODE)


def make_dhcpv6_pkt(msg_class, vm, iaid=0xBEEF0001):
	DUID = DUID_LL(lladdr=vm.mac)
	return (Ether(dst=ipv6_multicast_mac) / IPv6(dst=gateway_ipv6) / UDP() /
	        msg_class(trid=random.randint(0, 16777215)) /
	        DHCP6OptIA_NA(iaid=iaid, T1=0, T2=0) /
	        DHCP6OptClientId(duid=DUID))


@pytest.fixture(scope="function")
def ipv4only_iface(prepare_ifaces, grpc_client):
	interface_init(VM4.tap)
	VM4.ul_ipv6 = grpc_client.addinterface(VM4.name, VM4.pci, VM4.vni, VM4.ip, "::")
	yield VM4
	grpc_client.delinterface(VM4.name)


def test_dhcpv6_noaddrsavail_solicit(ipv4only_iface):
	answer = srp1(make_dhcpv6_pkt(DHCP6_Solicit, VM4),
	              iface=VM4.tap, type=ETH_P_IPV6, timeout=sniff_timeout)
	validate_checksums(answer)
	assert DHCP6_Reply in answer
	assert DHCP6OptStatusCode in answer
	assert answer[DHCP6OptStatusCode].statuscode == 2, \
		f"Expected NOADDRSAVAIL (2), got {answer[DHCP6OptStatusCode].statuscode}"

def test_dhcpv6_noaddrsavail_request(ipv4only_iface):
	answer = srp1(make_dhcpv6_pkt(DHCP6_Request, VM4, iaid=0xBEEF0002),
	              iface=VM4.tap, type=ETH_P_IPV6, timeout=sniff_timeout)
	validate_checksums(answer)
	assert DHCP6_Reply in answer
	assert DHCP6OptStatusCode in answer
	assert answer[DHCP6OptStatusCode].statuscode == 2, \
		f"Expected NOADDRSAVAIL (2), got {answer[DHCP6OptStatusCode].statuscode}"

def test_dhcpv6_noaddrsavail_confirm_dropped(ipv4only_iface):
	pkt = (Ether(dst=ipv6_multicast_mac) / IPv6(dst=gateway_ipv6) / UDP() /
	       DHCP6_Confirm(trid=random.randint(0, 16777215)))
	answer = srp1(pkt, iface=VM4.tap, type=ETH_P_IPV6, timeout=sniff_timeout)
	assert answer is None, "Expected no reply for DHCP6_Confirm on IPv4-only interface"


def raw_dhcpv6_option(code, data=b"", declared_len=None):
	if declared_len is None:
		declared_len = len(data)
	return struct.pack("!HH", code, declared_len) + data


def request_raw_dhcpv6_options(vm, options):
	pkt = (Ether(dst=ipv6_multicast_mac) / IPv6(dst=gateway_ipv6) / UDP() /
	       DHCP6_Solicit(trid=random.randint(0, 16777215)) / Raw(options))
	return srp1(pkt, iface=vm.tap, type=ETH_P_IPV6, timeout=sniff_timeout)


def assert_dhcpv6_options_dropped(vm, options):
	answer = request_raw_dhcpv6_options(vm, options)
	if answer is not None:
		answer.show()
	assert answer is None, "Malformed DHCPv6 options must not receive a response"


def test_dhcpv6_raw_clientid_overdeclared_data(prepare_ifaces):
	# Five bytes on the wire cannot satisfy a CLIENTID header plus five data bytes.
	assert_dhcpv6_options_dropped(VM1, raw_dhcpv6_option(1, b"\x00", declared_len=5))


def test_dhcpv6_raw_exact_final_rapid_commit(prepare_ifaces):
	# This initially proves parser recognition; the Rapid Commit behavior change
	# intentionally updates this assertion in the following stacked fix.
	answer = request_raw_dhcpv6_options(VM1, raw_dhcpv6_option(14))
	assert answer is not None, "Exact-final Rapid Commit option was not processed"
	validate_checksums(answer)
	assert DHCP6_Advertise in answer
	assert DHCP6OptRapidCommit in answer


@pytest.mark.parametrize("options", [
	pytest.param(b"\x00", id="one-byte-option-header"),
	pytest.param(b"\x00\x01\x00", id="three-byte-option-header"),
	pytest.param(raw_dhcpv6_option(16, b"\x00" * 5), id="truncated-vendor-class-fixed-fields"),
	pytest.param(raw_dhcpv6_option(16, struct.pack("!IH", 343, 0) + b"\x00"),
	             id="truncated-vendor-class-record-header"),
	pytest.param(raw_dhcpv6_option(15, b"\x00"), id="truncated-user-class-fixed-fields"),
	pytest.param(raw_dhcpv6_option(14) + b"\x00", id="tail-after-valid-option"),
])
def test_dhcpv6_raw_truncated_options(prepare_ifaces, options):
	assert_dhcpv6_options_dropped(VM1, options)


def test_dhcpv6_raw_vendor_class_search_is_bounded(prepare_ifaces):
	# Only the first 16 bytes of the marker are opaque data. The final four
	# bytes are a separate, malformed tail and must never be found by memmem.
	marker = b"PXEClient:Arch:00007"
	vendor_data = struct.pack("!IH", 343, len(marker)) + marker[:-4]
	answer = request_raw_dhcpv6_options(
		VM1, raw_dhcpv6_option(16, vendor_data) + marker[-4:])
	assert answer is None or DHCP6OptBootFileUrl not in answer, \
		"VENDOR_CLASS marker was found outside the option's opaque data"


def test_dhcpv6_raw_vendor_class_valid_tail_is_not_opaque_data(prepare_ifaces):
	# Padding makes the declared vendor-class record complete. The following
	# option is valid too, so neither walker can hide a memmem bounds regression.
	marker = b"PXEClient:Arch:00007"
	vendor_data = (struct.pack("!IH", 343, len(marker)) +
	               b"A" * 2 + marker[:-2])
	answer = request_raw_dhcpv6_options(
		VM1, raw_dhcpv6_option(16, vendor_data) + b"07\x00\x00")
	assert answer is not None
	validate_checksums(answer)
	assert DHCP6_Advertise in answer
	assert DHCP6OptBootFileUrl not in answer, \
		"VENDOR_CLASS search consumed the following option"


def test_dhcpv6_raw_vendor_class_pxe_in_later_record(prepare_ifaces):
	marker = b"PXEClient:Arch:00007"
	vendor_data = (struct.pack("!IH", 343, 1) + b"X" +
	               struct.pack("!H", len(marker)) + marker)
	answer = request_raw_dhcpv6_options(
		VM1, raw_dhcpv6_option(16, vendor_data))
	assert answer is not None
	validate_checksums(answer)
	assert DHCP6_Advertise in answer
	assert DHCP6OptBootFileUrl in answer, \
		"Valid PXE record after a short vendor-class record was ignored"


def test_dhcpv6_raw_vendor_class_marker_outside_records(prepare_ifaces):
	marker = b"PXEClient:Arch:00007"
	vendor_data = (struct.pack("!IH", 343, len(marker)) + b"A" * len(marker) + marker)
	assert_dhcpv6_options_dropped(VM1, raw_dhcpv6_option(16, vendor_data))


@pytest.mark.parametrize("trailing_record", [
	pytest.param(b"\x00", id="truncated-record-header"),
	pytest.param(struct.pack("!H", 1), id="overdeclared-record-payload"),
])
def test_dhcpv6_raw_vendor_class_validation_continues_after_pxe(prepare_ifaces, trailing_record):
	marker = b"PXEClient:Arch:00007"
	vendor_data = struct.pack("!IH", 343, len(marker)) + marker + trailing_record
	assert_dhcpv6_options_dropped(VM1, raw_dhcpv6_option(16, vendor_data))


def test_dhcpv6_raw_user_class_data_is_bounded(prepare_ifaces):
	# The suboption declares four bytes but only contains "i"; the remaining
	# marker bytes are a truncated option tail, not USER_CLASS data.
	user_data = struct.pack("!H", 4) + b"i"
	answer = request_raw_dhcpv6_options(
		VM1, raw_dhcpv6_option(15, user_data) + b"PXE")
	assert answer is None or DHCP6OptBootFileUrl not in answer, \
		"USER_CLASS comparison read beyond the option data"


def test_dhcpv6_raw_user_class_overdeclared_record_is_dropped(prepare_ifaces):
	# The trailing option is valid, so only USER_CLASS record validation can
	# reject the declared four-byte payload containing just "iP".
	user_data = struct.pack("!H", 4) + b"iP"
	assert_dhcpv6_options_dropped(
		VM1, raw_dhcpv6_option(15, user_data) + b"XE\x00\x00")


@pytest.mark.parametrize("trailing_record", [
	pytest.param(b"\x00", id="truncated-record-header"),
	pytest.param(struct.pack("!H", 1), id="overdeclared-record-payload"),
])
def test_dhcpv6_raw_user_class_validation_continues_after_ipxe(prepare_ifaces, trailing_record):
	user_data = struct.pack("!H", 4) + b"iPXE" + trailing_record
	assert_dhcpv6_options_dropped(VM1, raw_dhcpv6_option(15, user_data))
