import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import scapy.all as scapy

from reapr import bluetooth, capture, discover, probes, rfkill, server, wifi

SYN = [{"layer": "Ether"}, {"layer": "IP", "dst": "192.0.2.1"}, {"layer": "TCP", "dport": 80, "flags": "S"}]


@pytest.fixture(autouse=True)
def captures(tmp_path, monkeypatch):
    monkeypatch.setattr(capture, "CAPTURES", tmp_path)
    return tmp_path


async def call(tool, **args):
    async with Client(server.mcp) as client:
        return (await client.call_tool(tool, args)).data


async def test_tools_are_exposed():
    async with Client(server.mcp) as client:
        names = {t.name for t in await client.list_tools()}
    assert names == {
        "iface_list", "iface_set", "arp_scan", "ping", "tcp_probe", "udp_probe", "dns_query", "traceroute",
        "wifi_scan", "wifi_client_scan", "ble_scan",
        "ping_scan", "dhcp_scan", "mdns_scan", "mdns_query", "ssdp_scan",
        "capture", "capture_start", "capture_list", "capture_stop", "pcap_list", "pcap_read", "pcap_stats", "pcap_flows", "pcap_filter", "pcap_upload", "decode",
        "craft", "send", "send_recv",
    }


async def test_craft_fills_wire_fields():
    pkt = await call("craft", layers=SYN)
    assert [l["layer"] for l in pkt["layers"]] == ["Ether", "IP", "TCP"]
    tcp = pkt["layers"][2]
    assert (tcp["dport"], tcp["flags"]) == (80, "S")
    assert tcp["chksum"] is not None
    assert bytes.fromhex(pkt["hex"])


async def test_craft_hex_payload_round_trips():
    pkt = await call("craft", layers=[{"layer": "IP"}, {"layer": "UDP"}, {"layer": "Raw", "load": "hex:00ff"}])
    assert pkt["layers"][-1]["load"] == "hex:00ff"


@pytest.mark.parametrize("layers", [[{"layer": "Nope"}], [{"layer": "conf"}], [{"dst": "1.2.3.4"}], [{"layer": "IP", "bogus": 1}], [{"layer": "IP", "dst": "10.0.0.0/8"}], []])
async def test_craft_rejects_bad_layers(layers):
    with pytest.raises(ToolError):
        await call("craft", layers=layers)


async def test_nested_fields_round_trip_through_decode_and_craft():
    reply = scapy.IP() / scapy.UDP() / scapy.DNS(qr=1, qd=scapy.DNSQR(qname="a.example"), an=scapy.DNSRR(rrname="a.example", rdata="192.0.2.7"))
    seen = await call("decode", hex=bytes(reply).hex(), first_layer="IP")
    dns = seen["layers"][2]
    assert dns["qd"][0][0]["qname"] == "a.example." and dns["an"][0][0]["rdata"] == "192.0.2.7"
    assert (await call("craft", layers=seen["layers"]))["hex"] == seen["hex"]
    asked = await call("craft", layers=[{"layer": "IP"}, {"layer": "UDP"}, {"layer": "DNS", "qd": [[{"layer": "DNSQR", "qname": "b.example"}]]}])
    assert asked["layers"][2]["qd"][0][0]["qname"] == "b.example."
    dhcp = await call("craft", layers=[{"layer": "IP"}, {"layer": "UDP", "sport": 68, "dport": 67}, {"layer": "BOOTP"}, {"layer": "DHCP", "options": [["message-type", "discover"], "end"]}])
    assert dhcp["layers"][-1]["options"][:2] == [["message-type", 1], "end"]


async def test_craft_names_the_fields_of_a_layer():
    with pytest.raises(ToolError, match="its fields: .*ttl"):
        await call("craft", layers=[{"layer": "IP", "bogus": 1}])


async def test_pcap_round_trip(captures):
    scapy.wrpcap(str(captures / "t.pcap"), [server.raw.build(SYN)] * 2)
    out = await call("pcap_read", pcap="t.pcap", offset=1, detail=True)
    assert out["total"] == 2 and len(out["packets"]) == 1
    pkt = out["packets"][0]
    assert (pkt["index"], pkt["proto"], pkt["dst"], pkt["dport"]) == (1, "tcp", "192.0.2.1", 80)
    assert pkt["layers"][2]["dport"] == 80


@pytest.fixture
def talk(captures):
    """A pcap with one DNS exchange, one TCP SYN each way between two other hosts, and an ARP request."""
    eth = scapy.Ether()
    pkts = [
        eth / scapy.IP(src="10.0.0.2", dst="10.0.0.1") / scapy.UDP(sport=5000, dport=53) / scapy.DNS(qd=scapy.DNSQR(qname="a.example")),
        eth / scapy.IP(src="10.0.0.1", dst="10.0.0.2") / scapy.UDP(sport=53, dport=5000) / scapy.DNS(qr=1),
        eth / scapy.IP(src="10.0.0.2", dst="10.0.0.9") / scapy.TCP(sport=6000, dport=80, flags="S"),
        eth / scapy.IP(src="10.0.0.9", dst="10.0.0.2") / scapy.TCP(sport=80, dport=6000, flags="SA"),
        eth / scapy.ARP(pdst="10.0.0.1"),
    ]
    for t, p in enumerate(pkts):
        p.time = 100 + t
    scapy.wrpcap(str(captures / "talk.pcap"), pkts)
    return "talk.pcap"


async def test_pcap_list(talk):
    out = await call("pcap_list")
    assert out["count"] == 1 and out["pcaps"][0]["name"] == talk and out["pcaps"][0]["bytes"] > 0


async def test_pcap_stats(talk):
    out = await call("pcap_stats", pcap=talk)
    assert (out["packets"], out["start"], out["end"], out["link_type"]) == (5, 100, 104, "Ether")
    assert {p["proto"]: p["packets"] for p in out["protocols"]} == {"udp": 2, "tcp": 2, "arp": 1}
    assert {t["ip"]: t["packets"] for t in out["talkers"]} == {"10.0.0.2": 4, "10.0.0.1": 2, "10.0.0.9": 2}


async def test_pcap_flows_join_both_directions(talk):
    out = await call("pcap_flows", pcap=talk)
    assert out["total"] == 2
    dns = next(f for f in out["flows"] if f["proto"] == "udp")
    assert (dns["src"], dns["sport"], dns["dst"], dns["dport"], dns["packets"]) == ("10.0.0.2", 5000, "10.0.0.1", 53, 2)
    assert (dns["start"], dns["end"]) == (100, 101)


async def test_pcap_filter_and_filtered_read(talk, captures):
    out = await call("pcap_read", pcap=talk, filter="tcp")
    assert out["total"] == 2 and [p["index"] for p in out["packets"]] == [2, 3]
    assert await call("pcap_filter", pcap=talk, filter="udp port 53", save_as="dns.pcap") == {"matched": 2, "saved": "dns.pcap"}
    assert (await call("pcap_stats", pcap="dns.pcap"))["packets"] == 2
    assert await call("pcap_filter", pcap=talk, filter="port 9", save_as="none.pcap") == {"matched": 0, "saved": None}
    assert not (captures / "none.pcap").exists()
    with pytest.raises(ToolError, match="bad filter"):
        await call("pcap_read", pcap=talk, filter="not a filter (")


async def test_decode(talk):
    pkt = await call("decode", pcap=talk, index=2)
    assert [l["layer"] for l in pkt["layers"]] == ["Ether", "IP", "TCP"] and pkt["layers"][2]["dport"] == 80
    name = await call("decode", hex="0509726561707200", first_layer="EIR_Hdr")
    assert name["layers"][1] == {"layer": "EIR_CompleteLocalName", "local_name": "reap"}
    for bad in ({}, {"pcap": talk, "hex": "00"}, {"pcap": talk, "index": 5}, {"hex": "0"}, {"hex": "00", "first_layer": "conf"}):
        with pytest.raises(ToolError):
            await call("decode", **bad)


@pytest.mark.parametrize("name", ["../x.pcap", "/etc/passwd", "a/b.pcap", ".hidden", ""])
async def test_pcap_names_stay_in_captures(name):
    with pytest.raises(ToolError):
        await call("pcap_read", pcap=name)


async def test_send_count_is_bounded():
    with pytest.raises(ToolError):
        await call("send", layers=SYN, count=100000)


async def test_iface_list():
    out = await call("iface_list")
    assert any(i["name"] == out["default"] for i in out["interfaces"])
    assert out["count"] == len(out["interfaces"]) and len({tuple(i) for i in out["interfaces"]}) == 1  # every row has the same fields


async def test_every_error_names_a_fix(monkeypatch):
    import pathlib, re

    src = pathlib.Path(server.__file__).parent
    assert not [p.name for p in src.glob("*.py") if re.search(r"raise (ValueError|ToolError|RuntimeError)\(", p.read_text())]
    monkeypatch.setattr(probes, "resolve", lambda host: 1 / 0)
    for tool, args in [("capture_stop", {"id": "nope"}), ("ping", {"host": "192.0.2.1", "count": "many"}), ("ping", {"host": "x"})]:
        with pytest.raises(ToolError, match=r"\. Fix: "):
            await call(tool, **args)


async def test_arp_scan_rows_are_in_address_order(monkeypatch):
    reply = lambda ip, mac: (None, scapy.ARP(op=2, psrc=ip, hwsrc=mac))
    monkeypatch.setattr(scapy, "arping", lambda *a, **k: ([reply("10.0.0.10", "02:00:00:00:00:0a"), reply("10.0.0.9", "02:00:00:00:00:09")], []))
    out = await call("arp_scan", network="10.0.0.0/24")
    assert out == {"count": 2, "hosts": [{"ip": "10.0.0.9", "mac": "02:00:00:00:00:09", "vendor": None}, {"ip": "10.0.0.10", "mac": "02:00:00:00:00:0a", "vendor": None}]}


async def test_arp_scan_rejects_huge_networks():
    with pytest.raises(ToolError):
        await call("arp_scan", network="10.0.0.0/19")


def test_vendor():
    assert probes.vendor("b8:27:eb:00:00:01") == "Raspberry Pi Foundation"
    assert probes.vendor("02:00:00:00:00:01") is None


def test_tcp_state():
    reply = lambda flags: scapy.IP() / scapy.TCP(flags=flags)
    assert probes.tcp_state(reply("SA")) == "open"
    assert probes.tcp_state(reply("RA")) == "closed"
    assert probes.tcp_state(scapy.IP() / scapy.ICMP(type=3, code=13)) == "filtered"
    assert probes.tcp_state(None) == "filtered"


def test_udp_state():
    assert probes.udp_state(scapy.IP() / scapy.UDP()) == "open"
    assert probes.udp_state(scapy.IP() / scapy.ICMP(type=3, code=3)) == "closed"
    assert probes.udp_state(scapy.IP() / scapy.ICMP(type=3, code=13)) == "filtered"
    assert probes.udp_state(None) == "open|filtered"


def test_dns_answers_are_flat():
    records = [
        scapy.DNSRR(rrname="a.example", type="A", ttl=60, rdata="192.0.2.7"),
        scapy.DNSRRMX(rrname="a.example", preference=10, exchange="mx.a.example"),
    ]
    reply = scapy.IP(bytes(scapy.IP() / scapy.UDP() / scapy.DNS(qr=1, an=records)))
    assert probes.dns_answers(reply) == [
        {"name": "a.example.", "type": "A", "ttl": 60, "data": "192.0.2.7"},
        {"name": "a.example.", "type": "MX", "ttl": 0, "data": {"preference": 10, "exchange": "mx.a.example."}},
    ]


@pytest.mark.parametrize("tool,args", [
    ("tcp_probe", {"host": "192.0.2.1", "ports": []}),
    ("tcp_probe", {"host": "192.0.2.1", "ports": [70000]}),
    ("ping", {"host": "192.0.2.1", "count": 500}),
    ("ping", {"host": "no-such-host.invalid"}),
    ("dns_query", {"name": "example.com", "type": "BOGUS"}),
])
async def test_probes_reject_bad_input(tool, args):
    with pytest.raises(ToolError):
        await call(tool, **args)


def beacon(ssid, bssid, signal, *elts, freq=2437, kind=scapy.Dot11Beacon, cap="ESS+privacy"):
    pkt = scapy.RadioTap(present="Channel+dBm_AntSignal", ChannelFrequency=freq, dBm_AntSignal=signal)
    pkt /= scapy.Dot11(type=0, subtype=8 if kind is scapy.Dot11Beacon else 5, addr1="ff:ff:ff:ff:ff:ff", addr2=bssid, addr3=bssid)
    pkt /= kind(cap=cap) / scapy.Dot11Elt(ID="SSID", info=ssid)
    for elt in elts:
        pkt /= elt
    return scapy.RadioTap(bytes(pkt))  # round-trip, as if it came off the air


DS6 = scapy.Dot11Elt(ID="DSset", info=bytes([6]))
RSN = scapy.Dot11EltRSN(group_cipher_suite=scapy.RSNCipherSuite(cipher=4), pairwise_cipher_suites=[scapy.RSNCipherSuite(cipher=4)], akm_suites=[scapy.AKMSuite(suite=2)])


def test_ap_row():
    assert wifi.ap_row(beacon("home", "02:00:00:00:00:01", -42, DS6, RSN)) == {
        "ssid": "home", "bssid": "02:00:00:00:00:01", "channel": 6, "signal_dbm": -42, "encryption": "WPA2/PSK",
    }
    # Open 5 GHz network with no channel element: the channel comes from the radio frequency.
    row = wifi.ap_row(beacon("cafe", "02:00:00:00:00:02", -70, freq=5180, cap="ESS"))
    assert (row["channel"], row["encryption"]) == (36, "OPN")
    assert wifi.ap_row(beacon("\x00\x00\x00", "02:00:00:00:00:03", -60, DS6))["ssid"] == ""
    assert wifi.ap_row(scapy.RadioTap() / scapy.Dot11(type=2)) is None


@pytest.mark.parametrize("freq,channel", [(2412, 1), (2484, 14), (5180, 36), (5955, 1), (None, None)])
def test_channel_of(freq, channel):
    assert wifi.channel_of(freq) == channel


async def test_wifi_scan_lists_strongest_first_and_never_sends(tmp_path, monkeypatch):
    for name, link in (("wlan0mon", "803"), ("wlan0", "1")):
        (tmp_path / name / "phy80211").mkdir(parents=True)
        (tmp_path / name / "type").write_text(link + "\n")
    monkeypatch.setattr(wifi, "SYSFS", tmp_path)
    frames = [
        beacon("far", "02:00:00:00:00:02", -80, DS6),
        beacon("", "02:00:00:00:00:01", -40, DS6, RSN),
        beacon("near", "02:00:00:00:00:01", -55, DS6, RSN, kind=scapy.Dot11ProbeResp),
        beacon("far", "02:00:00:00:00:02", -75, DS6),
        scapy.RadioTap() / scapy.Dot11(type=2),
    ]

    def fake_sniff(prn, **kwargs):
        assert kwargs == {"iface": "wlan0mon", "timeout": 3, "store": False}
        for f in frames:
            prn(f)

    def no_tx(*a, **k):
        raise AssertionError("wifi_scan must not transmit")

    monkeypatch.setattr(scapy, "sniff", fake_sniff)
    for name in ("send", "sendp", "sr", "srp", "sr1", "srp1"):
        monkeypatch.setattr(scapy, name, no_tx)
    out = await call("wifi_scan", iface="wlan0mon", seconds=3)
    assert out["count"] == 2
    assert [(a["ssid"], a["bssid"], a["signal_dbm"]) for a in out["access_points"]] == [
        ("near", "02:00:00:00:00:01", -40), ("far", "02:00:00:00:00:02", -75),
    ]
    for bad in ({"iface": "wlan0"}, {"iface": "nope"}, {"iface": "../wlan0mon"}, {}, {"iface": "wlan0mon", "pcap": "x.pcap"}):
        with pytest.raises(ToolError):
            await call("wifi_scan", **bad)

    # Hopping retunes before each dwell, shares the time between channels and saves what it heard.
    tuned, dwells = [], []
    monkeypatch.setattr(wifi, "run", lambda *args: tuned.append(args[-1]))
    monkeypatch.setattr(scapy, "sniff", lambda prn, timeout, **kw: (dwells.append(timeout), [prn(f) for f in frames[:1]]))
    out = await call("wifi_scan", iface="wlan0mon", seconds=6, channels=[1, 6, 11], save_as="air.pcap")
    assert (tuned, dwells, out["saved"], out["count"]) == (["1", "6", "11"], [2, 2, 2], "air.pcap", 1)
    # The saved capture gives the same rows offline.
    assert (await call("wifi_scan", pcap="air.pcap"))["access_points"] == out["access_points"]


async def test_wifi_client_scan(captures):
    AP, PHONE, LAPTOP = "02:00:00:00:00:01", "b8:27:eb:00:00:05", "02:00:00:00:00:07"
    radio = lambda dbm: scapy.RadioTap(present="dBm_AntSignal", dBm_AntSignal=dbm)
    probe = lambda ssid: radio(-60) / scapy.Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=LAPTOP, addr3="ff:ff:ff:ff:ff:ff") / scapy.Dot11ProbeReq() / scapy.Dot11Elt(ID="SSID", info=ssid)
    frames = [
        probe("home"), probe("home"), probe(""), probe("cafe"),
        radio(-50) / scapy.Dot11(type=2, FCfield="to_DS", addr1=AP, addr2=PHONE, addr3=AP),
        radio(-30) / scapy.Dot11(type=2, FCfield="from_DS", addr1=PHONE, addr2=AP, addr3=AP),  # the access point's signal, not the phone's
        radio(-30) / scapy.Dot11(type=2, FCfield="from_DS", addr1="ff:ff:ff:ff:ff:ff", addr2=AP, addr3=AP),
        beacon("home", AP, -30, DS6),
    ]
    scapy.wrpcap(str(captures / "air.pcap"), frames)
    out = await call("wifi_client_scan", pcap="air.pcap")
    assert out == {"count": 2, "saved": None, "clients": [
        {"mac": PHONE, "vendor": "Raspberry Pi Foundation", "bssid": AP, "probed_ssids": [], "signal_dbm": -50, "frames": 2},
        {"mac": LAPTOP, "vendor": None, "bssid": None, "probed_ssids": ["home", "cafe"], "signal_dbm": -60, "frames": 4},
    ]}
    assert [c["mac"] for c in (await call("wifi_client_scan", pcap="air.pcap", bssid=AP.upper()))["clients"]] == [PHONE]


IW_DEV = """phy#1
\tUnnamed/non-netdev interface
\t\twdev 0x100000002
\t\taddr 02:00:00:00:01:01
\t\ttype P2P-device
\tInterface wlan1
\t\tifindex 4
\t\taddr 02:00:00:00:01:00
\t\ttype monitor
\t\tchannel 6 (2437 MHz), width: 20 MHz (no HT), center1: 2437 MHz
phy#0
\tInterface wlan0
\t\tifindex 3
\t\taddr 02:00:00:00:00:00
\t\tssid home
\t\ttype managed
"""
PHY = "Wiphy phy{n}\n\tSupported interface modes:\n\t\t * IBSS\n\t\t * managed\n{monitor}\tBand 1:\n\tsoftware interface modes (can always be added):\n\t\t * monitor\n"


@pytest.fixture
def iw(tmp_path, monkeypatch):
    """Fake sysfs with wlan0, wlan1 and wired enp9s0, and record the iw/ip commands instead of running them."""
    for name, is_wifi in (("wlan0", True), ("wlan1", True), ("enp9s0", False)):
        (tmp_path / "net" / name / "phy80211").mkdir(parents=True) if is_wifi else (tmp_path / "net" / name).mkdir(parents=True)
    monkeypatch.setattr(wifi, "SYSFS", tmp_path / "net")
    ran = []

    def fake_run(*args):
        ran.append(" ".join(args))
        if args == ("iw", "dev"):
            return IW_DEV
        if args[:2] == ("iw", "phy"):
            return PHY.format(n=args[2][3:], monitor="\t\t * monitor\n" if args[2] == "phy1" else "")
        return ""

    monkeypatch.setattr(wifi, "run", fake_run)
    return ran


@pytest.fixture
def bt_sysfs(tmp_path, monkeypatch):
    """A fake hci0 that answers the kernel's device-info ioctl, and records power changes."""
    (tmp_path / "bt" / "hci0").mkdir(parents=True)
    monkeypatch.setattr(bluetooth, "SYSFS", tmp_path / "bt")
    calls = []

    def fake_control(request, arg):
        calls.append((request, arg if isinstance(arg, int) else None))
        if request == bluetooth.HCIDEVUP:
            raise OSError(errno.EALREADY, "Operation already in progress")
        return struct.pack("H8s6sIB8s", 0, b"hci0", bytes.fromhex("0605040302aa"), 1, 1, bytes([0, 0, 0, 0, 0x40, 0, 0, 0])) + bytes(60)

    monkeypatch.setattr(bluetooth, "control", fake_control)
    return calls


async def test_iface_list_shows_every_kind_alike(iw, bt_sysfs, tmp_path):
    (tmp_path / "net" / "enp9s0" / "flags").write_text("0x1003\n")
    (tmp_path / "net" / "enp9s0" / "address").write_text("02:00:00:00:0e:00\n")
    rows = {r["name"]: r for r in (await call("iface_list"))["interfaces"]}
    blank = {"ipv4": [], "ipv6": [], "mode": None, "channel": None, "monitor_capable": None, "le_capable": None, "blocked": None}
    assert rows == {
        "enp9s0": {"name": "enp9s0", "kind": "network", "mac": "02:00:00:00:0e:00", "up": True, **blank},
        "wlan0": {"name": "wlan0", "kind": "wifi", "mac": None, "up": None, **blank, "mode": "managed", "channel": None, "monitor_capable": False},
        "wlan1": {"name": "wlan1", "kind": "wifi", "mac": None, "up": None, **blank, "mode": "monitor", "channel": 6, "monitor_capable": True},
        "hci0": {"name": "hci0", "kind": "bluetooth", "mac": "aa:02:03:04:05:06", "up": True, **blank, "le_capable": True},
    }


async def test_iface_set_mode_and_channel(iw, bt_sysfs):
    out = await call("iface_set", iface="wlan1", mode="monitor", channel=11)
    assert (out["name"], out["kind"]) == ("wlan1", "wifi")
    assert [c for c in iw if "wlan1" in c] == ["ip link set wlan1 down", "iw dev wlan1 set type monitor", "ip link set wlan1 up", "iw dev wlan1 set channel 11"]


async def test_iface_set_up_works_for_every_kind(iw, bt_sysfs):
    await call("iface_set", iface="enp9s0", up=False)
    await call("iface_set", iface="wlan0", up=True)
    assert [c for c in iw if c.startswith("ip ")] == ["ip link set enp9s0 down", "ip link set wlan0 up"]
    assert (await call("iface_set", iface="hci0", up=True))["up"] is True
    assert (bluetooth.HCIDEVUP, 0) in bt_sysfs


def switch(radio, index, soft, hard):
    (radio / f"rfkill{index}").mkdir()
    (radio / f"rfkill{index}" / "soft").write_text(f"{soft}\n")
    (radio / f"rfkill{index}" / "hard").write_text(f"{hard}\n")


async def test_iface_set_clears_a_soft_block(iw, bt_sysfs, tmp_path, monkeypatch):
    switch(tmp_path / "net" / "wlan1" / "phy80211", 3, soft=1, hard=0)
    rfkill_dev = tmp_path / "rfkill"
    monkeypatch.setattr(rfkill, "DEVICE", rfkill_dev)
    assert {r["name"]: r["blocked"] for r in (await call("iface_list"))["interfaces"]}["wlan1"] == "soft"
    await call("iface_set", iface="wlan1", mode="monitor")
    assert rfkill_dev.read_bytes() == struct.pack("=IBBBB", 3, 0, 2, 0, 0)  # unblock switch 3, before the link goes down
    assert [c for c in iw if "wlan1" in c] == ["ip link set wlan1 down", "iw dev wlan1 set type monitor", "ip link set wlan1 up"]


async def test_iface_set_explains_blocks_it_cannot_clear(iw, bt_sysfs, tmp_path, monkeypatch):
    switch(tmp_path / "net" / "wlan0" / "phy80211", 0, soft=1, hard=1)
    switch(tmp_path / "net" / "wlan1" / "phy80211", 1, soft=1, hard=0)
    monkeypatch.setattr(rfkill, "DEVICE", tmp_path / "missing" / "rfkill")
    with pytest.raises(ToolError, match="hard-blocked"):
        await call("iface_set", iface="wlan0", mode="monitor")
    with pytest.raises(ToolError, match="/dev/rfkill"):
        await call("iface_set", iface="wlan1", up=True)
    assert not any(cmd.startswith("ip ") for cmd in iw)  # nothing was changed


async def test_iface_set_powers_bluetooth_and_clears_its_soft_block(bt_sysfs, tmp_path, monkeypatch):
    switch(tmp_path / "bt" / "hci0", 5, soft=1, hard=0)
    monkeypatch.setattr(rfkill, "DEVICE", tmp_path / "rfkill")
    await call("iface_set", iface="hci0", up=False)
    assert not (tmp_path / "rfkill").exists()  # switching off leaves the block alone
    await call("iface_set", iface="hci0", up=True)
    assert (tmp_path / "rfkill").read_bytes() == struct.pack("=IBBBB", 5, 0, 2, 0, 0)


@pytest.mark.parametrize("args", [
    {"iface": "enp9s0", "mode": "monitor"},
    {"iface": "nope", "up": True},
    {"iface": "wlan1", "mode": "ap"},
    {"iface": "../wlan1", "mode": "managed"},
    {"iface": "enp9s0", "channel": 6},
    {"iface": "wlan1", "channel": 0},
    {"iface": "-h", "channel": 6},
    {"iface": "wlan1"},
    {"iface": "hci0", "mode": "monitor"},
    {"iface": "hci9", "up": True},
])
async def test_iface_set_rejects_bad_input(iw, bt_sysfs, args):
    with pytest.raises(ToolError, match="Fix: "):
        await call("iface_set", **args)
    assert iw == [] and not any(r in (bluetooth.HCIDEVUP, bluetooth.HCIDEVDOWN) for r, _ in bt_sysfs)


def test_run_reports_failures():
    assert wifi.run("true") == ""
    with pytest.raises(ToolError, match="failed"):
        wifi.run("false")
    with pytest.raises(ToolError, match="not installed"):
        wifi.run("no-such-command-reapr")


@pytest.fixture
def heard(monkeypatch):
    """Replace the send-and-listen step: each call records the question and returns the next canned batch of replies."""
    asked, batches = [], []

    def fake_ask(pkt, filter, timeout, iface, layer2=False):
        asked.append(pkt)
        return [type(r)(bytes(r)) for r in batches.pop(0)]

    monkeypatch.setattr(discover, "ask", fake_ask)
    return asked, batches


def mdns_reply(src, an, ar=()):
    return scapy.Ether() / scapy.IP(src=src, dst=discover.MDNS) / scapy.UDP(sport=5353, dport=5353) / scapy.DNS(qr=1, aa=1, an=list(an), ar=list(ar))


async def test_mdns_scan_browses_every_type_it_finds(heard):
    asked, batches = heard
    ptr = lambda name, target: scapy.DNSRR(rrname=name, type="PTR", rdata=target)
    batches.append([mdns_reply("10.0.0.5", [ptr(discover.BROWSE, "_http._tcp.local")]), mdns_reply("10.0.0.6", [ptr(discover.BROWSE, "_ipp._tcp.local")])])
    batches.append([
        mdns_reply("10.0.0.5", [ptr("_http._tcp.local", "web._http._tcp.local")], [
            scapy.DNSRRSRV(rrname="web._http._tcp.local", target="pi.local", port=80),
            scapy.DNSRR(rrname="web._http._tcp.local", type="TXT", rdata=[b"path=/", b"v=1"]),
            scapy.DNSRR(rrname="pi.local", type="A", rdata="10.0.0.50"),
        ]),
        mdns_reply("10.0.0.6", [ptr("_ipp._tcp.local", "Laser._ipp._tcp.local")]),
    ])
    out = await call("mdns_scan")
    assert [q.qname for q in asked[1][scapy.DNS].qd] == [b"_http._tcp.local.", b"_ipp._tcp.local."]
    assert out == {"count": 2, "services": [
        {"ip": "10.0.0.50", "name": "web._http._tcp.local", "service": "_http._tcp", "host": "pi.local", "port": 80, "info": {"path": "/", "v": "1"}},
        {"ip": "10.0.0.6", "name": "Laser._ipp._tcp.local", "service": "_ipp._tcp", "host": None, "port": None, "info": {}},
    ]}


async def test_mdns_query(heard):
    _, batches = heard
    batches.append([mdns_reply("10.0.0.5", [scapy.DNSRR(rrname="pi.local", type="A", ttl=120, rdata="10.0.0.5"), scapy.DNSRR(rrname="other.local", type="A", rdata="10.0.0.9")])])
    assert await call("mdns_query", name="pi.local") == {"rcode": "ok", "answers": [{"name": "pi.local.", "type": "A", "ttl": 120, "data": "10.0.0.5", "ip": "10.0.0.5"}]}
    batches.append([])
    assert await call("mdns_query", name="gone.local") == {"rcode": "timeout", "answers": []}


async def test_dhcp_scan_lists_each_server_once(heard, monkeypatch):
    asked, batches = heard
    monkeypatch.setattr(scapy, "get_if_hwaddr", lambda iface: "02:00:00:00:00:aa")
    monkeypatch.setattr(discover.random, "getrandbits", lambda bits: 7)

    def offer(server, xid=7, kind="offer"):
        opts = [("message-type", kind), ("server_id", server), ("subnet_mask", "255.255.255.0"), ("router", "10.0.0.1"), ("name_server", "10.0.0.1", "1.1.1.1"), ("domain", b"lan"), ("lease_time", 3600), "end"]
        return scapy.Ether(src="02:00:00:00:00:01") / scapy.IP(src=server, dst="255.255.255.255") / scapy.UDP(sport=67, dport=68) / scapy.BOOTP(op=2, yiaddr="10.0.0.77", xid=xid) / scapy.DHCP(options=opts)

    batches.append([offer("10.0.0.1"), offer("10.0.0.1"), offer("10.0.0.2"), offer("10.0.0.3", xid=8), offer("10.0.0.4", kind="ack")])
    out = await call("dhcp_scan")
    assert asked[0][scapy.DHCP].options[0] == ("message-type", "discover") and asked[0][scapy.BOOTP].xid == 7
    assert [s["ip"] for s in out["servers"]] == ["10.0.0.1", "10.0.0.2"]
    assert out["servers"][0] == {"ip": "10.0.0.1", "mac": "02:00:00:00:00:01", "vendor": None, "offered_ip": "10.0.0.77", "netmask": "255.255.255.0", "router": "10.0.0.1", "dns": ["10.0.0.1", "1.1.1.1"], "domain": "lan", "lease_seconds": 3600}


async def test_ssdp_scan(heard):
    asked, batches = heard
    reply = lambda src, body: scapy.Ether() / scapy.IP(src=src) / scapy.UDP(sport=1900) / scapy.Raw(body.encode())
    found = "HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0\r\nST: upnp:rootdevice\r\nUSN: uuid:1::upnp:rootdevice\r\nLocation: http://10.0.0.1:5000/desc.xml\r\n\r\n"
    batches.append([reply("10.0.0.1", found), reply("10.0.0.1", found), reply("10.0.0.8", "NOTIFY * HTTP/1.1\r\nNT: x\r\n\r\n")])
    out = await call("ssdp_scan", target="upnp:rootdevice")
    assert b"ST: upnp:rootdevice\r\n" in bytes(asked[0][scapy.Raw]) and asked[0][scapy.UDP].dport == 1900
    assert out == {"count": 1, "devices": [{"ip": "10.0.0.1", "server": "Linux UPnP/1.0", "st": "upnp:rootdevice", "usn": "uuid:1::upnp:rootdevice", "location": "http://10.0.0.1:5000/desc.xml"}]}
    with pytest.raises(ToolError):
        await call("ssdp_scan", target="x\r\nHOST: evil")


async def test_ping_scan_rejects_huge_networks():
    with pytest.raises(ToolError):
        await call("ping_scan", network="10.0.0.0/19")


import errno
import struct

import scapy.layers.bluetooth as bt
import scapy.layers.bluetooth4LE as le


def eir(body):
    return bt.EIR_Hdr() / body


def le_report(addr, rssi, *elements, kind=0, random=False):
    report = bt.HCI_LE_Meta_Advertising_Report(type=kind, addr_type=int(random), addr=addr, data=list(elements), rssi=rssi)
    event = bt.HCI_Hdr(type=4) / bt.HCI_Event_Hdr(code=0x3E) / bt.HCI_Event_LE_Meta(event=2) / bt.HCI_LE_Meta_Advertising_Reports(reports=[report])
    return bt.HCI_Hdr(bytes(event))  # round-trip, as if it came from the adapter


SENSOR, TAG = "02:00:00:00:00:01", "02:00:00:00:00:02"
HEARD = [
    le_report(SENSOR, -70, eir(bt.EIR_Flags(flags=6)), eir(bt.EIR_CompleteList16BitServiceUUIDs(svc_uuids=[0x180F])), eir(bt.EIR_ShortenedLocalName(local_name=b"Sens"))),
    le_report(SENSOR, -60, eir(bt.EIR_CompleteLocalName(local_name=b"Sensor")), eir(bt.EIR_TX_Power_Level(level=4)), kind=4),
    le_report(TAG, -40, eir(bt.EIR_Manufacturer_Specific_Data(company_identifier=0x004C) / scapy.Raw(b"\x02\x15" + bytes(21))), kind=3, random=True),
]


@pytest.fixture
def radio(monkeypatch):
    asked = []
    monkeypatch.setattr(bluetooth, "le_listen", lambda adapter, seconds, active: (asked.append((adapter, seconds, active)), HEARD)[1])
    return asked


async def test_ble_scan_folds_adverts_into_devices_and_reads_its_own_pcap(radio):
    out = await call("ble_scan", iface="hci0", seconds=5, save_as="ble.pcap")
    assert radio == [("hci0", 5, True)]
    assert (out["count"], out["saved"]) == (2, "ble.pcap")
    assert out["devices"] == [
        {"address": TAG, "address_type": "random", "name": None, "signal_dbm": -40, "connectable": False, "services": [],
         "manufacturer": "Apple, Inc.", "tx_power_dbm": None, "beacon": "ibeacon", "adverts": 1},
        {"address": SENSOR, "address_type": "public", "name": "Sensor", "signal_dbm": -60, "connectable": True, "services": ["180f"],
         "manufacturer": None, "tx_power_dbm": 4, "beacon": None, "adverts": 2},
    ]
    assert (await call("ble_scan", pcap="ble.pcap"))["devices"] == out["devices"]
    for bad in ({}, {"iface": "hci0", "pcap": "ble.pcap"}):
        with pytest.raises(ToolError):
            await call("ble_scan", **bad)


async def test_ble_scan_reads_radio_sniffer_captures(captures):
    air = le.BTLE() / le.BTLE_ADV(TxAdd=1, PDU_type=0) / le.BTLE_ADV_IND(AdvA=TAG, data=[eir(bt.EIR_CompleteLocalName(local_name=b"Tag"))])
    scapy.wrpcap(str(captures / "air.pcap"), [air])
    device = (await call("ble_scan", pcap="air.pcap"))["devices"][0]
    assert (device["address"], device["address_type"], device["name"], device["connectable"]) == (TAG, "random", "Tag", True)


async def test_ble_scan_pcap_feeds_decode(radio):
    await call("ble_scan", iface="hci0", save_as="ble.pcap")
    report = (await call("decode", pcap="ble.pcap", index=1))["layers"][-1]["reports"][0][0]
    assert (report["addr"], report["rssi"]) == (SENSOR, -60)
    assert report["data"][0][1] == {"layer": "EIR_CompleteLocalName", "local_name": "Sensor"}


async def test_capture_records_a_bluetooth_adapter_passively(bt_sysfs, monkeypatch):
    asked = []
    monkeypatch.setattr(bluetooth, "le_listen", lambda iface, seconds, active, count: (asked.append((iface, active, count)), HEARD)[1])
    out = await call("capture", iface="hci0", count=10, save_as="bt.pcap")
    assert asked == [("hci0", False, 10)]
    assert (out["kind"], out["count"], out["saved"]) == ("bluetooth", 3, "bt.pcap")
    assert [p["src"] for p in out["packets"]] == [SENSOR, SENSOR, TAG]
    assert (await call("ble_scan", pcap="bt.pcap"))["count"] == 2
    with pytest.raises(ToolError, match="Bluetooth"):
        await call("capture", iface="hci0", filter="tcp")


@pytest.fixture
def receiver():
    """A local HTTP server that records each request and answers 200, or 403 for path /deny/."""
    import http.server, threading

    got = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            got.append({"path": self.path, "auth": self.headers["Authorization"], "type": self.headers["Content-Type"], "body": body})
            self.send_response(403 if self.path.startswith("/deny/") else 200)
            self.end_headers()
            self.wfile.write(b"nope")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", got
    srv.shutdown()


async def test_pcap_upload(talk, captures, receiver, monkeypatch):
    base, got = receiver
    monkeypatch.delenv("REAPR_UPLOAD_URL", raising=False)
    with pytest.raises(ToolError, match="REAPR_UPLOAD_URL"):
        await call("pcap_upload", pcap=talk)
    assert got == []

    monkeypatch.setenv("REAPR_UPLOAD_URL", base + "/files/{filename}/upload?branchName=master")
    monkeypatch.setenv("REAPR_UPLOAD_TOKEN", "secret")
    out = await call("pcap_upload", pcap=talk)
    data = (captures / talk).read_bytes()
    assert out == {"pcap": talk, "kind": "network", "destination": "127.0.0.1", "bytes": len(data), "status": 200}
    assert got == [{"path": "/files/talk.pcap/upload?branchName=master", "auth": "Bearer secret", "type": "application/octet-stream", "body": data}]

    for url, args, err in [
        (base + "/deny/{filename}", {"pcap": talk}, "HTTP 403: nope"),
        ("ftp://x/{filename}", {"pcap": talk}, "not supported"),
        (base + "/{filename}", {"pcap": "missing.pcap"}, "no pcap named"),
        (base + "/{filename}", {"pcap": "../x.pcap"}, "plain file name"),
    ]:
        monkeypatch.setenv("REAPR_UPLOAD_URL", url)
        with pytest.raises(ToolError, match=err):
            await call("pcap_upload", **args)


async def test_each_kind_of_data_goes_to_its_own_destination(talk, captures, receiver, monkeypatch):
    base, got = receiver
    scapy.wrpcap(str(captures / "ble.pcap"), HEARD)
    scapy.wrpcap(str(captures / "air.pcap"), [beacon("cafe", "02:00:00:00:00:02", -70)])
    monkeypatch.setenv("REAPR_UPLOAD_URL", base + "/any/{filename}")
    monkeypatch.setenv("REAPR_UPLOAD_URL_BLUETOOTH", base + "/bt/{filename}")
    monkeypatch.delenv("REAPR_UPLOAD_URL_WIFI", raising=False)
    kinds = [(await call("pcap_upload", pcap=p))["kind"] for p in (talk, "ble.pcap", "air.pcap")]
    assert kinds == ["network", "bluetooth", "wifi"]
    assert [g["path"] for g in got] == ["/any/talk.pcap", "/bt/ble.pcap", "/any/air.pcap"]  # wifi has no URL of its own, so it falls back
    monkeypatch.delenv("REAPR_UPLOAD_URL")
    with pytest.raises(ToolError, match="REAPR_UPLOAD_URL_NETWORK or REAPR_UPLOAD_URL"):
        await call("pcap_upload", pcap=talk)


@pytest.fixture
def sniffed(monkeypatch, talk, captures):
    """Swap the live sniffer for one that delivers talk.pcap's packets on start, then idles until stopped."""
    import threading

    class Sniffer:
        def __init__(self, prn, **kw):
            self.prn, self.kw, self.running, self.exception = prn, kw, False, None
            self.idle = threading.Event()
            self.thread = threading.Thread(target=self.idle.wait, daemon=True)

        def start(self):
            self.running = True
            self.thread.start()
            for p in scapy.rdpcap(str(captures / talk)):
                self.prn(p)

        def stop(self):
            self.running = False
            self.idle.set()

    monkeypatch.setattr(scapy, "AsyncSniffer", Sniffer)
    yield
    for j in capture.jobs.values():
        j.finish("stopped")
        j.worker.join(5)
    capture.jobs.clear()


async def test_background_capture_saves_a_pcap(sniffed):
    started = await call("capture_start", iface="lo", filter="ip", save_as="bg.pcap")
    assert (started["state"], started["packets"], started["saved"], started["filter"]) == ("running", 5, "bg.pcap", "ip")
    assert (await call("pcap_read", pcap="bg.pcap"))["total"] == 5  # readable while still running
    assert [r["id"] for r in (await call("capture_list"))["captures"]] == [started["id"]]
    done = await call("capture_stop", id=started["id"])
    assert (done["state"], done["reason"], done["packets"], done["error"]) == ("stopped", "stopped", 5, None)
    assert (await call("pcap_stats", pcap="bg.pcap"))["packets"] == 5


async def test_background_capture_streams_json_chunks(sniffed, receiver, monkeypatch):
    import base64, json

    base, got = receiver
    monkeypatch.setenv("REAPR_UPLOAD_URL", base + "/in/{filename}")
    started = await call("capture_start", iface="lo", upload=True, format="json")
    done = await call("capture_stop", id=started["id"])
    assert (done["saved"], done["chunks_sent"], done["chunks_pending"], done["error"]) == (None, 1, 0, None)
    assert [g["path"] for g in got] == [f"/in/{started['id']}-00001.json"] and got[0]["type"] == "application/json"
    records = json.loads(got[0]["body"])["records"]
    assert [r["index"] for r in records] == [0, 1, 2, 3, 4] and records[2]["dport"] == 80 and records[0]["capture"] == started["id"]
    assert scapy.Ether(base64.b64decode(records[2]["raw"]))[scapy.TCP].dport == 80


async def test_background_capture_keeps_and_drops_chunks_while_the_receiver_is_down(sniffed, receiver, monkeypatch):
    base, got = receiver
    monkeypatch.setenv("REAPR_UPLOAD_URL", base + "/deny/{filename}")
    monkeypatch.setattr(capture, "MAX_CHUNK_BYTES", 1)  # one packet per chunk
    monkeypatch.setattr(capture, "MAX_PENDING", 2)
    started = await call("capture_start", iface="lo", upload=True)
    done = await call("capture_stop", id=started["id"])
    assert (done["chunks_sent"], done["chunks_pending"], done["chunks_dropped"]) == (0, 2, 3)
    assert "HTTP 403" in done["error"]
    assert got and all(g["path"].endswith(".pcap") and g["body"].startswith(b"\xd4\xc3\xb2\xa1") for g in got)


async def test_background_capture_streams_a_bluetooth_adapter_to_its_own_destination(sniffed, bt_sysfs, receiver, monkeypatch):
    base, got = receiver
    opened, ended = [], []
    monkeypatch.setattr(bluetooth, "scan_socket", lambda iface, active: (opened.append((iface, active)), "sock")[1])
    monkeypatch.setattr(bluetooth, "end_scan", ended.append)
    monkeypatch.setenv("REAPR_UPLOAD_URL", base + "/any/{filename}")
    monkeypatch.setenv("REAPR_UPLOAD_URL_BLUETOOTH", base + "/bt/{filename}")
    with pytest.raises(ToolError, match="Bluetooth"):
        await call("capture_start", iface="hci0", filter="tcp")
    started = await call("capture_start", iface="hci0", upload=True)
    assert (started["kind"], capture.jobs[started["id"]].sniffer.kw) == ("bluetooth", {"store": False, "opened_socket": "sock"})
    await call("capture_stop", id=started["id"])
    assert opened == [("hci0", False)] and ended == ["sock"]  # passive scan, switched off again
    assert [g["path"] for g in got] == [f"/bt/{started['id']}-00001.pcap"]


async def test_background_capture_stops_itself(sniffed):
    started = await call("capture_start", iface="lo", max_seconds=0.2)
    capture.jobs[started["id"]].worker.join(5)
    assert (await call("capture_list"))["captures"][0]["reason"] == "max_seconds"


async def test_background_capture_limits(sniffed, monkeypatch):
    monkeypatch.delenv("REAPR_UPLOAD_URL", raising=False)
    for args, err in [({"iface": "nope0"}, "iface_list"), ({"iface": "lo", "upload": True}, "REAPR_UPLOAD_URL"), ({"iface": "lo", "save_as": "../x"}, "plain file name")]:
        with pytest.raises(ToolError, match=err):
            await call("capture_start", **args)
    with pytest.raises(ToolError, match="capture_list"):
        await call("capture_stop", id="nope")
    for _ in range(capture.MAX_RUNNING):
        await call("capture_start", iface="lo")
    with pytest.raises(ToolError, match="already running"):
        await call("capture_start", iface="lo")


async def test_background_capture_reports_a_start_failure():
    with pytest.raises(ToolError, match="failed to start"):
        await call("capture_start", iface="lo", filter="not a ( filter")
    capture.jobs.clear()
