import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import scapy.all as scapy

from reapr import capture, probes, server, wifi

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
        "interfaces", "arp_scan", "ping", "tcp_probe", "udp_probe", "dns_query", "traceroute", "wifi_scan",
        "sniff", "read_pcap", "craft", "send", "send_recv", "write_pcap",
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


async def test_pcap_round_trip(captures):
    assert (await call("write_pcap", name="t.pcap", packets=[SYN, SYN]))["written"] == 2
    assert (captures / "t.pcap").exists()
    out = await call("read_pcap", name="t.pcap", offset=1, detail=True)
    assert out["total"] == 2 and len(out["packets"]) == 1
    pkt = out["packets"][0]
    assert (pkt["dst"], pkt["dport"]) == ("192.0.2.1", 80)
    assert pkt["layers"][2]["dport"] == 80


@pytest.mark.parametrize("name", ["../x.pcap", "/etc/passwd", "a/b.pcap", ".hidden", ""])
async def test_pcap_names_stay_in_captures(name):
    with pytest.raises(ToolError):
        await call("read_pcap", name=name)


async def test_send_count_is_bounded():
    with pytest.raises(ToolError):
        await call("send", layers=SYN, count=100000)


async def test_interfaces():
    out = await call("interfaces")
    assert any(i["name"] == out["default"] for i in out["interfaces"])


async def test_arp_scan_rejects_huge_networks():
    with pytest.raises(ToolError):
        await call("arp_scan", network="10.0.0.0/8")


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
    (tmp_path / "wlan0mon").mkdir()
    (tmp_path / "wlan0mon" / "type").write_text("803\n")
    (tmp_path / "wlan0").mkdir()
    (tmp_path / "wlan0" / "type").write_text("1\n")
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
    out = await call("wifi_scan", interface="wlan0mon", seconds=3)
    assert out["count"] == 2
    assert [(a["ssid"], a["bssid"], a["signal_dbm"]) for a in out["access_points"]] == [
        ("near", "02:00:00:00:00:01", -40), ("far", "02:00:00:00:00:02", -75),
    ]
    for bad in ("wlan0", "nope", "../wlan0mon"):
        with pytest.raises(ToolError):
            await call("wifi_scan", interface=bad)
