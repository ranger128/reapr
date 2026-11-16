import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import scapy.all as scapy

from reapr import capture, probes, server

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
        "interfaces", "arp_scan", "ping", "tcp_probe", "udp_probe", "dns_query", "traceroute",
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
