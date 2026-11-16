import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from reapr import server

SYN = [{"layer": "Ether"}, {"layer": "IP", "dst": "192.0.2.1"}, {"layer": "TCP", "dport": 80, "flags": "S"}]


@pytest.fixture(autouse=True)
def captures(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "CAPTURES", tmp_path)
    return tmp_path


async def call(tool, **args):
    async with Client(server.mcp) as client:
        return (await client.call_tool(tool, args)).data


async def test_tools_are_exposed():
    async with Client(server.mcp) as client:
        names = {t.name for t in await client.list_tools()}
    assert names == {"interfaces", "craft", "send", "send_recv", "sniff", "read_pcap", "write_pcap", "arp_scan"}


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
    assert out["packets"][0]["layers"][2]["dport"] == 80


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
