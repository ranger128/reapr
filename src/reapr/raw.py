"""Advanced tools: build arbitrary packets from JSON and send them."""

from itertools import islice
from typing import Annotated, Any

import scapy.all as scapy
from pydantic import Field
from scapy.packet import NoPayload, Packet

from .app import Count, Detail, Fail, Iface, MAX_PACKETS, mcp, on, Timeout

Layers = Annotated[
    list[dict[str, Any]],
    Field(
        min_length=1,
        description=(
            "Packet as a list of layers, outermost first. Each layer is an object whose "
            '"layer" key is a Scapy layer class name and whose other keys are fields of that '
            'layer, e.g. [{"layer": "IP", "dst": "192.0.2.1"}, {"layer": "TCP", "dport": 80, '
            '"flags": "S"}]. A list value such as "dport": [22, 80] expands into one packet '
            'per value. Binary values are strings prefixed with "hex:", e.g. '
            '{"layer": "Raw", "load": "hex:deadbeef"}. A field that holds packets takes a list of '
            'layer lists, e.g. {"layer": "DNS", "qd": [[{"layer": "DNSQR", "qname": "example.com"}]]}, '
            'and option pairs are two-item lists, e.g. {"layer": "DHCP", "options": '
            '[["message-type", "discover"], "end"]}.'
        ),
    ),
]


def _is_layers(value: Any) -> bool:
    return isinstance(value, list) and bool(value) and all(isinstance(v, dict) and "layer" in v for v in value)


def _decode(value: Any, nested: bool = False) -> Any:
    """Turn a JSON field value into what Scapy expects."""
    if isinstance(value, str) and value.startswith("hex:"):
        return bytes.fromhex(value[4:])
    if _is_layers(value):  # a packet held in a field, e.g. a DNS question
        return build(value)
    if isinstance(value, list):
        items = [_decode(v, True) for v in value]
        return tuple(items) if nested else items  # Scapy wants option pairs, e.g. DHCP's, as tuples
    return value


def _encode(value: Any) -> Any:
    """Turn a Scapy field value into JSON that _decode reads back."""
    if isinstance(value, Packet):
        return layers_of(value)
    if isinstance(value, bytes):
        # Names and text read better as text; Scapy takes a string for a bytes field.
        text = value.decode("ascii", "ignore")
        return text if len(text) == len(value) and text.isprintable() and not text.startswith("hex:") else "hex:" + value.hex()
    if isinstance(value, (list, tuple)):
        return [_encode(v) for v in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def layers_of(pkt: Packet) -> list[dict[str, Any]]:
    """A packet as the JSON layer list that build accepts."""
    out = []
    while not isinstance(pkt, NoPayload):
        out.append({"layer": type(pkt).__name__, **{f.name: _encode(pkt.getfieldval(f.name)) for f in pkt.fields_desc}})
        pkt = pkt.payload
    return out


def build(layers: list[dict[str, Any]]) -> Packet:
    """Turn a JSON layer list into a Scapy packet."""
    pkt = None
    for spec in layers:
        fields = dict(spec)
        name = fields.pop("layer", None)
        cls = getattr(scapy, name, None) if isinstance(name, str) else None
        if not (isinstance(cls, type) and issubclass(cls, Packet)):
            raise Fail(f"unknown Scapy layer: {name!r}", "use a Scapy class name such as Ether, IP, TCP or DNS")
        try:
            layer = cls(**{k: _decode(v) for k, v in fields.items()})
        except AttributeError as e:
            raise Fail(f"{name} has no field {e}", f"use one of its fields: {', '.join(f.name for f in cls.fields_desc)}") from None
        pkt = layer if pkt is None else pkt / layer
    # Lists and CIDR targets expand into many packets; keep one call bounded.
    if len(list(islice(pkt, MAX_PACKETS + 1))) > MAX_PACKETS:
        raise Fail(f"the packet expands to more than {MAX_PACKETS} packets", "use fewer values in list fields such as dport")
    return pkt


def describe(pkt: Packet, detail: bool = True) -> dict[str, Any]:
    """Render a packet as JSON: summary, and with detail its hex and per-layer fields."""
    out: dict[str, Any] = {"summary": pkt.summary(), "time": float(pkt.time)}
    if detail:
        out["hex"] = bytes(pkt).hex()
        out["layers"] = layers_of(pkt)
    return out


@mcp.tool
def craft(layers: Layers) -> dict[str, Any]:
    """Advanced. Build a packet without sending it, to check a layer list before using it with send or send_recv.

    Returns the summary, hex and per-layer fields as they would appear on the wire, with checksums and lengths filled in.
    """
    pkt = build(layers)
    return describe(type(pkt)(bytes(pkt)))


@mcp.tool
def send(layers: Layers, layer2: bool = False, count: Count = 1, interval: Annotated[float, Field(ge=0, le=60, description="Seconds between packets")] = 0, iface: Iface = None) -> dict[str, Any]:
    """Advanced. Send a custom packet and do not wait for replies. Prefer ping, tcp_probe or udp_probe when they fit.

    By default the packet starts at IP and is routed normally. Set layer2 when the list starts at the link layer (Ether).
    """
    pkt = build(layers)
    (scapy.sendp if layer2 else scapy.send)(pkt, count=count, inter=interval, verbose=False, **on(iface))
    return {"sent": count, "summary": pkt.summary()}


@mcp.tool
def send_recv(layers: Layers, layer2: bool = False, timeout: Timeout = 2, retry: Annotated[int, Field(ge=0, le=5)] = 0, multi: bool = False, iface: Iface = None, detail: Detail = False) -> dict[str, Any]:
    """Advanced. Send a custom packet and collect the replies. Prefer ping, tcp_probe, udp_probe, dns_query or traceroute when they fit.

    Returns `answered` as pairs of sent and received packets, and `unanswered`, each as a summary and time.
    Set detail for the hex and fields of the answered pairs, which is large when the packet expands into many.
    Set layer2 when the list starts at Ether, and multi to accept several replies per packet.
    """
    pkt = build(layers)
    ans, unans = (scapy.srp if layer2 else scapy.sr)(pkt, timeout=timeout, retry=retry, multi=multi, verbose=False, **on(iface))
    return {
        "answered": [{"sent": describe(s, detail), "received": describe(r, detail)} for s, r in ans],
        "unanswered": [describe(p, detail=False) for p in unans],
    }
