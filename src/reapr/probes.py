"""Simple tools: one job each, plain parameters in, flat rows out."""

import ipaddress
import random
import socket
from typing import Annotated, Any, Literal

import scapy.all as scapy
from pydantic import Field
from scapy.packet import Packet
from scapy.utils import ltoa

from .app import Host, Iface, Ports, Timeout, mcp, on


def resolve(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except OSError:
        raise ValueError(f"cannot resolve host: {host}") from None


def rtt_ms(sent: Packet, reply: Packet) -> float:
    return round((float(reply.time) - float(sent.sent_time)) * 1000, 2)


def tcp_state(reply: Packet | None) -> str:
    """Classify the reply to a SYN: open, closed or filtered."""
    tcp = reply.getlayer(scapy.TCP) if reply is not None else None
    if tcp is None:  # silence or an ICMP error
        return "filtered"
    return "open" if tcp.flags.S and tcp.flags.A else "closed"


def udp_state(reply: Packet | None) -> str:
    """Classify the reply to a UDP datagram: open, closed, filtered or open|filtered."""
    if reply is None:
        return "open|filtered"
    if reply.haslayer(scapy.UDP):
        return "open"
    icmp = reply.getlayer(scapy.ICMP)
    return "closed" if icmp is not None and (icmp.type, icmp.code) == (3, 3) else "filtered"


def _text(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    if isinstance(value, list):
        return [_text(v) for v in value]
    return value if isinstance(value, (int, float, str)) else str(value)


def vendor(mac: str) -> str | None:
    """Manufacturer for a MAC address from its prefix, or None when unknown."""
    name = scapy.conf.manufdb._get_manuf(mac)
    return None if name.lower() == mac.lower() else name


def dns_answers(reply: Packet) -> list[dict[str, Any]]:
    """Flatten the answer section of a DNS reply."""
    rows = []
    for rr in reply[scapy.DNS].an or []:
        skip = {"rrname", "type", "rclass", "cacheflush", "ttl", "rdlen"}
        data = {f.name: _text(rr.getfieldval(f.name)) for f in rr.fields_desc if f.name not in skip}
        rows.append({
            "name": _text(rr.rrname),
            "type": scapy.dnstypes.get(rr.type, str(rr.type)),
            "ttl": rr.ttl,
            # Simple records carry one value; MX, SRV and SOA carry several.
            "data": data["rdata"] if list(data) == ["rdata"] else data,
        })
    return rows


@mcp.tool
def iface_list() -> dict[str, Any]:
    """List this machine's network interfaces and IPv4 routes. Call this first to learn the local addresses and subnets.

    Returns `default` (the interface used when a tool's `iface` is unset), `interfaces` with name, mac, ipv4 and ipv6, and `routes`.
    """
    return {
        "default": str(scapy.conf.iface),
        "interfaces": [
            {"name": i.name, "mac": i.mac, "ipv4": i.ips[4], "ipv6": i.ips[6]}
            for i in scapy.conf.ifaces.values()
        ],
        "routes": [
            {"network": ltoa(net), "netmask": ltoa(mask), "gateway": gw, "iface": iface, "source": src, "metric": metric}
            for net, mask, gw, iface, src, metric in scapy.conf.route.routes
        ],
    }


@mcp.tool
def arp_scan(network: Annotated[str, Field(description="IPv4 address or CIDR on a directly connected subnet, e.g. 192.168.1.0/24 (/20 or smaller)")], timeout: Timeout = 2, iface: Iface = None) -> dict[str, Any]:
    """Find live hosts on the local subnet with ARP. Works only for subnets this machine is directly attached to.

    Returns count and one host row per host that answered, in address order: ip, mac and vendor (from the MAC prefix, null when unknown).
    """
    if ipaddress.ip_network(network, strict=False).num_addresses > 4096:
        raise ValueError("network too large; scan a /20 or smaller")
    ans, _ = scapy.arping(network, timeout=timeout, verbose=False, **on(iface))
    # Not deduplicated: two macs answering for one ip is worth seeing.
    hosts = sorted(({"ip": r.psrc, "mac": r.hwsrc, "vendor": vendor(r.hwsrc)} for _, r in ans), key=lambda h: ipaddress.ip_address(h["ip"]))
    return {"count": len(hosts), "hosts": hosts}


@mcp.tool
def ping(host: Host, count: Annotated[int, Field(ge=1, le=20)] = 3, timeout: Timeout = 2) -> dict[str, Any]:
    """Send ICMP echo requests to one host to check that it is reachable.

    Returns ip, alive, sent, received and one reply row per answer: seq, ttl and rtt_ms.
    A host that blocks ICMP shows alive=false; try tcp_probe before concluding it is down.
    """
    ip, ident = resolve(host), random.randrange(1, 65536)
    probes = [scapy.IP(dst=ip) / scapy.ICMP(id=ident, seq=seq) for seq in range(count)]
    ans, _ = scapy.sr(probes, timeout=timeout, inter=0.2, verbose=False)
    replies = sorted(({"seq": s.seq, "ttl": r.ttl, "rtt_ms": rtt_ms(s, r)} for s, r in ans if r[scapy.ICMP].type == 0), key=lambda x: x["seq"])
    return {"ip": ip, "alive": bool(replies), "sent": count, "received": len(replies), "replies": replies}


@mcp.tool
def tcp_probe(host: Host, ports: Ports, timeout: Timeout = 2) -> dict[str, Any]:
    """Check which TCP ports are open on one host by sending a SYN to each (a half-open scan).

    Returns ip and one port row per port, in the order given: port, proto and state.
    state is "open" (SYN-ACK), "closed" (RST) or "filtered" (no reply or an ICMP error).
    """
    ip = resolve(host)
    probe = scapy.IP(dst=ip) / scapy.TCP(sport=random.randrange(1024, 65536), dport=ports, flags="S")
    ans, _ = scapy.sr(probe, timeout=timeout, verbose=False)
    replies = {s.dport: r for s, r in ans}
    return {"ip": ip, "ports": [{"port": p, "proto": "tcp", "state": tcp_state(replies.get(p))} for p in ports]}


@mcp.tool
def udp_probe(host: Host, ports: Ports, timeout: Timeout = 2) -> dict[str, Any]:
    """Check UDP ports on one host by sending an empty datagram to each.

    Returns ip and one port row per port, in the order given: port, proto and state.
    state is "open" (a UDP reply), "closed" (ICMP port unreachable), "filtered" (another ICMP error)
    or "open|filtered" (no reply, which is the usual result for an open port that ignores empty datagrams).
    Hosts rate-limit ICMP errors, so probe a few ports at a time for reliable "closed" results.
    """
    ip = resolve(host)
    probe = scapy.IP(dst=ip) / scapy.UDP(sport=random.randrange(1024, 65536), dport=ports)
    ans, _ = scapy.sr(probe, timeout=timeout, verbose=False)
    replies = {s.dport: r for s, r in ans}
    return {"ip": ip, "ports": [{"port": p, "proto": "udp", "state": udp_state(replies.get(p))} for p in ports]}


@mcp.tool
def dns_query(name: Annotated[str, Field(description="Name to look up, e.g. example.com. For PTR, an IP address works too")], type: Literal["A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT"] = "A", server: Annotated[str, Field(description="IPv4 address of the DNS server to ask")] = "1.1.1.1", timeout: Timeout = 2) -> dict[str, Any]:
    """Ask one DNS server one question over UDP.

    Returns server, rcode ("ok", "name-error", "server-failure", ... or "timeout") and one answer row per record: name, type, ttl and data.
    data is a string for simple records and an object for MX, SRV and SOA.
    """
    if type == "PTR":
        try:
            name = ipaddress.ip_address(name).reverse_pointer
        except ValueError:
            pass
    query = scapy.IP(dst=server) / scapy.UDP(sport=random.randrange(1024, 65536), dport=53) / scapy.DNS(rd=1, qd=scapy.DNSQR(qname=name, qtype=type))
    reply = scapy.sr1(query, timeout=timeout, verbose=False)
    if reply is None or not reply.haslayer(scapy.DNS):
        return {"server": server, "rcode": "timeout", "answers": []}
    return {"server": server, "rcode": reply[scapy.DNS].sprintf("%rcode%"), "answers": dns_answers(reply)}


@mcp.tool
def traceroute(host: Host, max_hops: Annotated[int, Field(ge=1, le=64)] = 30, tcp_port: Annotated[int | None, Field(ge=1, le=65535, description="Probe with TCP SYNs to this port instead of ICMP echo, for paths that drop ICMP")] = None, timeout: Timeout = 2) -> dict[str, Any]:
    """Map the routers on the path to one host by sending probes with increasing TTL.

    Returns ip, reached and one hop row per TTL up to the destination: ttl, ip and rtt_ms.
    A hop with ip=null did not answer, which is common and does not mean the path is broken.
    """
    ip, base = resolve(host), random.randrange(1024, 60000)
    # Distinct IP ids and seq/sport values let each reply be matched to its TTL.
    l4 = (lambda t: scapy.TCP(sport=base + t, dport=tcp_port, flags="S")) if tcp_port else (lambda t: scapy.ICMP(id=base, seq=t))
    probes = [scapy.IP(dst=ip, ttl=t, id=base + t) / l4(t) for t in range(1, max_hops + 1)]
    ans, _ = scapy.sr(probes, timeout=timeout, verbose=False)
    replies = {s.ttl: (s, r) for s, r in ans}
    hops, reached = [], False
    for ttl in range(1, max_hops + 1):
        s, r = replies.get(ttl, (None, None))
        hops.append({"ttl": ttl, "ip": r.src if r else None, "rtt_ms": rtt_ms(s, r) if r else None})
        if r is not None and r.src == ip:
            reached = True
            break
    return {"ip": ip, "reached": reached, "hops": hops}
