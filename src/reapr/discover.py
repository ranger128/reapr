"""Discovery tools: find hosts, DHCP servers and advertised services on the local network."""

import ipaddress
import random
from typing import Annotated, Any, Literal

import scapy.all as scapy
from pydantic import Field
from scapy.packet import Packet

from .app import MAX_PACKETS, Iface, Timeout, mcp, on
from .probes import _text, dns_answers, rtt_ms, vendor

MDNS, SSDP = "224.0.0.251", "239.255.255.250"
BROWSE = "_services._dns-sd._udp.local"


def scoped(addr: str, iface: str | None) -> Any:
    """A multicast or link-local destination pinned to an interface, since routing cannot choose one for it."""
    return scapy.ScopedIP(addr, iface) if iface else addr


def ask(pkt: Packet, filter: str, timeout: float, iface: str | None, layer2: bool = False) -> list[Packet]:
    """Send one packet and collect everything matching `filter` until the timeout.

    Replies to multicast and broadcast questions come from addresses and ports the question never named,
    so they are collected by filter instead of being paired with what was sent.
    """
    send = scapy.sendp if layer2 else scapy.send
    return list(scapy.sniff(filter=filter, timeout=timeout, started_callback=lambda: send(pkt, verbose=False, **on(iface)), **on(iface)))


def dhcp_row(offer: Packet) -> dict[str, Any]:
    """One flat row for a DHCP offer."""
    opts = {o[0]: o[1:] for o in offer[scapy.DHCP].options if isinstance(o, tuple)}
    one = lambda key: _text(opts[key][0]) if key in opts else None
    return {
        "ip": one("server_id") or offer[scapy.IP].src,
        "mac": offer.src,
        "offered_ip": offer[scapy.BOOTP].yiaddr,
        "netmask": one("subnet_mask"),
        "router": one("router"),
        "dns": [_text(v) for v in opts.get("name_server", ())],
        "domain": one("domain"),
        "lease_seconds": one("lease_time"),
    }


def mdns_names(replies: list[Packet], rrname: str) -> list[str]:
    """Every PTR target answered for one name, e.g. the service types on the network."""
    want = rrname.rstrip(".") + "."
    found = {_text(rr.rdata) for r in replies for rr in r[scapy.DNS].an or [] if rr.type == 12 and _text(rr.rrname) == want}
    return sorted(found)


def mdns_services(replies: list[Packet]) -> list[dict[str, Any]]:
    """One service row per advertised instance, joining its PTR, SRV, TXT and A records."""
    rows: dict[str, dict[str, Any]] = {}
    for reply in replies:
        dns = reply[scapy.DNS]
        records = [*(dns.an or []), *(dns.ar or [])]
        by = lambda rtype: {_text(rr.rrname): rr for rr in records if rr.type == rtype}
        srv, txt, a = by(33), by(16), by(1)
        for rr in records:
            if rr.type != 12 or _text(rr.rrname) == BROWSE + ".":
                continue
            name, target = _text(rr.rdata), srv.get(_text(rr.rdata))
            host = _text(target.target) if target else None
            pairs = [_text(v).partition("=") for v in (txt[name].rdata if name in txt else []) if v]
            rows[name] = {
                "ip": a[host].rdata if host in a else reply[scapy.IP].src,
                "name": name.rstrip("."),
                "service": _text(rr.rrname).removesuffix(".local."),
                "host": host.rstrip(".") if host else None,
                "port": target.port if target else None,
                "info": {k: v for k, _, v in pairs},
            }
    return sorted(rows.values(), key=lambda r: (r["service"], r["name"]))


def mdns_ask(names: list[str], qtype: str, timeout: float, iface: str | None) -> list[Packet]:
    query = scapy.IP(dst=scoped(MDNS, iface), ttl=255) / scapy.UDP(sport=5353, dport=5353) / scapy.DNS(rd=0, qd=[scapy.DNSQR(qname=n, qtype=qtype) for n in names])
    heard = ask(query, "udp port 5353", timeout, iface)
    return [p for p in heard if p.haslayer(scapy.IP) and p.haslayer(scapy.DNS) and p[scapy.DNS].qr == 1]


def ssdp_row(reply: Packet) -> dict[str, Any] | None:
    """One flat row for an SSDP search response, or None for anything else."""
    lines = bytes(reply[scapy.UDP].payload).decode(errors="replace").split("\r\n")
    if not lines[0].startswith("HTTP/1.1 200"):
        return None
    headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:]) if k}
    return {"ip": reply[scapy.IP].src, **{k: headers.get(k) for k in ("server", "st", "usn", "location")}}


@mcp.tool
def ping_scan(network: Annotated[str, Field(description="IPv4 address or CIDR, e.g. 10.0.5.0/24 (/20 or smaller)")], timeout: Timeout = 2) -> dict[str, Any]:
    """Find live hosts in a network by sending each address an ICMP echo request. Use it for subnets behind a router, where arp_scan cannot reach.

    Returns count and one host row per host that answered: ip, rtt_ms and ttl.
    Hosts that block ICMP stay hidden; on the local subnet arp_scan finds those too.
    """
    net = ipaddress.ip_network(network, strict=False)
    if net.num_addresses > MAX_PACKETS * 4:
        raise ValueError("network too large; scan a /20 or smaller")
    targets = [str(h) for h in net.hosts()] or [str(net.network_address)]
    ans, _ = scapy.sr(scapy.IP(dst=targets) / scapy.ICMP(id=random.randrange(1, 65536)), timeout=timeout, verbose=False)
    hosts = [{"ip": r.src, "rtt_ms": rtt_ms(s, r), "ttl": r.ttl} for s, r in ans if r[scapy.ICMP].type == 0]
    return {"count": len(hosts), "hosts": sorted(hosts, key=lambda h: ipaddress.ip_address(h["ip"]))}


@mcp.tool
def ndp_scan(timeout: Timeout = 2, iface: Iface = None) -> dict[str, Any]:
    """Find IPv6 hosts on the local link by pinging the all-nodes address. The IPv6 counterpart of arp_scan.

    Returns count and one host row per address that answered: ip (usually link-local, fe80::), mac and vendor.
    """
    probe = scapy.IPv6(dst=scoped("ff02::1", iface)) / scapy.ICMPv6EchoRequest(id=random.randrange(1, 65536))
    replies = ask(probe, "icmp6 and ip6[40] == 129", timeout, iface)
    hosts = {r[scapy.IPv6].src: {"ip": r[scapy.IPv6].src, "mac": r.src, "vendor": vendor(r.src)} for r in replies if r.haslayer(scapy.IPv6)}
    return {"count": len(hosts), "hosts": list(hosts.values())}


@mcp.tool
def dhcp_scan(timeout: Timeout = 5, iface: Iface = None) -> dict[str, Any]:
    """Find the DHCP servers on the local network and see what they hand out. Sends one DISCOVER and never accepts the offer, so no address is taken.

    Returns count and one row per server: ip, mac, offered_ip, netmask, router, dns, domain and lease_seconds.
    More than one row means more than one DHCP server is answering on this network.
    """
    mac, xid = scapy.get_if_hwaddr(iface or scapy.conf.iface), random.getrandbits(32)
    discover = (
        scapy.Ether(dst="ff:ff:ff:ff:ff:ff", src=mac)
        / scapy.IP(src="0.0.0.0", dst="255.255.255.255")
        / scapy.UDP(sport=68, dport=67)
        / scapy.BOOTP(chaddr=scapy.mac2str(mac), xid=xid, flags="B")
        / scapy.DHCP(options=[("message-type", "discover"), ("param_req_list", [1, 3, 6, 15, 51]), "end"])
    )
    replies = ask(discover, "udp and src port 67 and dst port 68", timeout, iface, layer2=True)
    offers = [r for r in replies if r.haslayer(scapy.DHCP) and r[scapy.BOOTP].xid == xid and ("message-type", 2) in r[scapy.DHCP].options]
    servers = {row["ip"]: row for row in map(dhcp_row, offers)}
    return {"count": len(servers), "servers": list(servers.values())}


@mcp.tool
def mdns_scan(service: Annotated[str | None, Field(description="One service type, e.g. _airplay._tcp. Leave unset to find every type first")] = None, timeout: Timeout = 3, iface: Iface = None) -> dict[str, Any]:
    """Find devices that advertise services with mDNS (Bonjour), such as printers, speakers, TVs and smart-home hubs.

    Returns count and one service row per instance: ip, name, service, host, port and info (its TXT record as an object).
    Without `service` it asks which types exist, then browses them all, which takes two timeouts.
    """
    types = [service.rstrip(".").removesuffix(".local") + ".local"] if service else mdns_names(mdns_ask([BROWSE], "PTR", timeout, iface), BROWSE)
    services = mdns_services(mdns_ask(types[:MAX_PACKETS], "PTR", timeout, iface)) if types else []
    return {"count": len(services), "services": services}


@mcp.tool
def mdns_query(name: Annotated[str, Field(description="A .local name, e.g. printer.local")], type: Literal["A", "AAAA", "PTR", "SRV", "TXT"] = "A", timeout: Timeout = 2, iface: Iface = None) -> dict[str, Any]:
    """Ask the local network one mDNS question, to resolve a .local name without a DNS server.

    Returns rcode ("ok" or "timeout") and the same answer rows as dns_query, each with the ip of the device that answered.
    """
    answers = [{**row, "ip": r[scapy.IP].src} for r in mdns_ask([name], type, timeout, iface) for row in dns_answers(r) if row["name"].rstrip(".").lower() == name.rstrip(".").lower()]
    return {"rcode": "ok" if answers else "timeout", "answers": answers}


@mcp.tool
def ssdp_scan(target: Annotated[str, Field(description="Search target, e.g. ssdp:all, upnp:rootdevice or a device or service URN")] = "ssdp:all", timeout: Annotated[float, Field(gt=1, le=300, description="Seconds to wait for replies")] = 3, iface: Iface = None) -> dict[str, Any]:
    """Find UPnP devices with an SSDP search, such as routers, TVs, media servers and printers.

    Returns count and one row per device and service found: ip, server, st (what it is), usn (its unique name)
    and location (the URL of its description document).
    """
    if "\r" in target or "\n" in target:
        raise ValueError("target must be a single line")
    sport = random.randrange(1024, 65536)
    search = f'M-SEARCH * HTTP/1.1\r\nHOST: {SSDP}:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: {target}\r\n\r\n'
    probe = scapy.IP(dst=scoped(SSDP, iface), ttl=2) / scapy.UDP(sport=sport, dport=1900) / scapy.Raw(search.encode())
    rows = [row for r in ask(probe, f"udp dst port {sport}", timeout, iface) if r.haslayer(scapy.IP) and (row := ssdp_row(r))]
    devices = {(row["usn"], row["st"]): row for row in rows}
    return {"count": len(devices), "devices": list(devices.values())}
