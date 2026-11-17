"""Capture tools: record live traffic, in the foreground or background, and read or write pcap files."""

import base64
import ctypes
import io
import itertools
import json
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Annotated, Any, Literal

import scapy.all as scapy
from pydantic import Field
from scapy.arch.common import compile_filter
from scapy.error import Scapy_Exception
from scapy.packet import Packet

from .app import Count, Detail, Iface, PcapName, Seconds, mcp, on
from .raw import describe
from .upload import destination

CAPTURES = Path(os.environ.get("REAPR_CAPTURES", "captures"))

Filter = Annotated[str, Field(description="BPF filter, e.g. 'tcp port 80' or 'host 192.0.2.1'")]


def pcap_path(name: str) -> Path:
    """Resolve a pcap name inside the captures directory, rejecting anything else."""
    if not name or name.startswith(".") or Path(name).name != name:
        raise ValueError("pcap name must be a plain file name, e.g. scan.pcap")
    CAPTURES.mkdir(parents=True, exist_ok=True)
    return CAPTURES / name


def load(pcap: str) -> list[Packet]:
    path = pcap_path(pcap)
    if not path.is_file():
        raise ValueError(f"no such pcap: {pcap}; see pcap_list")
    return list(scapy.rdpcap(str(path)))


def matching(pkts: list[Packet], filter: str | None) -> list[tuple[int, Packet]]:
    """Packets that pass a BPF filter, each with its position in the file."""
    if not filter or not pkts:
        return list(enumerate(pkts))
    from scapy.libs.winpcapy import _lib, pcap_pkthdr  # needs libpcap, so not imported at start-up

    offline_filter = _lib.pcap_offline_filter  # Scapy binds this only on Windows
    offline_filter.restype = ctypes.c_int
    offline_filter.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]

    try:
        prog = compile_filter(filter, linktype=scapy.conf.l2types.layer2num.get(type(pkts[0]), 1))
    except Scapy_Exception as e:
        raise ValueError(f"bad filter: {e}") from None

    def passes(pkt: Packet) -> bool:
        raw = bytes(pkt)
        hdr = pcap_pkthdr(caplen=len(raw), len=len(raw))
        return bool(offline_filter(ctypes.byref(prog), ctypes.byref(hdr), raw))

    return [(i, p) for i, p in enumerate(pkts) if passes(p)]


def proto_of(pkt: Packet) -> str | None:
    return next((c.__name__.lower() for c in (scapy.TCP, scapy.UDP, scapy.ICMP, scapy.ARP) if pkt.haslayer(c)), None)


def row(pkt: Packet, index: int, detail: bool = False) -> dict[str, Any]:
    """One flat row per packet: position, addresses, protocol, ports, length and a summary line."""
    ip = pkt.getlayer(scapy.IP) or pkt.getlayer(scapy.IPv6)
    l4 = pkt.getlayer(scapy.TCP) or pkt.getlayer(scapy.UDP)
    wifi = pkt.getlayer(scapy.Dot11)  # a WiFi frame names its sender and receiver addr2 and addr1
    out = {
        "index": index,
        "time": float(pkt.time),
        "src": ip.src if ip else wifi.addr2 if wifi else getattr(pkt, "src", None),
        "dst": ip.dst if ip else wifi.addr1 if wifi else getattr(pkt, "dst", None),
        "proto": proto_of(pkt),
        "sport": l4.sport if l4 else None,
        "dport": l4.dport if l4 else None,
        "length": len(pkt),
        "summary": pkt.summary(),
    }
    return {**out, **describe(pkt)} if detail else out


@mcp.tool
def capture(seconds: Seconds = 10, count: Count = 100, filter: Filter | None = None, iface: Iface = None, save_as: Annotated[str | None, Field(description="Save the capture under this pcap file name")] = None, detail: Detail = False) -> dict[str, Any]:
    """Record live packets until `seconds` pass or `count` is reached. Receive-only: nothing is transmitted.

    Returns count, saved and one packet row per packet: index, time, src, dst, proto, sport, dport, length and summary.
    src and dst are IP addresses, or MAC addresses for non-IP frames. Read a saved capture again with pcap_read.
    """
    path = pcap_path(save_as) if save_as else None
    pkts = scapy.sniff(count=count, timeout=seconds, filter=filter, **on(iface))
    if path:
        scapy.wrpcap(str(path), pkts)
    return {"count": len(pkts), "saved": path.name if path else None, "packets": [row(p, i, detail) for i, p in enumerate(pkts)]}


@mcp.tool
def pcap_read(pcap: PcapName, offset: Annotated[int, Field(ge=0)] = 0, limit: Count = 50, filter: Filter | None = None, detail: Detail = False) -> dict[str, Any]:
    """Read packets from a pcap in the captures directory, paged with `offset` and `limit`, optionally only those matching `filter`.

    Returns `total` and the same packet rows as capture. `index` is the packet's position in the file, which decode accepts. `total` counts the packets that match.
    """
    pkts = matching(load(pcap), filter)
    return {"total": len(pkts), "packets": [row(p, i, detail) for i, p in pkts[offset : offset + limit]]}


# Background captures: a sniffer thread records packets, and a worker thread cuts and uploads chunks.
MAX_RUNNING = 4
MAX_FILE_BYTES = 1 << 30  # a saved background pcap stops growing here
MAX_CHUNK_BYTES = 8 << 20  # a chunk is cut early once it holds this much
MAX_PENDING = 8  # chunks kept while the receiver is down; the oldest is dropped beyond this
KEEP_FINISHED = 20
jobs: dict[str, "Job"] = {}


class Job:
    def __init__(self, id: str, iface: str, filter: str | None, path: Path | None, format: str | None, chunk_seconds: float, max_seconds: float):
        self.id, self.iface, self.filter, self.path, self.format = id, iface, filter, path, format
        self.chunk_seconds, self.deadline = chunk_seconds, time.time() + max_seconds
        self.started, self.ended, self.reason, self.error = time.time(), None, None, None
        self.packets = self.bytes = self.chunks_sent = self.chunks_dropped = self.chunk_seq = 0
        self.lock, self.wake = threading.Lock(), threading.Event()
        self.buffer: list[Packet] = []
        self.buffer_bytes = 0
        self.pending: deque[tuple[int, int, list[Packet]]] = deque()  # (seq, index of first packet, packets)
        self.writer = scapy.PcapWriter(str(path), sync=True) if path else None  # sync, so pcap_read sees packets mid-capture
        self.sniffer = scapy.AsyncSniffer(prn=self.add, store=False, filter=filter, iface=iface)
        self.sniffer.start()
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    def add(self, pkt: Packet) -> None:
        with self.lock:
            if self.reason:
                return
            self.packets += 1
            self.bytes += len(pkt)
            if self.writer:
                self.writer.write(pkt)
                if self.bytes >= MAX_FILE_BYTES:
                    self.finish("size_limit")
            else:
                self.buffer.append(pkt)
                self.buffer_bytes += len(pkt)
                if self.buffer_bytes >= MAX_CHUNK_BYTES:
                    self.cut()

    def finish(self, reason: str, error: str | None = None) -> None:
        self.reason = self.reason or reason
        self.error = self.error or error
        self.wake.set()

    def cut(self) -> None:
        """Move the buffered packets into the upload queue. Call with the lock held."""
        if self.buffer:
            self.chunk_seq += 1
            self.pending.append((self.chunk_seq, self.packets - len(self.buffer), self.buffer))
            self.buffer, self.buffer_bytes = [], 0
            while len(self.pending) > MAX_PENDING:
                self.pending.popleft()
                self.chunks_dropped += 1

    def send(self) -> None:
        """Upload queued chunks oldest first; on failure keep them for the next round."""
        while self.pending:
            seq, first, pkts = self.pending[0]
            name, data, ctype = encode(self.id, seq, first, pkts, self.format)
            try:
                url, upload = destination()
                upload(url, name, data, ctype, timeout=30)
            except ValueError as e:
                self.error = str(e)
                return
            with self.lock:
                if self.pending and self.pending[0][0] == seq:  # cut() may have dropped it meanwhile
                    self.pending.popleft()
                    self.chunks_sent += 1
            self.error = None

    def run(self) -> None:
        while not self.reason:
            self.wake.wait(max(0, min(self.chunk_seconds, self.deadline - time.time())))
            self.wake.clear()
            thread = self.sniffer.thread
            if thread and not thread.is_alive():
                self.finish("error", str(self.sniffer.exception or "the sniffer stopped"))
            elif time.time() >= self.deadline:
                self.finish("max_seconds")
            if self.format:
                with self.lock:
                    self.cut()
                self.send()
        try:
            if self.sniffer.running:
                self.sniffer.stop()
        except Exception:
            pass  # it already failed, and finish() recorded why
        with self.lock:
            if self.writer:
                self.writer.close()
            if self.format:
                self.cut()
        if self.format:
            self.send()
        self.ended = time.time()

    def info(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "iface": self.iface,
            "filter": self.filter,
            "state": "stopped" if self.ended else "running",
            "reason": self.reason if self.ended else None,
            "seconds": round((self.ended or time.time()) - self.started, 1),
            "packets": self.packets,
            "bytes": self.bytes,
            "saved": self.path.name if self.path else None,
            "format": self.format,
            "chunks_sent": self.chunks_sent,
            "chunks_pending": len(self.pending),
            "chunks_dropped": self.chunks_dropped,
            "error": self.error,
        }


def encode(id: str, seq: int, first: int, pkts: list[Packet], format: str | None) -> tuple[str, bytes, str]:
    """One chunk as a file name, body and content type."""
    name = f"{id}-{seq:05d}"
    if format == "json":
        rows = [{"capture": id, **row(p, first + i), "raw": base64.b64encode(bytes(p)).decode()} for i, p in enumerate(pkts)]
        return name + ".json", json.dumps({"records": rows}).encode(), "application/json"
    buf = io.BytesIO()
    writer = scapy.PcapWriter(buf)
    writer.write(pkts)
    writer.flush()
    return name + ".pcap", buf.getvalue(), "application/vnd.tcpdump.pcap"


def job(id: str) -> Job:
    if id not in jobs:
        raise ValueError(f"no capture with id {id!r}; see capture_list")
    return jobs[id]


@mcp.tool
def capture_start(
    iface: Annotated[str, Field(description="Interface name from `iface_list` or `wifi_list`")],
    filter: Filter | None = None,
    upload: Annotated[bool, Field(description="Stream the capture in chunks to the server's upload destination instead of saving a pcap")] = False,
    format: Annotated[Literal["pcap", "json"], Field(description="With upload: send each chunk as a pcap file, or as JSON packet rows")] = "pcap",
    chunk_seconds: Annotated[float, Field(ge=1, le=3600, description="With upload: seconds between chunks")] = 60,
    max_seconds: Annotated[float, Field(gt=0, le=86400, description="Stop by itself after this many seconds")] = 3600,
    save_as: Annotated[str | None, Field(description="Without upload: pcap file name to save to; default <id>.pcap")] = None,
) -> dict[str, Any]:
    """Start capturing in the background and return at once, so other tools can run meanwhile. Receive-only: nothing is transmitted.

    Without upload, packets go to a saved pcap that pcap_read and pcap_stats can read, even while the capture runs.
    With upload, every chunk_seconds the new packets are POSTed to the server's upload destination, as a pcap file
    or as JSON {"records": [packet rows plus capture and raw (base64 bytes)]}. Failed chunks are retried, and the oldest dropped if the receiver stays down.
    Returns the capture's row, as capture_list shows it. End it with capture_stop.
    """
    for done in [j for j in jobs.values() if j.ended][: max(0, len(jobs) - KEEP_FINISHED)]:
        del jobs[done.id]
    if sum(not j.ended for j in jobs.values()) >= MAX_RUNNING:
        raise ValueError(f"{MAX_RUNNING} captures are already running; end one with capture_stop")
    try:
        scapy.conf.ifaces.dev_from_name(iface)
    except ValueError:
        raise ValueError(f"no interface named {iface!r}; see iface_list") from None
    if upload:
        destination()  # fail now, not at the first chunk, when uploads are not configured
    id = base = f"{iface}-{time.strftime('%Y%m%d-%H%M%S')}"
    for n in itertools.count(2):
        if id not in jobs:
            break
        id = f"{base}-{n}"
    path = None if upload else pcap_path(save_as or f"{id}.pcap")
    try:
        new = Job(id, iface, filter, path, format if upload else None, chunk_seconds, max_seconds)
    except Scapy_Exception as e:
        raise ValueError(f"could not start the capture: {e}") from None
    jobs[id] = new
    new.sniffer.thread.join(0.5)  # a bad filter or missing permission fails at once; report it now
    if not new.sniffer.thread.is_alive() and new.sniffer.exception:
        new.finish("error", str(new.sniffer.exception))
        new.worker.join(5)
        raise ValueError(f"capture failed to start: {new.sniffer.exception}")
    return new.info()


@mcp.tool
def capture_list() -> dict[str, Any]:
    """List background captures, running ones and recently ended ones.

    Returns count and one row per capture: id, iface, filter, state (running or stopped), reason (stopped, max_seconds,
    size_limit or error), seconds, packets, bytes, saved (the pcap name, without upload), format, chunks_sent,
    chunks_pending, chunks_dropped and error (the last error, such as a failed upload).
    """
    rows = [j.info() for j in jobs.values()]
    return {"count": len(rows), "captures": rows}


@mcp.tool
def capture_stop(id: Annotated[str, Field(description="Capture id from capture_start or capture_list")]) -> dict[str, Any]:
    """End a background capture, saving or uploading what it holds, and return its final row as capture_list shows it."""
    j = job(id)
    j.finish("stopped")
    j.worker.join(120)
    return j.info()
