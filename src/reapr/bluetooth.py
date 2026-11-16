"""Bluetooth tools: list adapters, switch them on, and discover nearby BLE and classic devices over HCI."""

import errno
import fcntl
import math
import re
import socket
import struct
from pathlib import Path
from typing import Annotated, Any, Iterator

import scapy.all as scapy
import scapy.layers.bluetooth as bt
import scapy.layers.bluetooth4LE as le
from pydantic import Field
from scapy.packet import Packet

from .app import Count, PcapName, mcp
from .capture import Detail, load, pcap_path
from .raw import describe

SYSFS = Path("/sys/class/bluetooth")
AF_BLUETOOTH, BTPROTO_HCI = 31, 1  # by number, so the ioctls work even on a Python built without Bluetooth support
HCIDEVUP, HCIDEVDOWN, HCIGETDEVINFO = 0x400448C9, 0x400448CA, 0x800448D3
DISALLOWED = 0x0C  # the adapter is already doing what was asked, e.g. the host is scanning too
HCI_ADV = ["adv_ind", "adv_direct_ind", "adv_scan_ind", "adv_nonconn_ind", "scan_rsp"]
AIR_ADV = {0: "adv_ind", 1: "adv_direct_ind", 2: "adv_nonconn_ind", 4: "scan_rsp", 6: "adv_scan_ind"}
MAJOR_CLASS = {1: "computer", 2: "phone", 3: "network", 4: "audio/video", 5: "peripheral", 6: "imaging", 7: "wearable", 8: "toy", 9: "health"}

Adapter = Annotated[str, Field(description="Bluetooth adapter name from bt_list, e.g. hci0")]
Listen = Annotated[float, Field(gt=0, le=120, description="How long to listen")]
Active = Annotated[bool, Field(description="Also ask each device for its scan response, which usually holds its name. Set false to only listen and transmit nothing")]


def dev_id(adapter: str) -> int:
    """The adapter's number, after checking the name is a real adapter."""
    match = re.fullmatch(r"hci(\d+)", adapter)
    if not match or not (SYSFS / adapter).exists():
        raise ValueError(f"no such Bluetooth adapter: {adapter}; see bt_list")
    return int(match.group(1))


def control(request: int, arg: Any) -> Any:
    """Run one HCI ioctl on a throwaway control socket."""
    with socket.socket(AF_BLUETOOTH, socket.SOCK_RAW, BTPROTO_HCI) as sock:
        return fcntl.ioctl(sock, request, arg)


def adapter_row(adapter: str, info: bytes) -> dict[str, Any]:
    """One flat row from the kernel's hci_dev_info structure."""
    _, _, addr, flags, _, features = struct.unpack_from("H8s6sIB8s", info)
    return {
        "adapter": adapter,
        "address": addr[::-1].hex(":"),
        "powered": bool(flags & 1),
        "le_capable": bool(features[4] & 0x40),
    }


def command(sock: Any, cmd: Packet) -> None:
    """Send one HCI command and check the adapter accepted it."""
    reply = sock.sr1(bt.HCI_Hdr() / bt.HCI_Command_Hdr() / cmd, timeout=2, verbose=False)
    if reply is None:
        raise ValueError("the adapter did not answer; power it on with bt_set_power")
    status = getattr(reply[bt.HCI_Event_Hdr].payload, "status", 0)
    if status not in (0, DISALLOWED):
        raise ValueError(f"the adapter refused {cmd.name}: status {status:#04x}")


def listen(adapter: str, seconds: float, start: list[Packet], stop: list[Packet], count: int = 0, until: type[Packet] | None = None) -> list[Packet]:
    """Run `start` commands, collect HCI events for `seconds`, then always run `stop`."""
    number = dev_id(adapter)
    if not hasattr(socket, "AF_BLUETOOTH"):
        raise ValueError("this Python was built without Bluetooth socket support")
    try:
        sock = scapy.BluetoothHCISocket(number)
    except OSError as e:
        raise ValueError(f"cannot open {adapter}: {e.strerror}") from None
    try:
        for cmd in start:
            command(sock, cmd)
        return list(sock.sniff(timeout=seconds, count=count, stop_filter=(lambda p: p.haslayer(until)) if until else None))
    finally:
        for cmd in stop:
            sock.send(bt.HCI_Hdr() / bt.HCI_Command_Hdr() / cmd)
        sock.close()


def le_listen(adapter: str, seconds: float, active: bool, count: int = 0) -> list[Packet]:
    # shortcut: legacy scanning only, so devices that use only Bluetooth 5 extended advertising are missed; add the extended scan commands if that matters.
    start = [bt.HCI_Cmd_LE_Set_Scan_Parameters(type=int(active)), bt.HCI_Cmd_LE_Set_Scan_Enable(enable=1, filter_dups=0)]
    return listen(adapter, seconds, start, [bt.HCI_Cmd_LE_Set_Scan_Enable(enable=0)], count)


def adverts(pkt: Packet) -> Iterator[dict[str, Any]]:
    """Every BLE advertisement in a packet, from an adapter's HCI reports or from a radio sniffer's capture."""
    for report in pkt[bt.HCI_LE_Meta_Advertising_Reports].reports if pkt.haslayer(bt.HCI_LE_Meta_Advertising_Reports) else []:
        yield {
            "address": report.addr,
            "address_type": "random" if report.addr_type else "public",
            "type": HCI_ADV[report.type] if report.type < len(HCI_ADV) else str(report.type),
            "rssi_dbm": report.rssi,
            "elements": report.data,
        }
    adv = pkt.getlayer(le.BTLE_ADV)
    if adv is not None and adv.PDU_type in AIR_ADV and hasattr(adv.payload, "AdvA"):
        radio = pkt.getlayer(le.BTLE_RF)
        yield {
            "address": adv.payload.AdvA,
            "address_type": "random" if adv.TxAdd else "public",
            "type": AIR_ADV[adv.PDU_type],
            "rssi_dbm": radio.signal if radio is not None else None,
            "elements": getattr(adv.payload, "data", None) or [],
        }


def note_device(rows: dict[str, dict[str, Any]], advert: dict[str, Any]) -> None:
    """Fold one advertisement into its device's row. A device's facts are spread over several advertisements."""
    row = rows.setdefault(advert["address"], {
        "address": advert["address"], "address_type": advert["address_type"], "name": None, "rssi_dbm": None,
        "connectable": False, "services": [], "manufacturer": None, "tx_power_dbm": None, "beacon": None, "adverts": 0,
    })
    row["adverts"] += 1
    row["connectable"] |= advert["type"] in ("adv_ind", "adv_direct_ind")
    if advert["rssi_dbm"] is not None and advert["rssi_dbm"] > (row["rssi_dbm"] or -999):
        row["rssi_dbm"] = advert["rssi_dbm"]
    for element in advert["elements"]:
        body = element.payload
        if isinstance(body, bt.EIR_CompleteLocalName) or (isinstance(body, bt.EIR_ShortenedLocalName) and not row["name"]):
            row["name"] = body.local_name.decode(errors="replace")
        elif hasattr(body, "svc_uuids"):
            found = [f"{u:04x}" if isinstance(u, int) else str(u) for u in body.svc_uuids]
            row["services"] += [u for u in found if u not in row["services"]]
        elif isinstance(body, bt.EIR_TX_Power_Level):
            row["tx_power_dbm"] = body.level
        elif isinstance(body, bt.EIR_Manufacturer_Specific_Data):
            company = body.company_identifier
            row["manufacturer"] = bt.BLUETOOTH_CORE_COMPANY_IDENTIFIERS.get(company, f"{company:#06x}")
            if company == 0x004C and bytes(body.payload)[:2] == b"\x02\x15":
                row["beacon"] = "ibeacon"
        elif isinstance(body, bt.EIR_ServiceData16BitUUID) and body.svc_uuid == 0xFEAA:
            row["beacon"] = "eddystone"


def inquiry_rows(pkts: list[Packet]) -> list[dict[str, Any]]:
    """One row per classic device from the three kinds of inquiry result event."""
    rows: dict[str, dict[str, Any]] = {}
    kind = lambda cod: MAJOR_CLASS.get((cod >> 8) & 0x1F, f"{cod:#08x}")
    for pkt in pkts:
        ext = pkt.getlayer(bt.HCI_Event_Extended_Inquiry_Result)
        if ext is not None:
            names = [e.payload.local_name.decode(errors="replace") for e in ext.eir_data or [] if hasattr(e.payload, "local_name")]
            rows[ext.bd_addr] = {"address": ext.bd_addr, "name": names[0] if names else None, "device_class": kind(ext.device_class), "rssi_dbm": ext.rssi}
        plain = pkt.getlayer(bt.HCI_Event_Inquiry_Result_With_Rssi) or pkt.getlayer(bt.HCI_Event_Inquiry_Result)
        for i, addr in enumerate(plain.bd_addr if plain is not None else []):
            rssi = plain.rssi[i] if hasattr(plain, "rssi") else None
            rows.setdefault(addr, {"address": addr, "name": None, "device_class": kind(plain.device_class[i]), "rssi_dbm": rssi})
    return sorted(rows.values(), key=lambda r: r["rssi_dbm"] or -999, reverse=True)


@mcp.tool
def bt_list() -> dict[str, Any]:
    """List this machine's Bluetooth adapters.

    Returns count and one row per adapter: adapter (e.g. hci0), address, powered and le_capable.
    An adapter must be powered before ble_scan, ble_capture or bt_scan can use it; see bt_set_power.
    """
    names = sorted(p.name for p in SYSFS.glob("hci*")) if SYSFS.is_dir() else []
    try:
        rows = [adapter_row(n, control(HCIGETDEVINFO, struct.pack("H", dev_id(n)) + bytes(90))) for n in names]
    except OSError as e:
        raise ValueError(f"Bluetooth is not available here: {e.strerror}") from None
    return {"count": len(rows), "adapters": rows}


@mcp.tool
def bt_set_power(adapter: Adapter, on: bool) -> dict[str, Any]:
    """Switch a Bluetooth adapter on or off. Switching it off drops any connections the host has through it."""
    try:
        control(HCIDEVUP if on else HCIDEVDOWN, dev_id(adapter))
    except OSError as e:
        if e.errno != errno.EALREADY:  # asking for the state it is already in is fine
            raise ValueError(f"cannot switch {adapter}: {e.strerror}") from None
    return {"adapter": adapter, "powered": on}


@mcp.tool
def ble_scan(
    adapter: Annotated[str | None, Field(description="Bluetooth adapter name from bt_list, e.g. hci0, to scan live")] = None,
    pcap: Annotated[PcapName | None, Field(description="Read a saved capture instead of scanning live")] = None,
    seconds: Listen = 10,
    active: Active = True,
    save_as: Annotated[PcapName | None, Field(description="Also save every advertisement heard under this pcap file name")] = None,
) -> dict[str, Any]:
    """List nearby Bluetooth Low Energy devices from their advertisements, like the device list in a phone's Bluetooth settings.

    Returns count, saved and one row per device, strongest first: address, address_type ("public" or "random"), name,
    rssi_dbm (closer to 0 is stronger), connectable, services (UUIDs), manufacturer, tx_power_dbm,
    beacon ("ibeacon", "eddystone" or null) and adverts (how many were heard).
    Phones and wearables change their random address every few minutes, so one device can appear as several rows.
    A pcap may be one saved by this tool or ble_capture, or one recorded by a BLE radio sniffer.
    """
    if (adapter is None) == (pcap is None):
        raise ValueError("give either adapter (to scan live) or pcap (to read a saved capture)")
    path = pcap_path(save_as) if save_as else None
    pkts = load(pcap) if pcap is not None else le_listen(adapter, seconds, active)
    rows: dict[str, dict[str, Any]] = {}
    for pkt in pkts:
        for advert in adverts(pkt):
            note_device(rows, advert)
    if path and pkts:
        scapy.wrpcap(str(path), pkts)
    found = sorted(rows.values(), key=lambda r: r["rssi_dbm"] or -999, reverse=True)
    return {"count": len(found), "saved": path.name if path and pkts else None, "devices": found}


@mcp.tool
def ble_capture(adapter: Adapter, seconds: Listen = 10, count: Count = 100, active: Active = True, save_as: Annotated[PcapName | None, Field(description="Save the capture under this pcap file name")] = None, detail: Detail = False) -> dict[str, Any]:
    """Record raw Bluetooth Low Energy advertisements until `seconds` pass or `count` HCI events are captured. Use ble_scan for a tidy device list.

    Returns count, saved and one row per advertisement, in the order heard: index (the event's position in the saved pcap),
    time, address, address_type, type (e.g. adv_ind or scan_rsp), rssi_dbm and data (the payload as hex, which decode
    reads with first_layer="EIR_Hdr").
    """
    path = pcap_path(save_as) if save_as else None
    pkts = le_listen(adapter, seconds, active, count)
    if path and pkts:
        scapy.wrpcap(str(path), pkts)
    rows = []
    for index, pkt in enumerate(pkts):
        for advert in adverts(pkt):
            elements = advert.pop("elements")
            row = {"index": index, "time": float(pkt.time), **advert, "data": b"".join(bytes(e) for e in elements).hex()}
            rows.append({**row, "layers": [describe(e)["layers"] for e in elements]} if detail else row)
    return {"count": len(rows), "saved": path.name if path and pkts else None, "packets": rows}


@mcp.tool
def bt_scan(adapter: Adapter, seconds: Annotated[float, Field(gt=1, le=61, description="How long to search")] = 10) -> dict[str, Any]:
    """List nearby classic Bluetooth devices with an inquiry. It finds only devices set to discoverable, which most are only while their pairing screen is open.

    Returns count and one row per device, strongest first: address, name (null when the device did not send one),
    device_class (e.g. "phone" or "audio/video") and rssi_dbm. For Bluetooth Low Energy devices use ble_scan.
    """
    inquiry = bt.HCI_Cmd_Inquiry(lap=0x9E8B33, inquiry_length=math.ceil(seconds / 1.28), num_responses=0)
    pkts = listen(adapter, seconds + 2, [inquiry], [bt.HCI_Cmd_Inquiry_Cancel()], until=bt.HCI_Event_Inquiry_Complete)
    found = inquiry_rows(pkts)
    return {"count": len(found), "devices": found}
