"""Bluetooth tools: list adapters, switch them on, and discover nearby BLE devices over HCI."""

import errno
import fcntl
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

from .app import PcapName, mcp
from .capture import load, pcap_path
from .rfkill import blocked, unblock

SYSFS = Path("/sys/class/bluetooth")
AF_BLUETOOTH, BTPROTO_HCI = 31, 1  # by number, so the ioctls work even on a Python built without Bluetooth support
HCIDEVUP, HCIDEVDOWN, HCIGETDEVINFO = 0x400448C9, 0x400448CA, 0x800448D3
DISALLOWED = 0x0C  # the adapter is already doing what was asked, e.g. the host is scanning too
HCI_ADV = ["adv_ind", "adv_direct_ind", "adv_scan_ind", "adv_nonconn_ind", "scan_rsp"]
AIR_ADV = {0: "adv_ind", 1: "adv_direct_ind", 2: "adv_nonconn_ind", 4: "scan_rsp", 6: "adv_scan_ind"}

Adapter = Annotated[str, Field(description="Bluetooth adapter name from bt_list, e.g. hci0")]
Listen = Annotated[float, Field(gt=0, le=300, description="How long to listen")]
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
        "blocked": blocked(SYSFS / adapter),
    }


def command(sock: Any, cmd: Packet) -> None:
    """Send one HCI command and check the adapter accepted it."""
    reply = sock.sr1(bt.HCI_Hdr() / bt.HCI_Command_Hdr() / cmd, timeout=2, verbose=False)
    if reply is None:
        raise ValueError("the adapter did not answer; power it on with bt_set_power")
    status = getattr(reply[bt.HCI_Event_Hdr].payload, "status", 0)
    if status not in (0, DISALLOWED):
        raise ValueError(f"the adapter refused {cmd.name}: status {status:#04x}")


def listen(adapter: str, seconds: float, start: list[Packet], stop: list[Packet]) -> list[Packet]:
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
        return list(sock.sniff(timeout=seconds))
    finally:
        for cmd in stop:
            sock.send(bt.HCI_Hdr() / bt.HCI_Command_Hdr() / cmd)
        sock.close()


def le_listen(adapter: str, seconds: float, active: bool) -> list[Packet]:
    # shortcut: legacy scanning only, so devices that use only Bluetooth 5 extended advertising are missed; add the extended scan commands if that matters.
    start = [bt.HCI_Cmd_LE_Set_Scan_Parameters(type=int(active)), bt.HCI_Cmd_LE_Set_Scan_Enable(enable=1, filter_dups=0)]
    return listen(adapter, seconds, start, [bt.HCI_Cmd_LE_Set_Scan_Enable(enable=0)])


def adverts(pkt: Packet) -> Iterator[dict[str, Any]]:
    """Every BLE advertisement in a packet, from an adapter's HCI reports or from a radio sniffer's capture."""
    for report in pkt[bt.HCI_LE_Meta_Advertising_Reports].reports if pkt.haslayer(bt.HCI_LE_Meta_Advertising_Reports) else []:
        yield {
            "address": report.addr,
            "address_type": "random" if report.addr_type else "public",
            "type": HCI_ADV[report.type] if report.type < len(HCI_ADV) else str(report.type),
            "signal_dbm": report.rssi,
            "elements": report.data,
        }
    adv = pkt.getlayer(le.BTLE_ADV)
    if adv is not None and adv.PDU_type in AIR_ADV and hasattr(adv.payload, "AdvA"):
        radio = pkt.getlayer(le.BTLE_RF)
        yield {
            "address": adv.payload.AdvA,
            "address_type": "random" if adv.TxAdd else "public",
            "type": AIR_ADV[adv.PDU_type],
            "signal_dbm": radio.signal if radio is not None else None,
            "elements": getattr(adv.payload, "data", None) or [],
        }


def note_device(rows: dict[str, dict[str, Any]], advert: dict[str, Any]) -> None:
    """Fold one advertisement into its device's row. A device's facts are spread over several advertisements."""
    row = rows.setdefault(advert["address"], {
        "address": advert["address"], "address_type": advert["address_type"], "name": None, "signal_dbm": None,
        "connectable": False, "services": [], "manufacturer": None, "tx_power_dbm": None, "beacon": None, "adverts": 0,
    })
    row["adverts"] += 1
    row["connectable"] |= advert["type"] in ("adv_ind", "adv_direct_ind")
    if advert["signal_dbm"] is not None and advert["signal_dbm"] > (row["signal_dbm"] or -999):
        row["signal_dbm"] = advert["signal_dbm"]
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


@mcp.tool
def bt_list() -> dict[str, Any]:
    """List this machine's Bluetooth adapters.

    Returns count and one row per adapter: adapter (e.g. hci0), address, powered, le_capable and
    blocked (null, "soft" or "hard" when rfkill has turned the radio off).
    An adapter must be powered before ble_scan can use it; bt_set_power switches it on and clears a soft block.
    """
    names = sorted(p.name for p in SYSFS.glob("hci*")) if SYSFS.is_dir() else []
    try:
        rows = [adapter_row(n, control(HCIGETDEVINFO, struct.pack("H", dev_id(n)) + bytes(90))) for n in names]
    except OSError as e:
        raise ValueError(f"Bluetooth is not available here: {e.strerror}") from None
    return {"count": len(rows), "adapters": rows}


@mcp.tool
def bt_set_power(adapter: Adapter, on: bool) -> dict[str, Any]:
    """Switch a Bluetooth adapter on or off. Switching it on clears an rfkill soft block first.
    Switching it off drops any connections the host has through it."""
    number = dev_id(adapter)
    if on:
        unblock(SYSFS / adapter, adapter)
    try:
        control(HCIDEVUP if on else HCIDEVDOWN, number)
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
    signal_dbm (closer to 0 is stronger), connectable, services (UUIDs), manufacturer, tx_power_dbm,
    beacon ("ibeacon", "eddystone" or null) and adverts (how many were heard).
    Phones and wearables change their random address every few minutes, so one device can appear as several rows.
    A pcap may be one saved by this tool or one recorded by a BLE radio sniffer. For the raw advertisements,
    save with `save_as` and read the pcap with pcap_read and decode.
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
    found = sorted(rows.values(), key=lambda r: r["signal_dbm"] or -999, reverse=True)
    return {"count": len(found), "saved": path.name if path and pkts else None, "devices": found}
