"""Bluetooth: adapters (listed and switched by iface_list and iface_set), LE scanning over HCI, and ble_scan."""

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

from .app import Fail, mcp, PcapName
from .capture import load, pcap_path
from .rfkill import blocked, unblock

SYSFS = Path("/sys/class/bluetooth")
AF_BLUETOOTH, BTPROTO_HCI = 31, 1  # by number, so the ioctls work even on a Python built without Bluetooth support
HCIDEVUP, HCIDEVDOWN, HCIGETDEVINFO = 0x400448C9, 0x400448CA, 0x800448D3
DISALLOWED = 0x0C  # the adapter is already doing what was asked, e.g. the host is scanning too
HCI_ADV = ["adv_ind", "adv_direct_ind", "adv_scan_ind", "adv_nonconn_ind", "scan_rsp"]
AIR_ADV = {0: "adv_ind", 1: "adv_direct_ind", 2: "adv_nonconn_ind", 4: "scan_rsp", 6: "adv_scan_ind"}

Listen = Annotated[float, Field(gt=0, le=300, description="How long to listen")]
Active = Annotated[bool, Field(description="Also ask each device for its scan response, which usually holds its name. Set false to only listen and transmit nothing")]


def dev_id(adapter: str) -> int:
    """The adapter's number, after checking the name is a real adapter."""
    match = re.fullmatch(r"hci(\d+)", adapter)
    if not match or not (SYSFS / adapter).exists():
        raise Fail(f"no Bluetooth adapter named {adapter!r}", "pick a bluetooth row from iface_list")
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
        raise Fail("the adapter did not answer", "power it on with iface_set up=true")
    status = getattr(reply[bt.HCI_Event_Hdr].payload, "status", 0)
    if status not in (0, DISALLOWED):
        raise Fail(f"the adapter refused {cmd.name} with status {status:#04x}", "check it is le_capable in iface_list, or power it off and on with iface_set")


def scan_socket(adapter: str, active: bool) -> Any:
    """An open HCI socket on the adapter with LE scanning switched on. Close it with end_scan.

    A passive scan (active=False) only listens: nothing goes out over the air.
    """
    # shortcut: legacy scanning only, so devices that use only Bluetooth 5 extended advertising are missed; add the extended scan commands if that matters.
    number = dev_id(adapter)
    if not hasattr(socket, "AF_BLUETOOTH"):
        raise Fail("this Python was built without Bluetooth socket support", "run reapr from its Docker image, whose Python has it")
    try:
        sock = scapy.BluetoothHCISocket(number)
    except OSError as e:
        raise Fail(f"cannot open {adapter}: {e.strerror}", "power it on with iface_set up=true; reapr needs NET_RAW and NET_ADMIN") from None
    try:
        command(sock, bt.HCI_Cmd_LE_Set_Scan_Parameters(type=int(active)))
        command(sock, bt.HCI_Cmd_LE_Set_Scan_Enable(enable=1, filter_dups=0))
    except BaseException:
        end_scan(sock)
        raise
    return sock


def end_scan(sock: Any) -> None:
    try:
        sock.send(bt.HCI_Hdr() / bt.HCI_Command_Hdr() / bt.HCI_Cmd_LE_Set_Scan_Enable(enable=0))
    finally:
        sock.close()


def le_listen(adapter: str, seconds: float, active: bool, count: int = 0) -> list[Packet]:
    """Every HCI packet the adapter delivers while it scans for `seconds`, or until `count` arrive."""
    sock = scan_socket(adapter, active)
    try:
        return list(sock.sniff(timeout=seconds, count=count))
    finally:
        end_scan(sock)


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


def adapters() -> list[str]:
    return sorted(p.name for p in SYSFS.glob("hci*")) if SYSFS.is_dir() else []


def adapter_info(adapter: str) -> dict[str, Any]:
    """address, powered, le_capable and blocked for one adapter; null where the kernel cannot be asked."""
    try:
        return adapter_row(adapter, control(HCIGETDEVINFO, struct.pack("H", dev_id(adapter)) + bytes(90)))
    except OSError:  # no Bluetooth sockets here, e.g. a container without NET_ADMIN
        return {"adapter": adapter, "address": None, "powered": None, "le_capable": None, "blocked": blocked(SYSFS / adapter)}


def set_power(adapter: str, on: bool) -> None:
    """Switch an adapter on (clearing an rfkill soft block first) or off."""
    number = dev_id(adapter)
    if on:
        unblock(SYSFS / adapter, adapter)
    try:
        control(HCIDEVUP if on else HCIDEVDOWN, number)
    except OSError as e:
        if e.errno != errno.EALREADY:  # asking for the state it is already in is fine
            raise Fail(f"cannot switch {adapter} {'on' if on else 'off'}: {e.strerror}", "reapr needs NET_ADMIN; if the host's Bluetooth service holds the adapter, stop it or use a spare adapter") from None


@mcp.tool
def ble_scan(
    iface: Annotated[str | None, Field(description="Bluetooth adapter from iface_list (kind bluetooth), e.g. hci0, to scan live")] = None,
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
    A pcap may be one saved by this tool or capture, or one recorded by a BLE radio sniffer. For the raw advertisements,
    save with `save_as` and read the pcap with pcap_read and decode. The adapter must be up; see iface_set.
    """
    if (iface is None) == (pcap is None):
        raise Fail("no source to listen to", "give either iface (to scan live) or pcap (to read a saved capture), not both")
    path = pcap_path(save_as) if save_as else None
    pkts = load(pcap) if pcap is not None else le_listen(iface, seconds, active)
    rows: dict[str, dict[str, Any]] = {}
    for pkt in pkts:
        for advert in adverts(pkt):
            note_device(rows, advert)
    if path and pkts:
        scapy.wrpcap(str(path), pkts)
    found = sorted(rows.values(), key=lambda r: r["signal_dbm"] or -999, reverse=True)
    return {"count": len(found), "saved": path.name if path and pkts else None, "devices": found}
