"""rfkill: whether a WiFi or Bluetooth radio is blocked, and clearing a soft block before switching it on."""

import struct
from pathlib import Path

from .app import Fail

DEVICE = Path("/dev/rfkill")
OP_CHANGE = 2  # RFKILL_OP_CHANGE: set one switch, by index


def switches(radio: Path) -> list[Path]:
    """The rfkill switches under a radio's sysfs directory, e.g. /sys/class/bluetooth/hci0/rfkill3."""
    return sorted(radio.glob("rfkill[0-9]*"))


def blocked(radio: Path) -> str | None:
    """"hard" (a switch, key or BIOS setting software cannot clear), "soft" (software can clear it) or None."""
    states = [((s / "hard").read_text().strip(), (s / "soft").read_text().strip()) for s in switches(radio)]
    if any(hard == "1" for hard, _ in states):
        return "hard"
    return "soft" if any(soft == "1" for _, soft in states) else None


def unblock(radio: Path, name: str) -> None:
    """Clear a soft block, or explain why the radio cannot be switched on."""
    state = blocked(radio)
    if state == "hard":
        raise Fail(f"{name} is hard-blocked by rfkill: a hardware wireless switch, airplane-mode key or BIOS setting has turned the radio off", "flip that switch or setting by hand; software cannot undo it")
    if state is None:
        return
    try:
        with DEVICE.open("wb", buffering=0) as dev:
            for switch in switches(radio):
                # struct rfkill_event: idx, type, op, soft, hard
                dev.write(struct.pack("=IBBBB", int(switch.name[6:]), 0, OP_CHANGE, 0, 0))
    except OSError as e:
        raise Fail(f"{name} is soft-blocked by rfkill and cannot be unblocked here ({e.strerror})", "give the container /dev/rfkill, or run `rfkill unblock all` on the host") from None
