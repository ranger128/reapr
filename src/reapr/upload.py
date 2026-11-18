"""Send bytes to the destination the server owner configured in REAPR_UPLOAD_URL."""

import os
import urllib.error
import urllib.request
from typing import Callable
from urllib.parse import quote, urlsplit

from .app import Fail


def http_upload(url: str, name: str, data: bytes, content_type: str = "application/octet-stream", timeout: float = 300) -> int:
    """POST the bytes with a bearer token: the shape most HTTP upload endpoints accept."""
    req = urllib.request.Request(url.replace("{filename}", quote(name, safe="")), data=data, method="POST")
    req.add_header("Content-Type", content_type)
    if token := os.environ.get("REAPR_UPLOAD_TOKEN"):
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        raise Fail(f"upload rejected with HTTP {e.code}: {e.read(500).decode(errors='replace')}", "the receiver refused it; the server owner should check the upload URL and token") from None
    except (urllib.error.URLError, OSError) as e:
        raise Fail(f"upload failed: {getattr(e, 'reason', e)}", "check the receiver is up and reachable, then try again") from None


# Destination adapters by URL scheme. Add one (e.g. "s3") without changing the tools.
UPLOADERS = {"http": http_upload, "https": http_upload}


# What kind of data a capture holds, by pcap link type, so each kind can go to its own destination.
KINDS = ("network", "wifi", "bluetooth")
LINK_KINDS = {
    **dict.fromkeys((105, 119, 127, 163, 192), "wifi"),  # 802.11, Prism, radiotap, AVS, PPI
    **dict.fromkeys((187, 201, 251, 254, 256, 272), "bluetooth"),  # HCI H4, H4 with direction, LE link layer, monitor, LE with radio header, Nordic BLE
}


def destination(kind: str) -> tuple[str, Callable[..., int]]:
    """The URL configured for this kind of data and the adapter that sends to it, or an error the agent can act on."""
    own = f"REAPR_UPLOAD_URL_{kind.upper()}"
    url = os.environ.get(own) or os.environ.get("REAPR_UPLOAD_URL")
    if not url:
        raise Fail(f"no upload destination is configured for {kind} data", f"the server owner must set {own} or REAPR_UPLOAD_URL")
    scheme = urlsplit(url).scheme
    if scheme not in UPLOADERS:
        raise Fail(f"the {kind} upload URL has scheme {scheme!r}, which is not supported", f"the server owner must use one of {sorted(UPLOADERS)}")
    return url, UPLOADERS[scheme]
