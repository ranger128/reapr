"""Send bytes to the destination the server owner configured in REAPR_UPLOAD_URL."""

import os
import urllib.error
import urllib.request
from typing import Callable
from urllib.parse import quote, urlsplit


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
        raise ValueError(f"upload rejected with HTTP {e.code}: {e.read(500).decode(errors='replace')}") from None
    except (urllib.error.URLError, OSError) as e:
        raise ValueError(f"upload failed: {getattr(e, 'reason', e)}") from None


# Destination adapters by URL scheme. Add one (e.g. "s3") without changing the tools.
UPLOADERS = {"http": http_upload, "https": http_upload}


def destination() -> tuple[str, Callable[..., int]]:
    """The configured URL and the adapter that sends to it, or an error the agent can act on."""
    url = os.environ.get("REAPR_UPLOAD_URL")
    if not url:
        raise ValueError("no upload destination is configured; the server owner must set REAPR_UPLOAD_URL")
    scheme = urlsplit(url).scheme
    if scheme not in UPLOADERS:
        raise ValueError(f"REAPR_UPLOAD_URL scheme {scheme!r} is not supported; use one of {sorted(UPLOADERS)}")
    return url, UPLOADERS[scheme]
