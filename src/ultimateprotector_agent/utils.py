from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Mapping, Optional


def parse_cookie_header(cookie: str) -> Dict[str, str]:
    raw = cookie or ""
    out: Dict[str, str] = {}
    for part in raw.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k:
            out[k] = v
    return out


def normalize_ip(ip: str) -> str:
    if not ip:
        return ""
    s = str(ip).strip()
    if s.startswith("::ffff:"):
        s = s[len("::ffff:") :]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(s))
    except Exception:
        return ""


def detect_country(headers: Mapping[str, str]) -> str:
    cf = headers.get("cf-ipcountry")
    if cf:
        return str(cf).upper()[:2]
    keys = [
        "x-country-code",
        "x-azure-geo-country-pc",
        "x-appengine-country",
        "geoip-country-code",
        "x-geo-country",
        "ci-geoip-country-code",
    ]
    for k in keys:
        v = headers.get(k)
        if v:
            return str(v).upper()[:2]
    return "XX"


def is_static_request(uri: str) -> bool:
    p = (uri or "").split("?", 1)[0]
    if "." not in p:
        return False
    ext = p.rsplit(".", 1)[-1].lower()
    if not ext:
        return False
    static_exts = {
        "css",
        "js",
        "map",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "svg",
        "ico",
        "woff",
        "woff2",
        "ttf",
        "eot",
        "otf",
        "mp3",
        "mp4",
        "webm",
        "wav",
        "ogg",
        "pdf",
        "zip",
        "gz",
        "rar",
    }
    return ext in static_exts


def is_sensitive_request(method: str, uri: str) -> bool:
    m = (method or "").upper()
    if m == "POST":
        return True
    path = (uri or "").split("?", 1)[0].lower()
    markers = ["/wp-login", "/wp-admin", "/xmlrpc", "/login", "/admin", "/checkout"]
    return any(x in path for x in markers)


def should_protect_request(*, path: str, only_paths: Optional[List[str]], except_paths: Optional[List[str]], only_regex: Optional[str]) -> bool:
    p = path or "/"

    def match_list(patterns: List[str]) -> bool:
        for pat in patterns:
            s = str(pat or "")
            if not s:
                continue
            if s.endswith("*"):
                prefix = s[:-1].rstrip("/")
                if prefix and p.startswith(prefix):
                    return True
            elif p == s:
                return True
        return False

    if except_paths and match_list(except_paths):
        return False
    if only_paths and only_paths:
        return match_list(only_paths)
    if only_regex:
        try:
            return re.search(only_regex, p) is not None
        except Exception:
            return True
    return True


def reads_as_address(text: object) -> bool:
    """Whether text may be read as an address literal at all.

    A zone index (``fe80::1%eth0``) names an interface on one host. It cannot
    mean in a policy list compiled centrally and enforced everywhere what its
    author expected, and this library reads one on both sides of a range without
    complaint, so the refusal has to be stated here. Dropping the zone instead
    would widen the entry from one address on one link to that address on every
    link the agent can see, which is the opposite of what was written down.

    Nothing here trims, for the same reason nothing here repairs: an address is
    read exactly as written on both sides of a range, and whatever a stray space
    in a forwarded header needs belongs where the address is resolved.
    """
    return isinstance(text, str) and "%" not in text


def cidr_match(ip: str, cidr: str) -> bool:
    # A range carries a prefix. Without one this library reads a bare address as
    # a full-width network, so ``203.0.113.42`` in a range list blocked that
    # address here and held nothing in every other runtime on the fleet.
    if not reads_as_address(ip) or not reads_as_address(cidr) or "/" not in cidr:
        return False

    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return False


# Blocked ranges, prepared once instead of walked on every request.
#
# Containment cannot be answered by one hash probe the way equality can, but
# every range sharing an address family and a prefix length covers the same
# number of addresses, so shifting the subject down by its host bits and probing
# for the result answers that whole group at once. What is left is one probe per
# distinct prefix length, which is bounded by the width of an address and does
# not grow with the number of ranges.
#
# Parsing is the larger saving. The comparison this replaces built an
# ip_network object for every entry on every request.
#
# An entry that will not parse is dropped here rather than per request. It could
# not match before either: the comparison it fed raised, and that was answered
# as a non-match.

CidrIndex = Dict[int, Dict[int, set]]


def build_cidr_index(cidrs: object) -> CidrIndex:
    index: CidrIndex = {4: {}, 6: {}}

    if not isinstance(cidrs, list):
        return index

    for entry in cidrs:
        if not reads_as_address(entry) or not entry or "/" not in entry:
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except Exception:
            continue

        host_bits = network.max_prefixlen - network.prefixlen
        index[network.version].setdefault(host_bits, set()).add(
            int(network.network_address) >> host_bits
        )

    return index


def cidr_index_match(index: Optional[CidrIndex], ip: str) -> bool:
    if not index or not reads_as_address(ip):
        return False

    try:
        address = ipaddress.ip_address(ip)
    except Exception:
        return False

    groups = index.get(address.version)
    if not groups:
        return False

    value = int(address)

    return any(value >> host_bits in bases for host_bits, bases in groups.items())


def compile_php_like_regex(raw: str) -> Optional[re.Pattern]:
    s = str(raw or "")
    if not s:
        return None

    delim = s[0]
    if delim.isalnum() or delim == "\\":
        try:
            return re.compile(s)
        except Exception:
            return None

    last = _find_last_unescaped(s, delim)
    if last <= 0:
        try:
            return re.compile(s)
        except Exception:
            return None

    pattern = s[1:last]
    flags_raw = s[last + 1 :]
    flags = 0
    if "i" in flags_raw:
        flags |= re.IGNORECASE
    if "m" in flags_raw:
        flags |= re.MULTILINE
    if "s" in flags_raw:
        flags |= re.DOTALL

    try:
        return re.compile(pattern, flags)
    except Exception:
        return None


def _find_last_unescaped(s: str, ch: str) -> int:
    for i in range(len(s) - 1, 0, -1):
        if s[i] != ch:
            continue
        # count preceding backslashes
        bs = 0
        j = i - 1
        while j >= 0 and s[j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 0:
            return i
    return -1
