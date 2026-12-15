from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

from src.payloads import ja4 as tls

EXTRACTOR_VERSION = 2
PREVIEW_BYTES = 128
TEMPLATE_MAX_CHARS = 2048
OTHER_BYTES = 64
OTHER_TEXT_MIN = 4
OTHER_TEXT_REACH = 512
MAX_IOCS = 10
DOWNLOADER_REACH = 400
TEXT_BYTES = 8192

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"TRACE ", b"PROPFIND ")


def detect_protocol(p: bytes) -> str:
    if p.startswith(HTTP_METHODS):
        first_line = p.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
        return "rtsp" if b"RTSP/" in first_line else "http"
    if p.startswith(b"PRI * HTTP/2.0"):
        return "http2"
    if len(p) >= 3 and p[0] == 0x16 and p[1] == 0x03 and p[2] <= 0x04:
        return "tls"
    if len(p) >= 8 and p[0] == 0x00 and p[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "smb"
    if len(p) >= 6 and p[0] == 0x03 and p[1] == 0x00 and p[5] == 0xE0:
        return "rdp"
    if p.startswith(b"SSH-"):
        return "ssh"
    return "other"


IPV4_RE = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})"
                     r"(?::(\d{1,5}))?(?![\d.]*\d)")
URL_RE = re.compile(r"(?i)\b((?:https?|ftp|tftp)://[^\s'\"<>;|&`(){}\\]{1,200})")
DOWNLOADER_RE = re.compile(r"(?i)(?<![\w/.\-])(wget|curl|tftp|ftpget)(?=\s)")
USER_AGENT_LINE_RE = re.compile(r"(?im)^user-agent:[^\r\n]*")
SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "tftp": "txftp"}
_SCHEME_RE = re.compile(r"(?i)\b(h)tt(ps?)(:/|%3a)")
_FTP_RE = re.compile(r"(?i)\b(t?)ftp(:/|%3a)")
_DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}\b")


def defang_host(host: str) -> str:
    if IPV4_RE.fullmatch(host):
        head, _, last = host.rpartition(".")
        return f"{head}[.]{last}"
    return host.replace(".", "[.]")


def _split_url(url: str) -> tuple[str, str, str, str]:
    scheme, _, rest = url.partition("://")
    authority, slash, path = rest.partition("/")
    authority = authority.rpartition("@")[2]
    host, colon, port = authority.rpartition(":") if ":" in authority else (authority, "", "")
    return scheme, host, f"{colon}{port}", f"{slash}{path}"


def defang_url(url: str) -> str:
    scheme, host, port, path = _split_url(url)
    return f"{SCHEMES.get(scheme.lower(), scheme + 'x')}://{defang_host(host)}{port}{path}"


def defang_text(text: str) -> str:
    text = URL_RE.sub(lambda m: defang_url(m.group(1)), text)
    text = _SCHEME_RE.sub(lambda m: f"{m.group(1)}xx{m.group(2)}{m.group(3)}", text)
    text = _FTP_RE.sub(lambda m: f"{m.group(1)}fxp{m.group(2)}", text)
    text = IPV4_RE.sub(lambda m: defang_host(m.group(1)) + (f":{m.group(2)}" if m.group(2) else ""), text)
    return _DOMAIN_RE.sub(lambda m: m.group(0).replace(".", "[.]"), text)


def printable(text: str) -> str:
    return "".join(c if " " <= c <= "~" else "." for c in text)


def safe_preview(p: bytes, n: int = PREVIEW_BYTES) -> str:
    """At most n bytes, non-printable bytes as '.', defanged. Plain text only."""
    return defang_text(printable(p[:n].decode("latin-1")))


def is_own(host: str, own) -> bool:
    try:
        return int(ipaddress.IPv4Address(host)) in own
    except ValueError:
        return False


def _texts(p: bytes) -> list[str]:
    """The payload as text (latin-1, 1 byte = 1 char), raw and percent-decoded, with shell separators as spaces"""
    raw = p[:TEXT_BYTES]
    out = []
    for v in (raw, unquote_to_bytes(raw.replace(b"+", b" "))):
        t = v.decode("latin-1").replace("${IFS}", " ").replace("$IFS", " ")
        out.append(USER_AGENT_LINE_RE.sub("", t))
    return out if out[0] != out[1] else out[:1]


def iocs(p: bytes, own) -> list[str]:
    """Defanged URLs / IP[:port] a downloader command (wget, curl, tftp, ftpget) points to"""
    found: list[str] = []
    for text in _texts(p):
        for m in DOWNLOADER_RE.finditer(text):
            window = text[m.end() : m.end() + DOWNLOADER_REACH]
            near = []
            for u in URL_RE.finditer(window):
                if not is_own(_split_url(u.group(1))[1], own):
                    near.append(printable(defang_url(u.group(1))))
            if not near:
                for ip in IPV4_RE.finditer(window):
                    if not is_own(ip.group(1), own) and ip.group(1) != "0.0.0.0":
                        near.append(defang_host(ip.group(1)) + (f":{ip.group(2)}" if ip.group(2) else ""))
            for f in near:
                if f not in found:
                    found.append(f)
    return found[:MAX_IOCS]


_DOWNLOADER_ARGS_RE = re.compile(r"(?i)(?<![\w/.\-])(?:wget|curl|tftp|ftpget)(?=\s)[^;|&\n]*")
_HOST_ARG_RE = re.compile(r"(?i)(?<=\s)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}(?=[\s:/]|$)")
_HEX_ESCAPES_RE = re.compile(r"(?i)(?:\\x[0-9a-f]{2}){4,}")
_HEX_RE = re.compile(r"(?i)\b(?:0x)?[0-9a-f]{8,}\b")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_NUM_RE = re.compile(r"\d{3,}")
_WORD_RE = re.compile(r"\b[A-Za-z0-9]{12,}\b")
_UUID_RE = re.compile(r"(?i)(?<![0-9a-f-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f-])")
_PORT_AFTER_ADDRESS_RE = re.compile(r"(<SELF>|<IP>)_\d+")
MARKER_RE = re.compile(r"<[A-Z0-9]+(?::\d+)?>")
_VOWELS = set("aeiouyAEIOUY")


def _address(host: str, own) -> str:
    if is_own(host, own):
        return "<SELF>"
    return "<IP>" if IPV4_RE.fullmatch(host) else "<HOST>"


def _url(m: re.Match, own) -> str:
    scheme, host, port, path = _split_url(m.group(1))
    return f"{SCHEMES.get(scheme.lower(), scheme + 'x')}://{_address(host, own)}{port}{path}"


def _b64(m: re.Match) -> str:
    s = m.group(0)
    mixed = any(c.isupper() for c in s) and any(c.islower() for c in s) and any(c.isdigit() for c in s)
    long_enough = len(s) >= 32 if "/" in s else True
    return "<B64>" if mixed and long_enough else s


def _random_word(m: re.Match) -> str:
    w = m.group(0)
    letters = [c for c in w if c.isalpha()]
    if letters and len(letters) < len(w):
        return "<RND>"
    if letters and sum(c in _VOWELS for c in letters) / len(letters) < 0.25:
        return "<RND>"
    return w


def mask(text: str, own) -> str:
    """The variable parts as markers: our addresses <SELF>, hosts <HOST>, IPs <IP>, UUIDs <UUID>, hex <HEX>,
    base64 <B64>, numbers <NUM>, random-looking words <RND>"""
    text = text.replace("${IFS}", " ").replace("$IFS", " ")
    text = URL_RE.sub(lambda m: _url(m, own), text)
    text = _DOWNLOADER_ARGS_RE.sub(lambda m: _HOST_ARG_RE.sub("<HOST>", m.group(0)), text)
    text = IPV4_RE.sub(lambda m: _address(m.group(1), own) + (f":{m.group(2)}" if m.group(2) else ""), text)
    text = _PORT_AFTER_ADDRESS_RE.sub(r"\1_<NUM>", text)
    text = _UUID_RE.sub("<UUID>", text)
    text = _HEX_ESCAPES_RE.sub("<HEX>", text)
    text = _HEX_RE.sub("<HEX>", text)
    text = _B64_RE.sub(_b64, text)
    text = _NUM_RE.sub("<NUM>", text)
    text = _WORD_RE.sub(_random_word, text)
    return defang_text(printable(text))


def _decoded(raw: bytes) -> str:
    """Percent-decoded ('+' as a space)"""
    return unquote_to_bytes(raw.replace(b"+", b" ")).decode("latin-1")


def length_band(n: int) -> str:
    for low, high in ((1, 15), (16, 63), (64, 255), (256, 1023)):
        if n <= high:
            return f"{low}-{high}"
    return "1024+"


def _split_head(p: bytes) -> tuple[bytes, bytes, bool]:
    for sep in (b"\r\n\r\n", b"\n\n"):
        head, found, body = p.partition(sep)
        if found:
            return head, body, True
    return p, b"", False


def _http(p: bytes, own) -> str:
    head, body, _ = _split_head(p)
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    parts = lines[0].split(b" ")
    method = parts[0].decode("latin-1")
    target = mask(_decoded(parts[1]), own) if len(parts) > 1 else ""
    names = []
    agent = None
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if not colon:
            continue
        names.append(printable(name.decode("latin-1").strip()))
        if name.strip().lower() == b"user-agent" and agent is None:
            agent = mask(value.strip().decode("latin-1"), own)
    out = [f"{printable(method)} {target}", "headers: " + ",".join(names)]
    if agent is not None:
        out.append(f"ua: {agent}")
    if body:
        out.append(f"body: {mask(_decoded(body), own)}")
    return "\n".join(out)


def _ssh(p: bytes, own) -> str:
    banner = p.split(b"\n", 1)[0].rstrip(b"\r")[:255]
    return f"banner: {mask(banner.decode('latin-1'), own)}"


RDP_PROTOCOLS = ((1, "SSL"), (2, "HYBRID"), (4, "RDSTLS"), (8, "HYBRID_EX"), (16, "RDSAAD"))


def _rdp(p: bytes) -> str:
    tpkt_len = int.from_bytes(p[2:4], "big")
    data = p[11:tpkt_len]
    cookie = "none"
    if data.startswith(b"Cookie: mstshash="):
        cookie = "<NAME>"
    elif data.startswith(b"Cookie: msts="):
        cookie = "routing_token"
    if cookie != "none":
        end = data.find(b"\r\n")
        data = data[end + 2 :] if end >= 0 else b""
    neg = "none"
    if len(data) >= 8 and data[0] == 0x01:
        requested = int.from_bytes(data[4:8], "little")
        neg = ",".join(name for bit, name in RDP_PROTOCOLS if requested & bit) or "RDP"
        if requested & ~0x1F:
            neg += f",other=0x{requested & ~0x1F:x}"
    return f"x224 connection request\ncookie: {cookie}\nneg: {neg}"


def _smb(p: bytes) -> str:
    if p[4:8] == b"\xffSMB":
        command = p[8] if len(p) > 8 else -1
        if command != 0x72:
            return f"smb1 command 0x{command & 0xFF:02x}"
        words = p[36] if len(p) > 36 else 0
        start = 37 + 2 * words + 2
        dialects = [printable(d[1:].decode("latin-1")) for d in p[start:].split(b"\x00") if d.startswith(b"\x02")]
        return "smb1 negotiate\ndialects: " + ",".join(dialects)
    command = int.from_bytes(p[16:18], "little") if len(p) >= 18 else -1
    if command != 0:
        return f"smb2 command {command}"
    count = int.from_bytes(p[70:72], "little") if len(p) >= 72 else 0
    dialects = [p[i : i + 2] for i in range(104, min(104 + 2 * count, len(p) - 1), 2)]
    return "smb2 negotiate\ndialects: " + ",".join(f"{int.from_bytes(d, 'little'):04x}" for d in dialects)


MONGODB_OPCODES = {1, 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2012, 2013}


def _be(b: bytes) -> int:
    return int.from_bytes(b, "big")


def random_fields(p: bytes, own) -> list[tuple[int, int, str]]:
    """(start, end, marker) of the fields that change with every message, at their places in the protocol's format."""
    n = len(p)
    # ONC RPC over TCP (RFC 5531 ch. 9, 11; XDR integers are 4 bytes, most significant first): record mark, xid, msg_type CALL = 0, rpcvers = 2
    if n >= 16 and p[0] & 0x80 and _be(p[8:12]) == 0 and _be(p[12:16]) == 2:
        return [(4, 8, "<RND:4>")]
    # Bitcoin (wiki, Protocol documentation): magic, command 4-15, length 16-19, checksum 20-23, payload from 24
    if n >= 24 and p[:4] == b"\xf9\xbe\xb4\xd9":
        fields = [(20, 24, "<RND:4>")]
        command = p[4:16].rstrip(b"\x00")
        length = int.from_bytes(p[16:20], "little")
        if command == b"version" and n >= 44:
            fields.append((36, 44, "<RND:8>"))
        elif command in (b"ping", b"pong") and length >= 8 and n >= 32:
            fields.append((24, 32, "<RND:8>"))                  # nonce
        return fields
    # MongoDB (wire protocol, little-endian MsgHeader): messageLength, requestID 4-7, responseTo, opCode 12-15
    if n >= 16 and int.from_bytes(p[0:4], "little") >= 16 and int.from_bytes(p[12:16], "little") in MONGODB_OPCODES:
        return [(4, 8, "<RND:4>")]
    # SOCKS4 (openssh.org socks4.protocol): VN 4, CD 1 or 2, DSTPORT 2-3, DSTIP 4-7, USERID ending with a zero byte
    # SOCKS4a: DSTIP 0.0.0.x (x != 0) is not an address
    if n >= 9 and p[0] == 4 and p[1] in (1, 2) and b"\x00" in p[8:]:
        if p[4:7] == b"\x00\x00\x00" and p[7] != 0:
            return []
        return [(4, 8, "<SELF>" if is_own(str(ipaddress.IPv4Address(p[4:8])), own) else "<IP>")]
    # SSL 2.0 CLIENT-HELLO (draft02 ch. 1.1, 2.5): 2-byte header with the top bit, type 1, version,
    # lengths of cipher specs (multiple of 3), session id (0 or 16), challenge (16-32)
    if n >= 11 and p[0] & 0x80 and p[2] == 1:
        specs, session, challenge = _be(p[5:7]), _be(p[7:9]), _be(p[9:11])
        if specs > 0 and specs % 3 == 0 and session in (0, 16) and 16 <= challenge <= 32:
            start = 11 + specs
            fields = [(start, start + session, f"<RND:{session}>")] if session else []
            return fields + [(start + session, start + session + challenge, f"<RND:{challenge}>")]
    return []


def cut_masked(text: str, limit: int) -> str:
    """At most `limit` characters, never a part of a marker"""
    if len(text) <= limit:
        return text
    for m in MARKER_RE.finditer(text):
        if m.start() < limit < m.end():
            return text[: m.start()]
    return text[:limit]


def _text_end(p: bytes, pos: int, stop: int) -> int:
    end = pos
    while end < stop and 0x20 <= p[end] < 0x7F:
        end += 1
    return end


def _other(p: bytes, own) -> str:
    """The first 64 bytes: printable text masked, random fields of known formats as markers, the rest as hex"""
    fields = sorted(f for f in random_fields(p, own) if f[0] < OTHER_BYTES)
    tokens: list[str] = []
    hex_run = bytearray()

    def flush():
        if hex_run:
            tokens.append(hex_run.hex())
            hex_run.clear()

    pos = 0
    limit = min(len(p), OTHER_BYTES)
    while pos < limit:
        field = next((f for f in fields if f[0] == pos), None)
        if field:
            flush()
            tokens.append(field[2])
            pos = field[1]
            continue
        next_field = min([f[0] for f in fields if f[0] > pos], default=len(p))
        end = _text_end(p, pos, min(next_field, pos + OTHER_TEXT_REACH, len(p)))
        if end - pos >= OTHER_TEXT_MIN:
            flush()
            masked = cut_masked(mask(p[pos:end].decode("latin-1"), own), OTHER_BYTES - pos)
            tokens.append(f'"{masked}"')
            pos = end
            continue
        hex_run.append(p[pos])
        pos += 1
    flush()
    return f"len: {length_band(len(p))}\ndata: {' '.join(tokens)}"


@dataclass
class Features:
    protocol: str
    template: str
    template_id: str
    iocs: list[str]
    ja4: str
    sni: str
    preview: str


def template_id(protocol: str, template: str) -> str:
    return hashlib.sha256(f"{protocol}\n{template}".encode("ascii")).hexdigest()[:16]


def extract(p: bytes, own) -> Features:
    protocol = detect_protocol(p)
    fingerprint = sni = ""
    if protocol in ("http", "rtsp"):
        template = _http(p, own)
    elif protocol == "tls":
        try:
            hello = tls.parse_client_hello(p)
            fingerprint, sni = tls.ja4(hello), tls.sni_kind(hello)
            template = f"ja4: {fingerprint}\nsni: {sni}"
        except tls.Partial:
            template = "tls_partial"
        except tls.NotClientHello:
            template = "tls_unknown\n" + _other(p, own)
    elif protocol == "ssh":
        template = _ssh(p, own)
    elif protocol == "rdp":
        template = _rdp(p)
    elif protocol == "smb":
        template = _smb(p)
    elif protocol == "http2":
        template = f"preface\nlen: {length_band(len(p))}"
    else:
        template = _other(p, own)
    template = _clean(template)
    return Features(protocol, template, template_id(protocol, template), iocs(p, own), fingerprint, sni, safe_preview(p))


def _clean(template: str) -> str:
    return "\n".join(printable(line) for line in template.split("\n"))[:TEMPLATE_MAX_CHARS]


_CONTENT_LENGTH_RE = re.compile(rb"(?im)^content-length:[ \t]*(\d{1,9})[ \t]*$")


def declared_length(p: bytes) -> int | None:
    if detect_protocol(p) == "tls":
        return tls.declared_length(p)
    if detect_protocol(p) in ("http", "rtsp"):
        head, _, complete = _split_head(p)
        m = _CONTENT_LENGTH_RE.search(head)
        if complete and m:
            sep = 4 if p[len(head) : len(head) + 4] == b"\r\n\r\n" else 2
            return len(head) + sep + int(m.group(1))
    return None
