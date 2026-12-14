"""JA4 (TLS client fingerprint) of a ClientHello sent over TCP, from the bytes of a joined message."""
from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass

VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
            0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}
EXT_SNI = 0x0000
EXT_ALPN = 0x0010
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_SUPPORTED_VERSIONS = 0x002B
HANDSHAKE = 0x16
CLIENT_HELLO = 0x01
EMPTY_HASH = "000000000000"


class Partial(Exception):
    """The ClientHello goes on past the end of the message"""


class NotClientHello(Exception):
    """The bytes are not a TLS ClientHello that can be read"""


@dataclass
class ClientHello:
    version: int
    ciphers: list[int]
    extensions: list[int]
    supported_versions: list[int]
    signature_algorithms: list[int]
    alpn: bytes | None          # the first ALPN value
    sni: str | None             # the first host_name (None without the extension)


def is_grease(value: int) -> bool:
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def _is_tls(data: bytes) -> bool:
    return len(data) >= 5 and data[0] == HANDSHAKE and data[1] == 0x03


def _handshake_done(hs: bytes) -> bool:
    return len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big")


def declared_length(data: bytes) -> int | None:
    """How many bytes the TLS records at the start say the first handshake message needs (up to the end of the record
    that completes it); None if the data does not start with a TLS handshake record"""
    if not _is_tls(data):
        return None
    pos = 0
    hs = b""
    while True:
        if pos + 5 > len(data):
            return pos + 5                  # the next record header is missing
        if data[pos] != HANDSHAKE:
            return pos                      # the rest is something else
        end = pos + 5 + int.from_bytes(data[pos + 3 : pos + 5], "big")
        hs += data[pos + 5 : end]
        if _handshake_done(hs) or end > len(data):
            return end
        pos = end


def handshake_bytes(data: bytes) -> bytes:
    """The first handshake message, joined from the TLS records it is split into"""
    if not _is_tls(data):
        raise NotClientHello("not a TLS handshake record")
    pos = 0
    hs = b""
    while not _handshake_done(hs):
        if pos + 5 > len(data):
            raise Partial("the ClientHello goes on past the end of the message")
        if data[pos] != HANDSHAKE:
            raise NotClientHello("the handshake message goes on in a record of another type")
        end = pos + 5 + int.from_bytes(data[pos + 3 : pos + 5], "big")
        hs += data[pos + 5 : end]
        pos = end
    return hs[: 4 + int.from_bytes(hs[1:4], "big")]


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise NotClientHello("a length points past the end of the ClientHello")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def vector(self, length_bytes: int) -> bytes:
        return self.take(int.from_bytes(self.take(length_bytes), "big"))

    def left(self) -> int:
        return len(self.data) - self.pos


def _u16_list(data: bytes) -> list[int]:
    if len(data) % 2:
        raise NotClientHello("a list of 16-bit values has an odd length")
    return [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2)]


def parse_client_hello(data: bytes) -> ClientHello:
    """Raises Partial when the message ends before the ClientHello does, NotClientHello for anything else"""
    hs = _Reader(handshake_bytes(data))
    if hs.u8() != CLIENT_HELLO:
        raise NotClientHello("the handshake message is not a ClientHello")
    body = _Reader(hs.take(hs.u24()))
    version = body.u16()
    body.take(32)                                   # random
    body.vector(1)                                  # session id
    ciphers = _u16_list(body.vector(2))
    body.vector(1)                                  # compression methods
    hello = ClientHello(version, ciphers, [], [], [], None, None)
    if body.left() == 0:
        return hello                                # no extensions at all
    extensions = _Reader(body.vector(2))
    while extensions.left():
        ext_type = extensions.u16()
        ext = _Reader(extensions.vector(2))
        hello.extensions.append(ext_type)
        if ext_type == EXT_SUPPORTED_VERSIONS:
            hello.supported_versions = _u16_list(ext.vector(1))
        elif ext_type == EXT_SIGNATURE_ALGORITHMS:
            hello.signature_algorithms = _u16_list(ext.vector(2))
        elif ext_type == EXT_ALPN and ext.left():
            protocols = _Reader(ext.vector(2))
            hello.alpn = protocols.vector(1) if protocols.left() else b""
        elif ext_type == EXT_SNI:
            hello.sni = ""
            if ext.left():
                names = _Reader(ext.vector(2))
                while names.left():
                    name_type = names.u8()
                    name = names.vector(2)
                    if name_type == 0:
                        hello.sni = name.decode("latin-1")
                        break
    return hello


def _alnum(b: int) -> bool:
    return 0x30 <= b <= 0x39 or 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A


def _alpn_chars(alpn: bytes | None) -> str:
    if not alpn:
        return "00"
    first, last = alpn[0], alpn[-1]
    if _alnum(first) and _alnum(last):
        return chr(first) + chr(last)
    return f"{first:02x}"[0] + f"{last:02x}"[1]


def _hash12(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


def ja4(hello: ClientHello) -> str:
    supported = [v for v in hello.supported_versions if not is_grease(v)]
    version = max(supported) if supported else hello.version
    ciphers = [c for c in hello.ciphers if not is_grease(c)]
    extensions = [e for e in hello.extensions if not is_grease(e)]
    signatures = [s for s in hello.signature_algorithms if not is_grease(s)]

    a = (
        f"t{VERSIONS.get(version, '00')}{'d' if EXT_SNI in extensions else 'i'}"
        f"{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{_alpn_chars(hello.alpn)}"
    )
    b = _hash12(",".join(sorted(f"{c:04x}" for c in ciphers))) if ciphers else EMPTY_HASH
    hashed = sorted(f"{e:04x}" for e in extensions if e not in (EXT_SNI, EXT_ALPN))
    if hashed:
        text = ",".join(hashed)
        if signatures:
            text += "_" + ",".join(f"{s:04x}" for s in signatures)
        c = _hash12(text)
    else:
        c = EMPTY_HASH
    return f"{a}_{b}_{c}"


def sni_kind(hello: ClientHello) -> str:
    """none / ip / domain: what the client put into SNI"""
    if not hello.sni:
        return "none"
    try:
        ipaddress.ip_address(hello.sni)
        return "ip"
    except ValueError:
        return "domain"
