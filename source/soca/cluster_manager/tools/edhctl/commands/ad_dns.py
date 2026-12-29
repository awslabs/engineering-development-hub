# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import random
import socket
import struct

from utils.cast import SocaCastEngine
from utils.response import SocaResponse
from utils.validators import Validators

QTYPE_SRV = 33
QTYPE_A = 1
QTYPE_OPT = 41
QCLASS_IN = 1
RESOLV_CONF = "/etc/resolv.conf"
DNS_PORT = 53
MAX_MESSAGE = 4096
DNS_HEADER_LENGTH = 12
RECORD_HEADER_LENGTH = 10
QUESTION_TRAILER_LENGTH = 4
MAX_POINTER_JUMPS = 64
SRV_FIXED_LENGTH = 6
IPV4_LENGTH = 4
TCP_LENGTH_PREFIX = 2
UDP_ATTEMPTS = 3
FLAG_RESPONSE = 0x8000
FLAG_TRUNCATED = 0x0200
RCODE_MASK = 0x000F
RCODE_NXDOMAIN = 3


def nameservers(path: str = RESOLV_CONF) -> SocaResponse:
    """Resolver addresses from resolv.conf. Message is the list."""
    _found = []
    try:
        with open(path, "r", encoding="utf-8") as _handle:
            for _line in _handle:
                _line = _line.strip()
                if not _line.startswith("nameserver"):
                    continue
                _parts = _line.split()
                if Validators.is_list_length_greater_equal_than(value=_parts, number=2):
                    _found.append(_parts[1])
    except OSError as _err:
        return SocaResponse(success=False, message=f"{path}: {_err}")
    if not _found:
        return SocaResponse(success=False, message=f"no nameserver in {path}")
    return SocaResponse(success=True, message=_found)


def _encode_name(name: str) -> bytes:
    _out = b""
    for _label in name.rstrip(".").split("."):
        _bytes = _label.encode("idna") if _label else b""
        _out += bytes([len(_bytes)]) + _bytes
    return _out + b"\x00"


def _read_name(payload: bytes, offset: int) -> SocaResponse:
    """Decode a name, following compression pointers. Message is (name, offset)."""
    _labels = []
    _jumped = False
    _after = offset
    _seen = 0
    while True:
        if Validators.is_int_greater_or_equal(value=offset, other=len(payload)):
            return SocaResponse(success=False, message="name runs past the message")
        _length = payload[offset]
        if _length & 0xC0 == 0xC0:
            if Validators.is_int_greater_or_equal(value=offset + 1, other=len(payload)):
                return SocaResponse(
                    success=False, message="truncated compression pointer"
                )
            _pointer = ((_length & 0x3F) << 8) | payload[offset + 1]
            if not _jumped:
                _after = offset + 2
                _jumped = True
            offset = _pointer
            _seen += 1
            if Validators.is_int_greater_than(value=_seen, other=MAX_POINTER_JUMPS):
                return SocaResponse(success=False, message="compression pointer loop")
            continue
        offset += 1
        if _length == 0:
            break
        _labels.append(payload[offset : offset + _length].decode("ascii", "replace"))
        offset += _length
    if not _jumped:
        _after = offset
    return SocaResponse(success=True, message=(".".join(_labels), _after))


def _request_packet(name: str, qtype: int, ident: int) -> bytes:
    """A query carrying an EDNS0 OPT record, so the answer is not capped at 512."""
    _header = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 1)
    _opt = struct.pack(">BHHIH", 0, QTYPE_OPT, MAX_MESSAGE, 0, 0)
    return _header + _encode_name(name=name) + struct.pack(">HH", qtype, QCLASS_IN) + _opt


def _recv_exactly(sock, count: int) -> SocaResponse:
    """Read exactly count bytes. Message is the buffer."""
    _buffer = b""
    while Validators.is_int_lower_than(value=len(_buffer), other=count):
        _chunk = sock.recv(count - len(_buffer))
        if not _chunk:
            return SocaResponse(success=False, message="connection closed mid-message")
        _buffer += _chunk
    return SocaResponse(success=True, message=_buffer)


def _exchange(
    server: str, packet: bytes, timeout: float, stream: bool = False
) -> SocaResponse:
    """One request and its response. Message is the raw payload."""
    try:
        if stream:
            _sock = socket.create_connection((server, DNS_PORT), timeout=timeout)
        else:
            _family = socket.AF_INET6 if ":" in server else socket.AF_INET
            _sock = socket.socket(_family, socket.SOCK_DGRAM)
            _sock.settimeout(timeout / UDP_ATTEMPTS)
    except socket.timeout:
        return SocaResponse(success=False, message="timeout")
    except OSError as _err:
        return SocaResponse(success=False, message=str(_err))
    try:
        if stream:
            _sock.sendall(struct.pack(">H", len(packet)) + packet)
            _prefix = _recv_exactly(sock=_sock, count=TCP_LENGTH_PREFIX)
            if not _prefix.success:
                return _prefix
            _read = _recv_exactly(
                sock=_sock, count=struct.unpack(">H", _prefix.message)[0]
            )
            if not _read.success:
                return _read
            _payload = _read.message
        else:
            # Connected, so the kernel drops replies from any other source,
            # and retried within the same budget because UDP loses packets.
            _sock.connect((server, DNS_PORT))
            _payload = None
            for _attempt in range(UDP_ATTEMPTS):
                _sock.send(packet)
                try:
                    _payload = _sock.recv(MAX_MESSAGE)
                    break
                except socket.timeout:
                    continue
            if _payload is None:
                return SocaResponse(success=False, message="timeout")
    except socket.timeout:
        return SocaResponse(success=False, message="timeout")
    except (OSError, struct.error) as _err:
        return SocaResponse(success=False, message=str(_err))
    finally:
        _sock.close()
    return SocaResponse(success=True, message=_payload)


def _read_header(payload: bytes, ident: int) -> SocaResponse:
    """Header counts and the truncation bit, or the reason to stop."""
    if Validators.is_int_lower_than(value=len(payload), other=DNS_HEADER_LENGTH):
        return SocaResponse(success=False, message="short response")
    _rid, _flags, _qd, _an, _ns, _ar = struct.unpack(
        ">HHHHHH", payload[:DNS_HEADER_LENGTH]
    )
    if _rid != ident:
        return SocaResponse(success=False, message="response id mismatch")
    if _flags & FLAG_RESPONSE == 0:
        return SocaResponse(success=False, message="response bit unset")
    _rcode = _flags & RCODE_MASK
    if _rcode == RCODE_NXDOMAIN:
        return SocaResponse(success=False, message="nxdomain")
    if _rcode != 0:
        return SocaResponse(success=False, message=f"rcode {_rcode}")
    return SocaResponse(
        success=True,
        message={
            "questions": _qd,
            "answers": _an,
            "truncated": bool(_flags & FLAG_TRUNCATED),
        },
    )


def _query(server: str, name: str, qtype: int, timeout: float) -> SocaResponse:
    _ident = random.randint(0, 0xFFFF)
    try:
        _packet = _request_packet(name=name, qtype=qtype, ident=_ident)
    except (UnicodeError, ValueError) as _err:
        return SocaResponse(success=False, message=f"cannot encode {name}: {_err}")
    _result = _exchange(server=server, packet=_packet, timeout=timeout)
    if not _result.success:
        return _result
    _header = _read_header(payload=_result.message, ident=_ident)
    if not _header.success:
        return _header
    # A server sets the truncation bit when its answer does not fit the buffer.
    # An AD domain with several controllers exceeds it, so the answer arrives
    # over TCP, which has no size limit.
    if _header.message["truncated"]:
        _result = _exchange(
            server=server, packet=_packet, timeout=timeout, stream=True
        )
        if not _result.success:
            return _result
        _header = _read_header(payload=_result.message, ident=_ident)
        if not _header.success:
            return _header
        if _header.message["truncated"]:
            return SocaResponse(success=False, message="truncated over tcp")

    _payload = _result.message
    _offset = DNS_HEADER_LENGTH
    _records = []
    try:
        for _ in range(_header.message["questions"]):
            _read = _read_name(payload=_payload, offset=_offset)
            if not _read.success:
                return SocaResponse(
                    success=False, message=f"malformed response: {_read.message}"
                )
            _offset = _read.message[1] + QUESTION_TRAILER_LENGTH
        for _ in range(_header.message["answers"]):
            _read = _read_name(payload=_payload, offset=_offset)
            if not _read.success:
                return SocaResponse(
                    success=False, message=f"malformed response: {_read.message}"
                )
            _offset = _read.message[1]
            if Validators.is_int_greater_than(
                value=_offset + RECORD_HEADER_LENGTH, other=len(_payload)
            ):
                return SocaResponse(
                    success=False, message="malformed response: truncated record header"
                )
            _rtype, _rclass, _ttl, _rdlength = struct.unpack(
                ">HHIH", _payload[_offset : _offset + RECORD_HEADER_LENGTH]
            )
            _offset += RECORD_HEADER_LENGTH
            _rdata = _payload[_offset : _offset + _rdlength]
            if _rtype == qtype:
                _records.append((_rtype, _rdata, _offset))
            _offset += _rdlength
    except struct.error as _err:
        return SocaResponse(success=False, message=f"malformed response: {_err}")
    return SocaResponse(success=True, message={"records": _records, "payload": _payload})


def srv(name: str, servers: list, timeout: float = 3.0) -> SocaResponse:
    """SRV targets for name, lowest priority first. Message is the list of dicts."""
    _last = "no resolver answered"
    _empty = None
    for _server in servers:
        _result = _query(server=_server, name=name, qtype=QTYPE_SRV, timeout=timeout)
        if not _result.success:
            _last = f"{_server}: {_result.message}"
            continue
        _payload = _result.message["payload"]
        _targets = []
        for _rtype, _rdata, _rdata_offset in _result.message["records"]:
            if Validators.is_int_lower_than(
                value=len(_rdata), other=SRV_FIXED_LENGTH + 1
            ):
                continue
            _priority, _weight, _port = struct.unpack(
                ">HHH", _rdata[:SRV_FIXED_LENGTH]
            )
            _read = _read_name(
                payload=_payload, offset=_rdata_offset + SRV_FIXED_LENGTH
            )
            if not _read.success:
                continue
            _targets.append(
                {
                    "priority": _priority,
                    "weight": _weight,
                    "port": _port,
                    "target": _read.message[0],
                }
            )
        _targets.sort(key=lambda _t: (_t["priority"], -_t["weight"], _t["target"]))
        # A NODATA answer is a success with nothing in it. Another resolver may
        # hold the record, so an empty list is kept and the loop goes on.
        if not _targets:
            _empty = SocaResponse(success=True, message=_targets)
            continue
        return SocaResponse(success=True, message=_targets)
    if _empty is not None:
        return _empty
    return SocaResponse(success=False, message=_last)


def a_records(name: str, servers: list, timeout: float = 3.0) -> SocaResponse:
    """IPv4 addresses for name. Message is the list."""
    _last = "no resolver answered"
    _empty = None
    for _server in servers:
        _result = _query(server=_server, name=name, qtype=QTYPE_A, timeout=timeout)
        if not _result.success:
            _last = f"{_server}: {_result.message}"
            continue
        _addresses = [
            socket.inet_ntoa(_rdata)
            for _rtype, _rdata, _unused in _result.message["records"]
            if Validators.is_int_equal(value=len(_rdata), other=IPV4_LENGTH)
        ]
        # A NODATA answer is a success with nothing in it, so the next resolver
        # still gets asked before the caller is told there is no record.
        if not _addresses:
            _empty = SocaResponse(success=True, message=_addresses)
            continue
        return SocaResponse(success=True, message=_addresses)
    if _empty is not None:
        return _empty
    return SocaResponse(success=False, message=_last)


def _elapsed_ms(started: float) -> int:
    """Milliseconds since a monotonic start, through the cast engine."""
    import time

    _cast = SocaCastEngine(data=(time.monotonic() - started) * 1000).cast_as(
        expected_type=int
    )
    return _cast.message if _cast.success else 0


def tcp_probe(host: str, port: int, timeout: float = 3.0) -> SocaResponse:
    """Connect latency in milliseconds, or the failure state. Message is a dict."""
    import time

    _started = time.monotonic()
    try:
        _sock = socket.create_connection((host, port), timeout=timeout)
    except socket.timeout:
        return SocaResponse(success=False, message={"state": "timeout", "ms": None})
    except ConnectionRefusedError:
        return SocaResponse(success=False, message={"state": "refused", "ms": None})
    except socket.gaierror:
        return SocaResponse(success=False, message={"state": "dns-failed", "ms": None})
    except OSError as _err:
        return SocaResponse(
            success=False, message={"state": _err.__class__.__name__, "ms": None}
        )
    _sock.close()
    return SocaResponse(
        success=True,
        message={"state": "open", "ms": _elapsed_ms(started=_started)},
    )


def tls_probe(host: str, port: int, timeout: float = 5.0) -> SocaResponse:
    """Whether a TLS handshake completes. Message is a dict."""
    import ssl
    import time

    _context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _context.check_hostname = False
    _context.verify_mode = ssl.CERT_NONE
    _started = time.monotonic()
    try:
        _raw = socket.create_connection((host, port), timeout=timeout)
    except socket.timeout:
        return SocaResponse(success=False, message={"state": "timeout", "ms": None})
    except ConnectionRefusedError:
        return SocaResponse(success=False, message={"state": "refused", "ms": None})
    except OSError as _err:
        return SocaResponse(
            success=False, message={"state": _err.__class__.__name__, "ms": None}
        )
    # Past the connect, any failure is the handshake. A server with no
    # certificate resets rather than sending an alert, which arrives as
    # ConnectionResetError, not SSLError.
    try:
        with _context.wrap_socket(_raw) as _tls:
            _peer = _tls.getpeercert(binary_form=True)
    except OSError:
        return SocaResponse(success=False, message={"state": "tls-failed", "ms": None})
    finally:
        _raw.close()
    return SocaResponse(
        success=True,
        message={
            "state": "open",
            "ms": _elapsed_ms(started=_started),
            "cert_bytes": len(_peer or b""),
        },
    )


def longest_prefix_site(address: str, subnets: list) -> SocaResponse:
    """The site whose subnet most specifically contains address."""
    import ipaddress

    try:
        _ip = ipaddress.ip_address(address)
    except ValueError:
        return SocaResponse(success=False, message=f"not an ip address: {address}")
    # A subnet object can carry no siteObject, so the match is tracked apart
    # from the site name: the two are not the same question.
    _best_entry = None
    _best_length = -1
    for _entry in subnets:
        try:
            _network = ipaddress.ip_network(_entry["cidr"], strict=False)
        except ValueError:
            continue
        if _ip.version != _network.version or _ip not in _network:
            continue
        if _entry.get("site") and _network.prefixlen > _best_length:
            _best_length = _network.prefixlen
            _best_entry = _entry
    if _best_entry is None:
        return SocaResponse(success=False, message="no subnet names a site")
    return SocaResponse(success=True, message=_best_entry["site"])
