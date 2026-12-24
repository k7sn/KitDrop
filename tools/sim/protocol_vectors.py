#!/usr/bin/env python3
'''Canonical KitDrop wire protocol codecs, vector builders, and verification tests.'''

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import hashlib
import json
import struct
import sys
import unicodedata
import unittest

PROTOCOL_VERSION = 1
DISCOVERY_UDP_PORT = 53318
TRANSFER_TCP_PORT = 53319
DISCOVERY_IPV4_MULTICAST = "239.255.77.77"
DISCOVERY_IPV6_MULTICAST = "ff02::4b44"
MDNS_SERVICE_TYPE = "_kitdrop._tcp.local."
TLS_ALPN = "kitdrop/1"

MAX_CHUNK_SIZE = 2 * 1024 * 1024
MAX_FRAME_PAYLOAD = MAX_CHUNK_SIZE + 64 * 1024
IN_FLIGHT_CHUNK_WINDOW = 4
FRAME_HEADER_SIZE = 12
MAX_DISPLAY_NAME_BYTES = 64

DISCOVERY_MAGIC = b"KDD1"
FRAME_MAGIC = b"KD"
EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

WINDOWS_RESERVED_STEMS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
WINDOWS_ILLEGAL_CHARS = frozenset('<>:"/\\|?*')


class DiscoveryMessageType(IntEnum):
    ANNOUNCE = 0x01
    PROBE = 0x02
    GOODBYE = 0x03


class PeerPlatform(IntEnum):
    ANDROID = 0x01
    WINDOWS = 0x02


class FrameType(IntEnum):
    HELLO = 0x01
    HELLO_ACK = 0x02
    PAIR_REQUEST = 0x03
    PAIR_RESPONSE = 0x04
    OFFER = 0x10
    ACCEPT = 0x11
    DECLINE = 0x12
    CHUNK_DATA = 0x20
    CHUNK_ACK = 0x21
    FILE_COMPLETE = 0x22
    FILE_VERIFIED = 0x23
    TRANSFER_COMPLETE = 0x30
    CANCEL = 0x31
    PING = 0x32
    PONG = 0x33
    ERROR = 0x7F


@dataclass(frozen=True)
class DiscoveryPacket:
    message_type: DiscoveryMessageType
    flags: int
    transfer_port: int
    device_id: bytes
    spki_sha256: bytes
    platform: PeerPlatform
    display_name: str


@dataclass(frozen=True)
class FrameHeader:
    frame_type: FrameType
    flags: int
    payload_length: int


def encode_discovery_packet(packet: DiscoveryPacket) -> bytes:
    if not (0 <= packet.flags <= 0xFF):
        raise ValueError("Discovery flags must fit in uint8.")
    if not (1 <= packet.transfer_port <= 65535):
        raise ValueError("Discovery transfer_port must be in 1..65535.")
    if len(packet.device_id) != 16:
        raise ValueError("device_id must be exactly 16 bytes.")
    if len(packet.spki_sha256) != 32:
        raise ValueError("spki_sha256 must be exactly 32 bytes.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in packet.display_name):
        raise ValueError("display_name must not contain control characters.")

    name_bytes = packet.display_name.encode("utf-8")
    if len(name_bytes) > MAX_DISPLAY_NAME_BYTES:
        raise ValueError("display_name exceeds 64 UTF-8 bytes.")

    header = struct.pack(
        "!4sBBH16s32sBB",
        DISCOVERY_MAGIC,
        int(packet.message_type),
        packet.flags,
        packet.transfer_port,
        packet.device_id,
        packet.spki_sha256,
        int(packet.platform),
        len(name_bytes),
    )
    return header + name_bytes


def decode_discovery_packet(raw: bytes) -> DiscoveryPacket:
    if len(raw) < 58:
        raise ValueError("Discovery packet is shorter than 58 bytes.")

    magic, msg_code, flags, port, device_id, spki_sha256, platform_code, name_len = struct.unpack(
        "!4sBBH16s32sBB",
        raw[:58],
    )
    if magic != DISCOVERY_MAGIC:
        raise ValueError("Invalid discovery magic.")
    if not (1 <= port <= 65535):
        raise ValueError("Invalid transfer port in discovery packet.")
    if name_len > MAX_DISPLAY_NAME_BYTES:
        raise ValueError("Display name length exceeds 64 bytes.")
    if len(raw) != 58 + name_len:
        raise ValueError("Discovery packet byte length mismatch.")

    display_name = raw[58:].decode("utf-8", errors="strict")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in display_name):
        raise ValueError("Display name contains control characters.")

    return DiscoveryPacket(
        message_type=DiscoveryMessageType(msg_code),
        flags=flags,
        transfer_port=port,
        device_id=device_id,
        spki_sha256=spki_sha256,
        platform=PeerPlatform(platform_code),
        display_name=display_name,
    )


def encode_frame_header(header: FrameHeader) -> bytes:
    if not (0 <= header.flags <= 0xFF):
        raise ValueError("Frame flags must fit in uint8.")
    if not (0 <= header.payload_length <= MAX_FRAME_PAYLOAD):
        raise ValueError("Frame payload_length exceeds MAX_FRAME_PAYLOAD.")

    return struct.pack(
        "!2sBBB3sI",
        FRAME_MAGIC,
        PROTOCOL_VERSION,
        int(header.frame_type),
        header.flags,
        b"\x00\x00\x00",
        header.payload_length,
    )


def decode_frame_header(raw: bytes) -> FrameHeader:
    if len(raw) != FRAME_HEADER_SIZE:
        raise ValueError("Frame header must be exactly 12 bytes.")

    magic, version, frame_code, flags, _reserved, payload_length = struct.unpack("!2sBBB3sI", raw)
    if magic != FRAME_MAGIC:
        raise ValueError("Invalid frame magic.")
    if version != PROTOCOL_VERSION:
        raise ValueError("Unsupported protocol version.")
    if payload_length > MAX_FRAME_PAYLOAD:
        raise ValueError("Frame payload exceeds MAX_FRAME_PAYLOAD.")

    return FrameHeader(
        frame_type=FrameType(frame_code),
        flags=flags,
        payload_length=payload_length,
    )


def derive_6digit_sas(
    fp_client: bytes,
    fp_server: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
) -> str:
    for label, value in (
        ("fp_client", fp_client),
        ("fp_server", fp_server),
        ("client_nonce", client_nonce),
        ("server_nonce", server_nonce),
    ):
        if len(value) != 32:
            raise ValueError(f"{label} must be exactly 32 bytes.")

    sas_input = b"KitDrop-SAS-v1" + fp_client + fp_server + client_nonce + server_nonce
    digest = hashlib.sha256(sas_input).digest()
    val = int.from_bytes(digest[:8], "big")
    return f"{val % 1_000_000:06d}"


def validate_relative_path(raw_path: str) -> str:
    if not raw_path:
        raise ValueError("Relative path must not be empty.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
        raise ValueError("Relative path contains control characters.")
    normalized = unicodedata.normalize("NFC", raw_path)
    if len(normalized.encode("utf-8")) > 1024:
        raise ValueError("Relative path exceeds 1024 UTF-8 bytes.")
    if "\\" in normalized or ":" in normalized or normalized.startswith("/"):
        raise ValueError("Relative path contains disallowed separators or drive prefix.")

    segments = normalized.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."}:
            raise ValueError("Relative path contains invalid segment.")
        if seg.endswith(".") or seg.endswith(" "):
            raise ValueError("Path segment must not end with dot or space.")
        if any(ch in WINDOWS_ILLEGAL_CHARS for ch in seg):
            raise ValueError("Path segment contains illegal filename characters.")
        stem = seg.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_STEMS:
            raise ValueError("Path segment uses reserved Windows device name.")

    lower_norm = normalized.lower()
    if lower_norm.endswith(".part") or lower_norm.endswith(".kdmeta"):
        raise ValueError("Relative path must not target staging or metadata suffixes.")

    return "/".join(segments)


def build_canonical_vectors() -> dict[str, object]:
    fp_client = bytes(range(0x10, 0x30))
    fp_server = bytes(range(0x40, 0x60))
    client_nonce = bytes(range(0x70, 0x90))
    server_nonce = bytes(range(0xA0, 0xC0))
    device_id = bytes.fromhex("00112233445566778899aabbccddeeff")

    discovery = DiscoveryPacket(
        message_type=DiscoveryMessageType.ANNOUNCE,
        flags=0x03,
        transfer_port=TRANSFER_TCP_PORT,
        device_id=device_id,
        spki_sha256=fp_client,
        platform=PeerPlatform.ANDROID,
        display_name="Pixel-8",
    )
    frame = FrameHeader(
        frame_type=FrameType.CHUNK_DATA,
        flags=0x01,
        payload_length=MAX_CHUNK_SIZE + 64,
    )
    return {
        "protocol_version": PROTOCOL_VERSION,
        "discovery_udp_port": DISCOVERY_UDP_PORT,
        "transfer_tcp_port": TRANSFER_TCP_PORT,
        "max_chunk_size": MAX_CHUNK_SIZE,
        "max_frame_payload": MAX_FRAME_PAYLOAD,
        "empty_sha256": EMPTY_SHA256_HEX,
        "discovery_packet_hex": encode_discovery_packet(discovery).hex(),
        "frame_header_hex": encode_frame_header(frame).hex(),
        "sas_code": derive_6digit_sas(fp_client, fp_server, client_nonce, server_nonce),
    }


class TestProtocolVectors(unittest.TestCase):
    def test_constants_and_empty_sha256(self) -> None:
        self.assertEqual(PROTOCOL_VERSION, 1)
        self.assertEqual(DISCOVERY_UDP_PORT, 53318)
        self.assertEqual(TRANSFER_TCP_PORT, 53319)
        self.assertEqual(MAX_CHUNK_SIZE, 2_097_152)
        self.assertEqual(MAX_FRAME_PAYLOAD, 2_162_688)
        self.assertEqual(hashlib.sha256(b"").hexdigest(), EMPTY_SHA256_HEX)

    def test_discovery_packet_round_trip_and_validation(self) -> None:
        pkt = DiscoveryPacket(
            message_type=DiscoveryMessageType.ANNOUNCE,
            flags=0x03,
            transfer_port=TRANSFER_TCP_PORT,
            device_id=bytes.fromhex("00112233445566778899aabbccddeeff"),
            spki_sha256=bytes(range(32)),
            platform=PeerPlatform.WINDOWS,
            display_name="Workstation-01",
        )
        encoded = encode_discovery_packet(pkt)
        self.assertEqual(encoded[:4], b"KDD1")
        decoded = decode_discovery_packet(encoded)
        self.assertEqual(decoded, pkt)

        with self.assertRaises(ValueError):
            decode_discovery_packet(b"BAD!" + encoded[4:])
        with self.assertRaises(ValueError):
            decode_discovery_packet(encoded[:-1])

    def test_frame_header_round_trip_and_bounds(self) -> None:
        hdr = FrameHeader(frame_type=FrameType.CHUNK_DATA, flags=0x01, payload_length=MAX_CHUNK_SIZE)
        raw = encode_frame_header(hdr)
        self.assertEqual(len(raw), 12)
        self.assertEqual(raw[:3], b"KD\x01")
        self.assertEqual(decode_frame_header(raw), hdr)

        oversized = bytearray(raw)
        oversized[8:12] = struct.pack("!I", MAX_FRAME_PAYLOAD + 1)
        with self.assertRaises(ValueError):
            decode_frame_header(bytes(oversized))

    def test_sas_derivation_properties(self) -> None:
        fp_c = bytes(range(0x00, 0x20))
        fp_s = bytes(range(0x20, 0x40))
        n_c = bytes(range(0x40, 0x60))
        n_s = bytes(range(0x60, 0x80))

        code1 = derive_6digit_sas(fp_c, fp_s, n_c, n_s)
        code2 = derive_6digit_sas(fp_c, fp_s, n_c, n_s)
        self.assertEqual(code1, code2)
        self.assertRegex(code1, r"^[0-9]{6}$")

        swapped = derive_6digit_sas(fp_s, fp_c, n_c, n_s)
        self.assertNotEqual(code1, swapped)

        with self.assertRaises(ValueError):
            derive_6digit_sas(fp_c[:-1], fp_s, n_c, n_s)

    def test_relative_path_sanitization(self) -> None:
        self.assertEqual(validate_relative_path("photos/2026/img.jpg"), "photos/2026/img.jpg")
        invalid_paths = (
            "",
            "/etc/passwd",
            "../secret.txt",
            "a/../b.txt",
            "a/./b.txt",
            "dir\\file.txt",
            "C:file.txt",
            "CON",
            "sub/nul.txt",
            "file.",
            "file ",
            "bad\x00name.txt",
            "payload.part",
            "payload.part.kdmeta",
        )
        for candidate in invalid_paths:
            with self.assertRaises(ValueError, msg=f"Expected rejection for {candidate!r}"):
                validate_relative_path(candidate)


if __name__ == "__main__":
    if "--print-vectors" in sys.argv:
        print(json.dumps(build_canonical_vectors(), indent=2))
    else:
        unittest.main()
