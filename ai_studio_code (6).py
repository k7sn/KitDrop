#!/usr/bin/env python3
"""Create/update KitDrop CI, Python protocol vectors, Android Kotlin DSL test skeleton,
and Windows .NET 8 solution/xUnit test skeleton, run py_compile, and push to origin main.

Usage:
    python step2_skeleton.py
    python step2_skeleton.py --dir <path-to-repo> --remote <git-remote-url>
"""

from __future__ import annotations

import argparse
from pathlib import Path, PurePosixPath
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

DEFAULT_DIR = r"C:\Users\giuse\Desktop\KitDrop"
DEFAULT_REMOTE = "https://github.com/k7sn/KitDrop"

MONOREPO_DIRS: tuple[str, ...] = (
    "docs",
    "shared-spec",
    "android",
    "windows",
    "tools/sim",
    "scripts",
)

AGENTS_MD = r"""# AGENTS.md

Engineering rules and canonical architecture defaults for **KitDrop**.

## Overview

KitDrop is an offline-first peer-to-peer LAN file transfer system targeting Android (Kotlin / Jetpack Compose) and Windows (.NET 8+). All transfers run strictly on the local network with zero internet, cloud relay, or external account dependencies.

## Monorepo Layout

- `docs/` - Architecture notes, threat model, protocol design, and UI specification.
- `shared-spec/` - Canonical wire schemas, constants, state machines, and interoperability vectors.
- `android/` - Android application implemented in Kotlin and Jetpack Compose.
- `windows/` - Windows desktop application implemented in .NET 8+.
- `tools/sim/` - Local simulator, peer harness, and cross-platform protocol test tools.
- `scripts/` - Build, lint, test, and verification automation scripts.

## Canonical Defaults

- **Transport Security**: TLS 1.3 strictly on TCP port `53319`. Reject TLS 1.2 and below; plaintext file transfer is prohibited.
- **Peer Discovery**: mDNS (`_kitdrop._tcp.local.`) paired with UDP discovery on port `53318`.
- **Chunking**: Fixed `2 MiB` (`2,097,152` bytes) maximum chunk size for framing and offset resume.
- **Staging and Integrity**: Write incoming payloads to `<filename>.part` staging files with strict path containment, verify SHA-256 checksums, and atomically rename to the target filename only after full verification. Interrupted transfers resume from verified `.part` offsets.
- **Credentials**: Never embed tokens, passwords, private keys, or credentials in source code, configuration, or scripts.

## Implementation Rules

1. Deliver complete, runnable implementations in every change with zero placeholders, stubs, or incomplete omissions.
2. Enforce strict path traversal checks on all incoming filenames, transfer destinations, and workspace paths.
3. Preserve wire compatibility between Android and Windows using `shared-spec/` as the single source of truth.
4. Keep UI native, flat, and restrained on both Android (Kotlin/Compose) and Windows (.NET 8+): no gradients, no glassmorphism, no nested cards, and no emojis.
"""

GITIGNORE = r"""# OS and editor metadata
.DS_Store
Thumbs.db
desktop.ini
*.swp
*.swo
*~
.vscode/
.idea/
*.iml

# Local secrets, keystores, and certificates
.env
.env.*
*.pem
*.key
*.pfx
*.p12
*.jks
*.keystore

# Transfer runtime artifacts
*.part
*.part.kdmeta
*.tmp

# Android / Gradle / Kotlin
.gradle/
build/
android/.gradle/
android/build/
android/*/build/
local.properties
*.apk
*.aab
*.ap_
*.dex
captures/
.cxx/
.kotlin/

# Windows / .NET 8+
bin/
obj/
out/
artifacts/
TestResults/
.vs/
packages/
*.user
*.suo
*.userosscache
*.sln.docstates
*.nupkg
*.snupkg
project.lock.json
project.fragment.lock.json

# Python / Simulation tools
__pycache__/
*.py[cod]
*$py.class
.pytest_cache/
.mypy_cache/
.ruff_cache/
.venv/
venv/

# Keep directory structure markers tracked
!.gitkeep
"""

README_MD = r"""# KitDrop

Offline peer-to-peer LAN file transfer between Android (Kotlin / Jetpack Compose) and Windows (.NET 8+).

## Protocol and Architecture Defaults

| Component | Default |
| --- | --- |
| Transport Security | TLS 1.3 on TCP port `53319` |
| Peer Discovery | mDNS + UDP on port `53318` |
| Chunk Size | `2 MiB` (`2,097,152` bytes) |
| Staging and Resume | `.part` temporary staging files with offset resume |
| Integrity Verification | SHA-256 verification before atomic rename |
| Android Client | Kotlin / Jetpack Compose |
| Windows Client | .NET 8+ |

## Monorepo Structure

- `docs/` - Architecture documentation, threat model, and UI rules.
- `shared-spec/` - Canonical wire protocol schemas, constants, and test vectors.
- `android/` - Android Kotlin/Compose client.
- `windows/` - Windows .NET 8+ client.
- `tools/sim/` - Local protocol simulator and interoperability harness.
- `scripts/` - Build, lint, test, and verification scripts.

## Design Principles

- **Offline LAN Only**: Direct peer-to-peer local network operation with zero cloud or internet dependencies.
- **Verified Transfers**: Enforces TLS 1.3 transport, strict path containment, `.part` atomic staging, and SHA-256 integrity checks.
- **Restrained Native UI**: Platform-native, flat, restrained layouts without gradients, glassmorphism, nested cards, or emojis.
"""

CI_YML = r"""name: KitDrop CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  python-sim:
    name: Python Protocol Vectors
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Compile Python simulator files
        run: python -m py_compile tools/sim/protocol_vectors.py

      - name: Run Python protocol vector tests
        run: python -m unittest discover -s tools/sim -p "*.py" -v

  android-protocol:
    name: Android Kotlin Protocol Tests
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Java 17
        uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: "17"

      - name: Set up Gradle
        uses: gradle/actions/setup-gradle@v4
        with:
          gradle-version: "8.10.2"

      - name: Run Gradle Kotlin protocol tests
        working-directory: android
        run: gradle test --no-daemon

  windows-core:
    name: Windows .NET 8 Core Tests
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up .NET 8 SDK
        uses: actions/setup-dotnet@v4
        with:
          dotnet-version: "8.0.x"

      - name: Restore NuGet packages
        run: dotnet restore windows/KitDrop.sln

      - name: Build Windows Core solution
        run: dotnet build windows/KitDrop.sln --configuration Release --no-restore

      - name: Run xUnit tests
        run: dotnet test windows/KitDrop.sln --configuration Release --no-build --verbosity normal
"""

PROTOCOL_VECTORS_PY = r"""#!/usr/bin/env python3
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
"""

ANDROID_SETTINGS_GRADLE_KTS = r"""pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "KitDropAndroid"
include(":core-protocol")
"""

ANDROID_ROOT_BUILD_GRADLE_KTS = r"""plugins {
    kotlin("jvm") version "2.0.21" apply false
}
"""

ANDROID_GRADLE_PROPERTIES = r"""org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8
kotlin.code.style=official
"""

ANDROID_WRAPPER_PROPERTIES = r"""distributionBase=GRADLE_USER_HOME
distributionPath=wrapper/dists
distributionUrl=https\://services.gradle.org/distributions/gradle-8.10.2-bin.zip
networkTimeout=10000
validateDistributionUrl=true
zipStoreBase=GRADLE_USER_HOME
zipStorePath=wrapper/dists
"""

ANDROID_CORE_BUILD_GRADLE_KTS = r"""plugins {
    kotlin("jvm")
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    testImplementation(kotlin("test"))
    testImplementation(platform("org.junit:junit-bom:5.11.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}
"""

KOTLIN_PROTOCOL_CONSTANTS = r"""package dev.kitdrop.protocol

object ProtocolConstants {
    const val PROTOCOL_VERSION: Byte = 0x01
    const val DISCOVERY_UDP_PORT: Int = 53318
    const val TRANSFER_TCP_PORT: Int = 53319
    const val DISCOVERY_IPV4_MULTICAST: String = "239.255.77.77"
    const val DISCOVERY_IPV6_MULTICAST: String = "ff02::4b44"
    const val MDNS_SERVICE_TYPE: String = "_kitdrop._tcp.local."
    const val TLS_ALPN: String = "kitdrop/1"

    const val MAX_CHUNK_SIZE: Int = 2 * 1024 * 1024
    const val MAX_FRAME_PAYLOAD: Int = MAX_CHUNK_SIZE + 64 * 1024
    const val IN_FLIGHT_CHUNK_WINDOW: Int = 4
    const val FRAME_HEADER_SIZE: Int = 12
    const val MAX_DISPLAY_NAME_BYTES: Int = 64

    val DISCOVERY_MAGIC: ByteArray = byteArrayOf(0x4B, 0x44, 0x44, 0x31)
    val FRAME_MAGIC: ByteArray = byteArrayOf(0x4B, 0x44)

    const val PART_SUFFIX: String = ".part"
    const val META_SUFFIX: String = ".part.kdmeta"
    const val EMPTY_SHA256_HEX: String =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
"""

KOTLIN_DISCOVERY_CODEC = r"""package dev.kitdrop.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction

enum class DiscoveryMessageType(val code: Byte) {
    ANNOUNCE(0x01),
    PROBE(0x02),
    GOODBYE(0x03);

    companion object {
        fun fromCode(code: Byte): DiscoveryMessageType {
            return entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown discovery message type: $code")
        }
    }
}

enum class PeerPlatform(val code: Byte) {
    ANDROID(0x01),
    WINDOWS(0x02);

    companion object {
        fun fromCode(code: Byte): PeerPlatform {
            return entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown peer platform: $code")
        }
    }
}

data class DiscoveryPacket(
    val messageType: DiscoveryMessageType,
    val flags: Byte,
    val transferPort: Int,
    val deviceId: ByteArray,
    val spkiSha256: ByteArray,
    val platform: PeerPlatform,
    val displayName: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DiscoveryPacket) return false
        return messageType == other.messageType &&
            flags == other.flags &&
            transferPort == other.transferPort &&
            deviceId.contentEquals(other.deviceId) &&
            spkiSha256.contentEquals(other.spkiSha256) &&
            platform == other.platform &&
            displayName == other.displayName
    }

    override fun hashCode(): Int {
        var result = messageType.hashCode()
        result = 31 * result + flags.hashCode()
        result = 31 * result + transferPort
        result = 31 * result + deviceId.contentHashCode()
        result = 31 * result + spkiSha256.contentHashCode()
        result = 31 * result + platform.hashCode()
        result = 31 * result + displayName.hashCode()
        return result
    }
}

object DiscoveryCodec {
    private const val FIXED_HEADER_SIZE = 58

    fun encode(packet: DiscoveryPacket): ByteArray {
        require(packet.transferPort in 1..65535) { "Transfer port must be in 1..65535." }
        require(packet.deviceId.size == 16) { "deviceId must be 16 bytes." }
        require(packet.spkiSha256.size == 32) { "spkiSha256 must be 32 bytes." }
        require(packet.displayName.none { it.code < 0x20 || it.code == 0x7F }) {
            "displayName must not contain control characters."
        }

        val nameBytes = packet.displayName.toByteArray(Charsets.UTF_8)
        require(nameBytes.size <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES) {
            "displayName exceeds 64 UTF-8 bytes."
        }

        val buffer = ByteBuffer.allocate(FIXED_HEADER_SIZE + nameBytes.size)
            .order(ByteOrder.BIG_ENDIAN)
        buffer.put(ProtocolConstants.DISCOVERY_MAGIC)
        buffer.put(packet.messageType.code)
        buffer.put(packet.flags)
        buffer.putShort(packet.transferPort.toShort())
        buffer.put(packet.deviceId)
        buffer.put(packet.spkiSha256)
        buffer.put(packet.platform.code)
        buffer.put(nameBytes.size.toByte())
        buffer.put(nameBytes)
        return buffer.array()
    }

    fun decode(raw: ByteArray): DiscoveryPacket {
        require(raw.size >= FIXED_HEADER_SIZE) { "Discovery packet shorter than 58 bytes." }

        val buffer = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val magic = ByteArray(4)
        buffer.get(magic)
        require(magic.contentEquals(ProtocolConstants.DISCOVERY_MAGIC)) {
            "Invalid discovery magic."
        }

        val msgType = DiscoveryMessageType.fromCode(buffer.get())
        val flags = buffer.get()
        val transferPort = buffer.short.toInt() and 0xFFFF
        require(transferPort in 1..65535) { "Invalid transfer port in discovery packet." }

        val deviceId = ByteArray(16)
        buffer.get(deviceId)
        val spkiSha256 = ByteArray(32)
        buffer.get(spkiSha256)

        val platform = PeerPlatform.fromCode(buffer.get())
        val nameLen = buffer.get().toInt() and 0xFF
        require(nameLen <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES) {
            "Display name exceeds 64 bytes."
        }
        require(raw.size == FIXED_HEADER_SIZE + nameLen) {
            "Discovery packet byte length mismatch."
        }

        val nameBytes = ByteArray(nameLen)
        buffer.get(nameBytes)
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val displayName = decoder.decode(ByteBuffer.wrap(nameBytes)).toString()
        require(displayName.none { it.code < 0x20 || it.code == 0x7F }) {
            "Display name contains control characters."
        }

        return DiscoveryPacket(
            messageType = msgType,
            flags = flags,
            transferPort = transferPort,
            deviceId = deviceId,
            spkiSha256 = spkiSha256,
            platform = platform,
            displayName = displayName,
        )
    }
}
"""

KOTLIN_FRAME_CODEC = r"""package dev.kitdrop.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

enum class FrameType(val code: Byte) {
    HELLO(0x01),
    HELLO_ACK(0x02),
    PAIR_REQUEST(0x03),
    PAIR_RESPONSE(0x04),
    OFFER(0x10),
    ACCEPT(0x11),
    DECLINE(0x12),
    CHUNK_DATA(0x20),
    CHUNK_ACK(0x21),
    FILE_COMPLETE(0x22),
    FILE_VERIFIED(0x23),
    TRANSFER_COMPLETE(0x30),
    CANCEL(0x31),
    PING(0x32),
    PONG(0x33),
    ERROR(0x7F);

    companion object {
        fun fromCode(code: Byte): FrameType {
            return entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown frame opcode: $code")
        }
    }
}

data class FrameHeader(
    val frameType: FrameType,
    val flags: Byte,
    val payloadLength: Int,
)

object FrameCodec {
    fun encodeHeader(header: FrameHeader): ByteArray {
        require(header.payloadLength in 0..ProtocolConstants.MAX_FRAME_PAYLOAD) {
            "payloadLength exceeds MAX_FRAME_PAYLOAD."
        }

        val buffer = ByteBuffer.allocate(ProtocolConstants.FRAME_HEADER_SIZE)
            .order(ByteOrder.BIG_ENDIAN)
        buffer.put(ProtocolConstants.FRAME_MAGIC)
        buffer.put(ProtocolConstants.PROTOCOL_VERSION)
        buffer.put(header.frameType.code)
        buffer.put(header.flags)
        buffer.put(0x00)
        buffer.put(0x00)
        buffer.put(0x00)
        buffer.putInt(header.payloadLength)
        return buffer.array()
    }

    fun decodeHeader(raw: ByteArray): FrameHeader {
        require(raw.size == ProtocolConstants.FRAME_HEADER_SIZE) {
            "Frame header must be exactly 12 bytes."
        }

        val buffer = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val magic = ByteArray(2)
        buffer.get(magic)
        require(magic.contentEquals(ProtocolConstants.FRAME_MAGIC)) {
            "Invalid frame magic."
        }

        val version = buffer.get()
        require(version == ProtocolConstants.PROTOCOL_VERSION) {
            "Unsupported protocol version: $version"
        }

        val frameType = FrameType.fromCode(buffer.get())
        val flags = buffer.get()
        buffer.get()
        buffer.get()
        buffer.get()

        val payloadLenUnsigned = buffer.int.toLong() and 0xFFFFFFFFL
        require(payloadLenUnsigned <= ProtocolConstants.MAX_FRAME_PAYLOAD.toLong()) {
            "Frame payload length exceeds MAX_FRAME_PAYLOAD."
        }

        return FrameHeader(
            frameType = frameType,
            flags = flags,
            payloadLength = payloadLenUnsigned.toInt(),
        )
    }
}
"""

KOTLIN_SAS_CALCULATOR = r"""package dev.kitdrop.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Locale

object SasCalculator {
    private val DOMAIN_SEPARATOR = "KitDrop-SAS-v1".toByteArray(Charsets.US_ASCII)

    fun derive6DigitCode(
        fpClient: ByteArray,
        fpServer: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
    ): String {
        require(fpClient.size == 32) { "fpClient must be 32 bytes." }
        require(fpServer.size == 32) { "fpServer must be 32 bytes." }
        require(clientNonce.size == 32) { "clientNonce must be 32 bytes." }
        require(serverNonce.size == 32) { "serverNonce must be 32 bytes." }

        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(DOMAIN_SEPARATOR)
        digest.update(fpClient)
        digest.update(fpServer)
        digest.update(clientNonce)
        digest.update(serverNonce)

        val hash = digest.digest()
        val rawValue = ByteBuffer.wrap(hash, 0, 8).order(ByteOrder.BIG_ENDIAN).long
        val code = java.lang.Long.remainderUnsigned(rawValue, 1_000_000L)
        return "%06d".format(Locale.US, code)
    }
}
"""

KOTLIN_PATH_SANITIZER = r"""package dev.kitdrop.protocol

import java.text.Normalizer

object PathSanitizer {
    private val WINDOWS_RESERVED_STEMS = setOf(
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    )
    private val WINDOWS_ILLEGAL_CHARS = setOf('<', '>', ':', '"', '/', '\\', '|', '?', '*')

    fun validateRelativePath(rawPath: String): String {
        require(rawPath.isNotEmpty()) { "Relative path must not be empty." }
        require(rawPath.none { it.code < 0x20 || it.code == 0x7F }) {
            "Relative path contains control characters."
        }

        val normalized = Normalizer.normalize(rawPath, Normalizer.Form.NFC)
        require(normalized.toByteArray(Charsets.UTF_8).size <= 1024) {
            "Relative path exceeds 1024 UTF-8 bytes."
        }
        require(
            !normalized.contains('\\') &&
                !normalized.contains(':') &&
                !normalized.startsWith("/"),
        ) {
            "Relative path contains disallowed separators or drive prefix."
        }

        val segments = normalized.split('/')
        for (segment in segments) {
            require(segment.isNotEmpty() && segment != "." && segment != "..") {
                "Relative path contains invalid segment."
            }
            require(!segment.endsWith('.') && !segment.endsWith(' ')) {
                "Path segment must not end with dot or space."
            }
            require(segment.none { it in WINDOWS_ILLEGAL_CHARS }) {
                "Path segment contains illegal characters."
            }
            val stem = segment.substringBefore('.').uppercase()
            require(stem !in WINDOWS_RESERVED_STEMS) {
                "Path segment uses reserved Windows device name."
            }
        }

        val lower = normalized.lowercase()
        require(
            !lower.endsWith(ProtocolConstants.PART_SUFFIX) &&
                !lower.endsWith(".kdmeta"),
        ) {
            "Relative path must not end with staging or metadata suffix."
        }

        return segments.joinToString("/")
    }
}
"""

KOTLIN_PROTOCOL_TEST = r"""package dev.kitdrop.protocol

import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class ProtocolSkeletonTest {
    @Test
    fun `protocol constants and empty sha256 match specification`() {
        assertEquals(1.toByte(), ProtocolConstants.PROTOCOL_VERSION)
        assertEquals(53318, ProtocolConstants.DISCOVERY_UDP_PORT)
        assertEquals(53319, ProtocolConstants.TRANSFER_TCP_PORT)
        assertEquals(2_097_152, ProtocolConstants.MAX_CHUNK_SIZE)
        assertEquals(2_162_688, ProtocolConstants.MAX_FRAME_PAYLOAD)

        val emptyHash = MessageDigest.getInstance("SHA-256")
            .digest(ByteArray(0))
            .joinToString("") { "%02x".format(it) }
        assertEquals(ProtocolConstants.EMPTY_SHA256_HEX, emptyHash)
    }

    @Test
    fun `discovery packet round trips cleanly`() {
        val packet = DiscoveryPacket(
            messageType = DiscoveryMessageType.ANNOUNCE,
            flags = 0x03,
            transferPort = ProtocolConstants.TRANSFER_TCP_PORT,
            deviceId = ByteArray(16) { it.toByte() },
            spkiSha256 = ByteArray(32) { (it + 16).toByte() },
            platform = PeerPlatform.ANDROID,
            displayName = "Pixel-Test",
        )
        val encoded = DiscoveryCodec.encode(packet)
        assertContentEquals(ProtocolConstants.DISCOVERY_MAGIC, encoded.copyOfRange(0, 4))
        assertEquals(packet, DiscoveryCodec.decode(encoded))
    }

    @Test
    fun `frame header round trips and rejects oversized payloads`() {
        val header = FrameHeader(
            frameType = FrameType.CHUNK_DATA,
            flags = 0x01,
            payloadLength = ProtocolConstants.MAX_CHUNK_SIZE,
        )
        val encoded = FrameCodec.encodeHeader(header)
        assertEquals(12, encoded.size)
        assertEquals(header, FrameCodec.decodeHeader(encoded))

        val oversized = encoded.copyOf()
        val tooLarge = ProtocolConstants.MAX_FRAME_PAYLOAD + 1
        oversized[8] = (tooLarge ushr 24).toByte()
        oversized[9] = (tooLarge ushr 16).toByte()
        oversized[10] = (tooLarge ushr 8).toByte()
        oversized[11] = tooLarge.toByte()
        assertFailsWith<IllegalArgumentException> {
            FrameCodec.decodeHeader(oversized)
        }
    }

    @Test
    fun `sas derivation is deterministic role-bound and 6 digits`() {
        val fpClient = ByteArray(32) { it.toByte() }
        val fpServer = ByteArray(32) { (it + 32).toByte() }
        val clientNonce = ByteArray(32) { (it + 64).toByte() }
        val serverNonce = ByteArray(32) { (it + 96).toByte() }

        val code1 = SasCalculator.derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce)
        val code2 = SasCalculator.derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce)
        assertEquals(code1, code2)
        assertTrue(Regex("^[0-9]{6}$").matches(code1))

        val swapped = SasCalculator.derive6DigitCode(fpServer, fpClient, clientNonce, serverNonce)
        assertNotEquals(code1, swapped)
    }

    @Test
    fun `path sanitizer accepts valid paths and rejects unsafe paths`() {
        assertEquals("folder/file.bin", PathSanitizer.validateRelativePath("folder/file.bin"))

        val unsafePaths = listOf(
            "",
            "/abs/path",
            "../escape.txt",
            "a/../b.txt",
            "a/./b.txt",
            "dir\\file.txt",
            "C:file.txt",
            "CON",
            "sub/nul.txt",
            "trailing.",
            "trailing ",
            "bad\u0000name",
            "file.part",
            "file.part.kdmeta",
        )
        for (candidate in unsafePaths) {
            assertFailsWith<IllegalArgumentException> {
                PathSanitizer.validateRelativePath(candidate)
            }
        }
    }
}
"""

WINDOWS_SLN = r"""
Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
VisualStudioVersion = 17.0.31903.59
MinimumVisualStudioVersion = 10.0.40219.1
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Core", "src\KitDrop.Core\KitDrop.Core.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000001}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Core.Tests", "tests\KitDrop.Core.Tests\KitDrop.Core.Tests.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000002}"
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
		Release|Any CPU = Release|Any CPU
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Release|Any CPU.Build.0 = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Release|Any CPU.Build.0 = Release|Any CPU
	EndGlobalSection
	GlobalSection(SolutionProperties) = preSolution
		HideSolutionNode = FALSE
	EndGlobalSection
EndGlobal
"""

WINDOWS_CORE_CSPROJ = r"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
  </PropertyGroup>
</Project>
"""

CS_PROTOCOL_CONSTANTS = r"""namespace KitDrop.Core.Protocol;

public static class ProtocolConstants
{
    public const byte ProtocolVersion = 0x01;
    public const ushort DiscoveryUdpPort = 53318;
    public const ushort TransferTcpPort = 53319;
    public const string DiscoveryIpv4Multicast = "239.255.77.77";
    public const string DiscoveryIpv6Multicast = "ff02::4b44";
    public const string MdnsServiceType = "_kitdrop._tcp.local.";
    public const string TlsAlpn = "kitdrop/1";

    public const int MaxChunkSize = 2 * 1024 * 1024;
    public const int MaxFramePayload = MaxChunkSize + 64 * 1024;
    public const int InFlightChunkWindow = 4;
    public const int FrameHeaderSize = 12;
    public const int MaxDisplayNameBytes = 64;

    public const string PartSuffix = ".part";
    public const string MetaSuffix = ".part.kdmeta";
    public const string EmptySha256Hex =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    public static ReadOnlySpan<byte> DiscoveryMagic => "KDD1"u8;
    public static ReadOnlySpan<byte> FrameMagic => "KD"u8;
}
"""

CS_DISCOVERY_PACKET = r"""using System.Buffers.Binary;
using System.Text;

namespace KitDrop.Core.Protocol;

public enum DiscoveryMessageType : byte
{
    Announce = 0x01,
    Probe = 0x02,
    Goodbye = 0x03,
}

public enum PeerPlatform : byte
{
    Android = 0x01,
    Windows = 0x02,
}

public sealed record DiscoveryPacket(
    DiscoveryMessageType MessageType,
    byte Flags,
    ushort TransferPort,
    byte[] DeviceId,
    byte[] SpkiSha256,
    PeerPlatform Platform,
    string DisplayName)
{
    public bool Equals(DiscoveryPacket? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return MessageType == other.MessageType &&
               Flags == other.Flags &&
               TransferPort == other.TransferPort &&
               DeviceId.AsSpan().SequenceEqual(other.DeviceId) &&
               SpkiSha256.AsSpan().SequenceEqual(other.SpkiSha256) &&
               Platform == other.Platform &&
               string.Equals(DisplayName, other.DisplayName, StringComparison.Ordinal);
    }

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(MessageType);
        hash.Add(Flags);
        hash.Add(TransferPort);
        hash.AddBytes(DeviceId);
        hash.AddBytes(SpkiSha256);
        hash.Add(Platform);
        hash.Add(DisplayName, StringComparer.Ordinal);
        return hash.ToHashCode();
    }
}

public static class DiscoveryCodec
{
    private const int FixedHeaderSize = 58;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static byte[] Encode(DiscoveryPacket packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (packet.TransferPort == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(packet), "TransferPort must be in 1..65535.");
        }
        if (packet.DeviceId is null || packet.DeviceId.Length != 16)
        {
            throw new ArgumentException("DeviceId must be 16 bytes.", nameof(packet));
        }
        if (packet.SpkiSha256 is null || packet.SpkiSha256.Length != 32)
        {
            throw new ArgumentException("SpkiSha256 must be 32 bytes.", nameof(packet));
        }
        if (ContainsControlChars(packet.DisplayName))
        {
            throw new ArgumentException("DisplayName must not contain control characters.", nameof(packet));
        }

        byte[] nameBytes = StrictUtf8.GetBytes(packet.DisplayName);
        if (nameBytes.Length > ProtocolConstants.MaxDisplayNameBytes)
        {
            throw new ArgumentException("DisplayName exceeds 64 UTF-8 bytes.", nameof(packet));
        }

        byte[] buffer = new byte[FixedHeaderSize + nameBytes.Length];
        ProtocolConstants.DiscoveryMagic.CopyTo(buffer.AsSpan(0, 4));
        buffer[4] = (byte)packet.MessageType;
        buffer[5] = packet.Flags;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(6, 2), packet.TransferPort);
        packet.DeviceId.CopyTo(buffer.AsSpan(8, 16));
        packet.SpkiSha256.CopyTo(buffer.AsSpan(24, 32));
        buffer[56] = (byte)packet.Platform;
        buffer[57] = (byte)nameBytes.Length;
        nameBytes.CopyTo(buffer.AsSpan(58));
        return buffer;
    }

    public static DiscoveryPacket Decode(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < FixedHeaderSize)
        {
            throw new ArgumentException("Discovery packet shorter than 58 bytes.", nameof(raw));
        }
        if (!raw[..4].SequenceEqual(ProtocolConstants.DiscoveryMagic))
        {
            throw new ArgumentException("Invalid discovery magic.", nameof(raw));
        }

        var msgType = (DiscoveryMessageType)raw[4];
        if (!Enum.IsDefined(msgType))
        {
            throw new ArgumentException($"Unknown discovery message type: {raw[4]}", nameof(raw));
        }

        byte flags = raw[5];
        ushort transferPort = BinaryPrimitives.ReadUInt16BigEndian(raw.Slice(6, 2));
        if (transferPort == 0)
        {
            throw new ArgumentException("TransferPort must be in 1..65535.", nameof(raw));
        }

        byte[] deviceId = raw.Slice(8, 16).ToArray();
        byte[] spkiSha256 = raw.Slice(24, 32).ToArray();

        var platform = (PeerPlatform)raw[56];
        if (!Enum.IsDefined(platform))
        {
            throw new ArgumentException($"Unknown platform code: {raw[56]}", nameof(raw));
        }

        int nameLen = raw[57];
        if (nameLen > ProtocolConstants.MaxDisplayNameBytes)
        {
            throw new ArgumentException("DisplayName length exceeds 64 bytes.", nameof(raw));
        }
        if (raw.Length != FixedHeaderSize + nameLen)
        {
            throw new ArgumentException("Discovery packet length mismatch.", nameof(raw));
        }

        string displayName = StrictUtf8.GetString(raw.Slice(58, nameLen));
        if (ContainsControlChars(displayName))
        {
            throw new ArgumentException("DisplayName contains control characters.", nameof(raw));
        }

        return new DiscoveryPacket(msgType, flags, transferPort, deviceId, spkiSha256, platform, displayName);
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (char ch in value)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }
        return false;
    }
}
"""

CS_FRAME_CODEC = r"""using System.Buffers.Binary;

namespace KitDrop.Core.Protocol;

public enum FrameType : byte
{
    Hello = 0x01,
    HelloAck = 0x02,
    PairRequest = 0x03,
    PairResponse = 0x04,
    Offer = 0x10,
    Accept = 0x11,
    Decline = 0x12,
    ChunkData = 0x20,
    ChunkAck = 0x21,
    FileComplete = 0x22,
    FileVerified = 0x23,
    TransferComplete = 0x30,
    Cancel = 0x31,
    Ping = 0x32,
    Pong = 0x33,
    Error = 0x7F,
}

public readonly record struct FrameHeader(FrameType Type, byte Flags, uint PayloadLength);

public static class FrameCodec
{
    public static byte[] EncodeHeader(FrameHeader header)
    {
        if (header.PayloadLength > ProtocolConstants.MaxFramePayload)
        {
            throw new ArgumentOutOfRangeException(nameof(header), "PayloadLength exceeds MaxFramePayload.");
        }

        byte[] buffer = new byte[ProtocolConstants.FrameHeaderSize];
        ProtocolConstants.FrameMagic.CopyTo(buffer.AsSpan(0, 2));
        buffer[2] = ProtocolConstants.ProtocolVersion;
        buffer[3] = (byte)header.Type;
        buffer[4] = header.Flags;
        buffer[5] = 0x00;
        buffer[6] = 0x00;
        buffer[7] = 0x00;
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(8, 4), header.PayloadLength);
        return buffer;
    }

    public static FrameHeader DecodeHeader(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != ProtocolConstants.FrameHeaderSize)
        {
            throw new ArgumentException("Frame header must be exactly 12 bytes.", nameof(raw));
        }
        if (!raw[..2].SequenceEqual(ProtocolConstants.FrameMagic))
        {
            throw new ArgumentException("Invalid frame magic.", nameof(raw));
        }
        if (raw[2] != ProtocolConstants.ProtocolVersion)
        {
            throw new ArgumentException($"Unsupported protocol version: {raw[2]}", nameof(raw));
        }

        var frameType = (FrameType)raw[3];
        if (!Enum.IsDefined(frameType))
        {
            throw new ArgumentException($"Unknown frame opcode: {raw[3]}", nameof(raw));
        }

        byte flags = raw[4];
        uint payloadLength = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(8, 4));
        if (payloadLength > ProtocolConstants.MaxFramePayload)
        {
            throw new ArgumentException("PayloadLength exceeds MaxFramePayload.", nameof(raw));
        }

        return new FrameHeader(frameType, flags, payloadLength);
    }
}
"""

CS_SAS_CALCULATOR = r"""using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace KitDrop.Core.Protocol;

public static class SasCalculator
{
    private static ReadOnlySpan<byte> DomainSeparator => "KitDrop-SAS-v1"u8;

    public static string Derive6DigitCode(
        ReadOnlySpan<byte> fpClient,
        ReadOnlySpan<byte> fpServer,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce)
    {
        if (fpClient.Length != 32) throw new ArgumentException("fpClient must be 32 bytes.", nameof(fpClient));
        if (fpServer.Length != 32) throw new ArgumentException("fpServer must be 32 bytes.", nameof(fpServer));
        if (clientNonce.Length != 32) throw new ArgumentException("clientNonce must be 32 bytes.", nameof(clientNonce));
        if (serverNonce.Length != 32) throw new ArgumentException("serverNonce must be 32 bytes.", nameof(serverNonce));

        Span<byte> input = stackalloc byte[14 + 32 * 4];
        DomainSeparator.CopyTo(input);
        fpClient.CopyTo(input.Slice(14, 32));
        fpServer.CopyTo(input.Slice(46, 32));
        clientNonce.CopyTo(input.Slice(78, 32));
        serverNonce.CopyTo(input.Slice(110, 32));

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(input, digest);
        ulong value = BinaryPrimitives.ReadUInt64BigEndian(digest[..8]);
        ulong code = value % 1_000_000UL;
        return code.ToString("D6", CultureInfo.InvariantCulture);
    }
}
"""

CS_PATH_SANITIZER = r"""using System.Text;

namespace KitDrop.Core.Protocol;

public static class PathSanitizer
{
    private static readonly HashSet<string> WindowsReservedStems = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    private static readonly HashSet<char> WindowsIllegalChars = new()
    {
        '<', '>', ':', '"', '/', '\\', '|', '?', '*',
    };

    public static string ValidateRelativePath(string rawPath)
    {
        if (string.IsNullOrEmpty(rawPath))
        {
            throw new ArgumentException("Relative path must not be empty.", nameof(rawPath));
        }

        foreach (char ch in rawPath)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                throw new ArgumentException("Relative path contains control characters.", nameof(rawPath));
            }
        }

        string normalized = rawPath.Normalize(NormalizationForm.FormC);
        if (Encoding.UTF8.GetByteCount(normalized) > 1024)
        {
            throw new ArgumentException("Relative path exceeds 1024 UTF-8 bytes.", nameof(rawPath));
        }
        if (normalized.Contains('\\') || normalized.Contains(':') || normalized.StartsWith('/'))
        {
            throw new ArgumentException("Relative path contains disallowed separators or drive prefix.", nameof(rawPath));
        }

        string[] segments = normalized.Split('/');
        foreach (string segment in segments)
        {
            if (string.IsNullOrEmpty(segment) || segment == "." || segment == "..")
            {
                throw new ArgumentException("Relative path contains invalid segment.", nameof(rawPath));
            }
            if (segment.EndsWith('.') || segment.EndsWith(' '))
            {
                throw new ArgumentException("Path segment must not end with dot or space.", nameof(rawPath));
            }
            foreach (char ch in segment)
            {
                if (WindowsIllegalChars.Contains(ch))
                {
                    throw new ArgumentException("Path segment contains illegal characters.", nameof(rawPath));
                }
            }

            int dotIndex = segment.IndexOf('.');
            string stem = dotIndex >= 0 ? segment[..dotIndex] : segment;
            if (WindowsReservedStems.Contains(stem))
            {
                throw new ArgumentException("Path segment uses reserved Windows device name.", nameof(rawPath));
            }
        }

        if (normalized.EndsWith(ProtocolConstants.PartSuffix, StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith(".kdmeta", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Relative path must not end with staging or metadata suffix.", nameof(rawPath));
        }

        return string.Join('/', segments);
    }
}
"""

WINDOWS_TESTS_CSPROJ = r"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <IsPackable>false</IsPackable>
    <IsTestProject>true</IsTestProject>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.1" />
    <PackageReference Include="xunit" Version="2.9.2" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.8.2">
      <IncludeAssets>runtime; build; native; contentfiles; analyzers; buildtransitive</IncludeAssets>
      <PrivateAssets>all</PrivateAssets>
    </PackageReference>
  </ItemGroup>
  <ItemGroup>
    <ProjectReference Include="..\..\src\KitDrop.Core\KitDrop.Core.csproj" />
  </ItemGroup>
</Project>
"""

CS_PROTOCOL_TESTS = r"""using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using KitDrop.Core.Protocol;
using Xunit;

namespace KitDrop.Core.Tests;

public sealed class ProtocolSkeletonTests
{
    [Fact]
    public void ConstantsAndEmptySha256MatchSpecification()
    {
        Assert.Equal((byte)0x01, ProtocolConstants.ProtocolVersion);
        Assert.Equal((ushort)53318, ProtocolConstants.DiscoveryUdpPort);
        Assert.Equal((ushort)53319, ProtocolConstants.TransferTcpPort);
        Assert.Equal(2_097_152, ProtocolConstants.MaxChunkSize);
        Assert.Equal(2_162_688, ProtocolConstants.MaxFramePayload);

        string emptyHex = Convert.ToHexString(SHA256.HashData(ReadOnlySpan<byte>.Empty)).ToLowerInvariant();
        Assert.Equal(ProtocolConstants.EmptySha256Hex, emptyHex);
    }

    [Fact]
    public void DiscoveryPacketRoundTripsCleanly()
    {
        byte[] deviceId = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        byte[] fp = Enumerable.Range(16, 32).Select(i => (byte)i).ToArray();
        var packet = new DiscoveryPacket(
            DiscoveryMessageType.Announce,
            0x03,
            ProtocolConstants.TransferTcpPort,
            deviceId,
            fp,
            PeerPlatform.Windows,
            "Desktop-Node");

        byte[] encoded = DiscoveryCodec.Encode(packet);
        Assert.True(encoded.AsSpan(0, 4).SequenceEqual(ProtocolConstants.DiscoveryMagic));
        Assert.Equal(packet, DiscoveryCodec.Decode(encoded));
    }

    [Fact]
    public void FrameHeaderRoundTripsAndRejectsOversizedPayloads()
    {
        var header = new FrameHeader(FrameType.ChunkData, 0x01, ProtocolConstants.MaxChunkSize);
        byte[] encoded = FrameCodec.EncodeHeader(header);
        Assert.Equal(12, encoded.Length);
        Assert.Equal(header, FrameCodec.DecodeHeader(encoded));

        byte[] oversized = (byte[])encoded.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(
            oversized.AsSpan(8, 4),
            (uint)(ProtocolConstants.MaxFramePayload + 1));
        Assert.Throws<ArgumentException>(() => FrameCodec.DecodeHeader(oversized));
    }

    [Fact]
    public void SasDerivationIsDeterministicRoleBoundAndSixDigits()
    {
        byte[] fpClient = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] fpServer = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        byte[] clientNonce = Enumerable.Range(64, 32).Select(i => (byte)i).ToArray();
        byte[] serverNonce = Enumerable.Range(96, 32).Select(i => (byte)i).ToArray();

        string code1 = SasCalculator.Derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce);
        string code2 = SasCalculator.Derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce);
        Assert.Equal(code1, code2);
        Assert.Matches(new Regex("^[0-9]{6}$"), code1);

        string swapped = SasCalculator.Derive6DigitCode(fpServer, fpClient, clientNonce, serverNonce);
        Assert.NotEqual(code1, swapped);
    }

    [Theory]
    [InlineData("")]
    [InlineData("/etc/passwd")]
    [InlineData("../escape.txt")]
    [InlineData("a/../b.txt")]
    [InlineData("a/./b.txt")]
    [InlineData("dir\\file.txt")]
    [InlineData("C:file.txt")]
    [InlineData("CON")]
    [InlineData("sub/nul.txt")]
    [InlineData("trailing.")]
    [InlineData("trailing ")]
    [InlineData("bad\0name")]
    [InlineData("file.part")]
    [InlineData("file.part.kdmeta")]
    public void PathSanitizerRejectsUnsafePaths(string candidate)
    {
        Assert.Throws<ArgumentException>(() => PathSanitizer.ValidateRelativePath(candidate));
    }

    [Fact]
    public void PathSanitizerAcceptsValidRelativePath()
    {
        Assert.Equal("folder/file.bin", PathSanitizer.ValidateRelativePath("folder/file.bin"));
    }
}
"""


def validate_base_dir(raw_dir: str) -> Path:
    if not raw_dir or not raw_dir.strip():
        raise ValueError("--dir must not be empty.")
    if "\x00" in raw_dir:
        raise ValueError("--dir must not contain NUL bytes.")

    resolved = Path(raw_dir).expanduser().resolve()
    if resolved == resolved.parent:
        raise ValueError(f"Refusing filesystem root as target directory: {resolved}")
    if resolved.exists() and not resolved.is_dir():
        raise ValueError(f"Target path exists and is not a directory: {resolved}")
    return resolved


def validate_remote(raw_remote: str) -> str:
    if not raw_remote or not raw_remote.strip():
        raise ValueError("--remote must not be empty.")
    if raw_remote != raw_remote.strip():
        raise ValueError("--remote must not have leading or trailing whitespace.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_remote):
        raise ValueError("--remote must not contain control characters.")
    if raw_remote.startswith("-"):
        raise ValueError("--remote must not begin with '-'.")

    if "://" in raw_remote:
        parsed = urlsplit(raw_remote)
        if not parsed.scheme:
            raise ValueError("--remote URL is missing a scheme.")
        if parsed.password is not None:
            raise ValueError("--remote URL must not embed passwords or tokens.")
        if parsed.scheme.lower() in {"http", "https"} and parsed.username is not None:
            raise ValueError("--remote HTTP/HTTPS URL must not embed usernames or tokens.")
    elif "@" in raw_remote and ":" in raw_remote and not re.match(r"^[A-Za-z]:[\\/]", raw_remote):
        before_at = raw_remote.split("@", 1)[0]
        if ":" in before_at and "/" not in before_at and "\\" not in before_at:
            raise ValueError("--remote SCP address must not embed passwords or tokens.")

    return raw_remote


def safe_child_path(base_dir: Path, rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise ValueError("Relative path must be non-empty and free of NUL bytes.")
    if "\\" in rel_path or ":" in rel_path:
        raise ValueError(f"Invalid characters in relative path: {rel_path}")

    posix = PurePosixPath(rel_path)
    if posix.is_absolute() or not posix.parts:
        raise ValueError(f"Path must be relative to base directory: {rel_path}")
    if any(part in {"", ".", ".."} for part in posix.parts):
        raise ValueError(f"Unsafe path component in relative path: {rel_path}")

    current = base_dir
    for part in posix.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Refusing symlink inside managed repository: {current}")

    resolved = current.resolve()
    if resolved == base_dir or not resolved.is_relative_to(base_dir):
        raise ValueError(f"Resolved path escapes target directory: {rel_path}")
    return current


def write_bytes_if_changed(target: Path, payload: bytes) -> bool:
    if target.is_symlink():
        raise ValueError(f"Refusing to write to symlink: {target}")
    if target.exists():
        if target.is_dir():
            raise ValueError(f"Expected file path, found directory: {target}")
        if target.read_bytes() == payload:
            return False
    target.write_bytes(payload)
    return True


def write_managed_file(repo_dir: Path, rel_path: str, content: str, *, only_if_missing: bool = False) -> Path:
    target = safe_child_path(repo_dir, rel_path)
    if target.is_symlink():
        raise ValueError(f"Refusing symlink inside managed repository: {target}")
    if target.exists() and target.is_dir():
        raise ValueError(f"Expected file path, found directory: {target}")

    target.parent.mkdir(parents=True, exist_ok=True)
    if target.parent.is_symlink() or not target.parent.resolve().is_relative_to(repo_dir):
        raise ValueError(f"Parent directory failed containment check: {target.parent}")

    if only_if_missing and target.exists():
        return target

    write_bytes_if_changed(target, content.encode("utf-8"))
    return target


def write_skeleton_files(repo_dir: Path) -> list[Path]:
    repo_dir.mkdir(parents=True, exist_ok=True)

    for rel_dir in MONOREPO_DIRS:
        dir_path = safe_child_path(repo_dir, rel_dir)
        if dir_path.exists() and not dir_path.is_dir():
            raise ValueError(f"Expected directory at {dir_path}, found non-directory.")
        dir_path.mkdir(parents=True, exist_ok=True)

    for rel_file, content in (
        ("AGENTS.md", AGENTS_MD),
        (".gitignore", GITIGNORE),
        ("README.md", README_MD),
    ):
        write_managed_file(repo_dir, rel_file, content, only_if_missing=True)

    managed_files: tuple[tuple[str, str], ...] = (
        (".github/workflows/ci.yml", CI_YML),
        ("tools/sim/protocol_vectors.py", PROTOCOL_VECTORS_PY),
        ("android/settings.gradle.kts", ANDROID_SETTINGS_GRADLE_KTS),
        ("android/build.gradle.kts", ANDROID_ROOT_BUILD_GRADLE_KTS),
        ("android/gradle.properties", ANDROID_GRADLE_PROPERTIES),
        ("android/gradle/wrapper/gradle-wrapper.properties", ANDROID_WRAPPER_PROPERTIES),
        ("android/core-protocol/build.gradle.kts", ANDROID_CORE_BUILD_GRADLE_KTS),
        (
            "android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/ProtocolConstants.kt",
            KOTLIN_PROTOCOL_CONSTANTS,
        ),
        (
            "android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/DiscoveryCodec.kt",
            KOTLIN_DISCOVERY_CODEC,
        ),
        (
            "android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/FrameCodec.kt",
            KOTLIN_FRAME_CODEC,
        ),
        (
            "android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/SasCalculator.kt",
            KOTLIN_SAS_CALCULATOR,
        ),
        (
            "android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/PathSanitizer.kt",
            KOTLIN_PATH_SANITIZER,
        ),
        (
            "android/core-protocol/src/test/kotlin/dev/kitdrop/protocol/ProtocolSkeletonTest.kt",
            KOTLIN_PROTOCOL_TEST,
        ),
        ("windows/KitDrop.sln", WINDOWS_SLN),
        ("windows/src/KitDrop.Core/KitDrop.Core.csproj", WINDOWS_CORE_CSPROJ),
        ("windows/src/KitDrop.Core/Protocol/ProtocolConstants.cs", CS_PROTOCOL_CONSTANTS),
        ("windows/src/KitDrop.Core/Protocol/DiscoveryPacket.cs", CS_DISCOVERY_PACKET),
        ("windows/src/KitDrop.Core/Protocol/FrameCodec.cs", CS_FRAME_CODEC),
        ("windows/src/KitDrop.Core/Protocol/SasCalculator.cs", CS_SAS_CALCULATOR),
        ("windows/src/KitDrop.Core/Protocol/PathSanitizer.cs", CS_PATH_SANITIZER),
        ("windows/tests/KitDrop.Core.Tests/KitDrop.Core.Tests.csproj", WINDOWS_TESTS_CSPROJ),
        ("windows/tests/KitDrop.Core.Tests/ProtocolSkeletonTests.cs", CS_PROTOCOL_TESTS),
    )

    python_files: list[Path] = []
    for rel_path, content in managed_files:
        written = write_managed_file(repo_dir, rel_path, content, only_if_missing=False)
        if written.suffix == ".py":
            python_files.append(written)

    for rel_dir in MONOREPO_DIRS:
        dir_path = safe_child_path(repo_dir, rel_dir)
        has_other_entries = any(entry.name != ".gitkeep" for entry in dir_path.iterdir())
        if not has_other_entries:
            gitkeep = safe_child_path(repo_dir, f"{rel_dir}/.gitkeep")
            write_bytes_if_changed(gitkeep, b"")

    return python_files


def compile_python_files(python_files: list[Path]) -> None:
    with tempfile.TemporaryDirectory(prefix="kitdrop_pyc_") as tmp_dir:
        for index, py_file in enumerate(python_files):
            cfile_path = Path(tmp_dir) / f"compiled_{index}.pyc"
            try:
                py_compile.compile(str(py_file), cfile=str(cfile_path), doraise=True)
            except py_compile.PyCompileError as exc:
                raise RuntimeError(f"py_compile failed for {py_file}: {exc}") from exc
            print(f"py_compile passed: {py_file}")


def run_git(
    args: list[str],
    cwd: Path,
    *,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise RuntimeError("git executable was not found in PATH.")

    cmd = [git_bin, *args]
    if capture:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    else:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=False,
            check=False,
            text=True,
        )

    if check and proc.returncode != 0:
        details = (proc.stderr or proc.stdout or "").strip() if capture else ""
        suffix = f": {details}" if details else ""
        raise RuntimeError(
            f"Command `git {' '.join(args)}` failed with exit code {proc.returncode}{suffix}"
        )
    return proc


def get_git_config(repo_dir: Path, key: str) -> str | None:
    proc = run_git(["config", "--get", key], cwd=repo_dir, check=False)
    if proc.returncode == 0:
        value = proc.stdout.strip()
        return value if value else None
    return None


def ensure_git_repository(repo_dir: Path) -> None:
    git_entry = repo_dir / ".git"
    if git_entry.is_symlink():
        raise ValueError(f"Refusing symlinked .git entry at {git_entry}")

    if not git_entry.exists():
        init_proc = run_git(["init", "-b", "main"], cwd=repo_dir, check=False)
        if init_proc.returncode != 0:
            err_lower = init_proc.stderr.lower()
            if "unknown switch" in err_lower or "usage: git init" in err_lower:
                run_git(["init"], cwd=repo_dir, check=True)
                run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=repo_dir, check=True)
            else:
                details = init_proc.stderr.strip() or init_proc.stdout.strip()
                raise RuntimeError(
                    f"Command `git init -b main` failed with exit code {init_proc.returncode}: {details}"
                )
        return

    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    sym_proc = run_git(["symbolic-ref", "--short", "HEAD"], cwd=repo_dir, check=False)
    current_branch = sym_proc.stdout.strip() if sym_proc.returncode == 0 else None

    if not has_head:
        if current_branch != "main":
            run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=repo_dir, check=True)
        return

    if current_branch != "main":
        main_exists = (
            run_git(["show-ref", "--verify", "--quiet", "refs/heads/main"], cwd=repo_dir, check=False).returncode
            == 0
        )
        if not main_exists and current_branch == "master":
            run_git(["branch", "-m", "master", "main"], cwd=repo_dir, check=True)
        else:
            raise RuntimeError(
                f"Repository HEAD is on '{current_branch or 'detached HEAD'}', expected branch 'main'."
            )


def configure_remote(repo_dir: Path, remote: str) -> None:
    remotes_proc = run_git(["remote"], cwd=repo_dir, check=True)
    remotes = {line.strip() for line in remotes_proc.stdout.splitlines() if line.strip()}
    if "origin" not in remotes:
        run_git(["remote", "add", "origin", remote], cwd=repo_dir, check=True)
        return

    url_proc = run_git(["remote", "get-url", "origin"], cwd=repo_dir, check=True)
    existing = url_proc.stdout.strip()
    if existing != remote:
        run_git(["remote", "set-url", "origin", remote], cwd=repo_dir, check=True)


def stage_all(repo_dir: Path) -> None:
    run_git(["add", "-A"], cwd=repo_dir, check=True)


def commit_if_changed(repo_dir: Path) -> bool:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    diff_proc = run_git(["diff", "--cached", "--quiet"], cwd=repo_dir, check=False)
    if diff_proc.returncode == 0:
        print("No staged changes to commit; skipping commit.")
        return False
    if diff_proc.returncode != 1:
        details = diff_proc.stderr.strip() or diff_proc.stdout.strip()
        raise RuntimeError(
            f"Command `git diff --cached --quiet` failed with exit code {diff_proc.returncode}: {details}"
        )

    commit_args: list[str] = []
    if not get_git_config(repo_dir, "user.name"):
        commit_args.extend(["-c", "user.name=KitDrop Bootstrap"])
    if not get_git_config(repo_dir, "user.email"):
        commit_args.extend(["-c", "user.email=bootstrap@kitdrop.local"])

    message = (
        "Add CI, protocol vectors, Android Kotlin DSL, and Windows Core xUnit skeletons"
        if has_head
        else "Bootstrap KitDrop monorepo with CI and protocol test skeletons"
    )
    commit_args.extend(["commit", "-m", message])
    run_git(commit_args, cwd=repo_dir, check=True)
    return True


def push_main(repo_dir: Path) -> None:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    if not has_head:
        raise RuntimeError("Cannot push 'main': repository has no commits.")
    run_git(["push", "-u", "origin", "main"], cwd=repo_dir, check=True, capture=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="step2_skeleton.py",
        description="Create/update KitDrop CI, protocol vectors, Android/Windows test skeletons, and push.",
    )
    parser.add_argument(
        "--dir",
        default=DEFAULT_DIR,
        help=f"Target local directory for KitDrop (default: {DEFAULT_DIR}).",
    )
    parser.add_argument(
        "--remote",
        default=DEFAULT_REMOTE,
        help=f"Git remote URL or path for 'origin' (default: {DEFAULT_REMOTE}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 10):
        print("Python 3.10 or higher is required.", file=sys.stderr)
        return 1

    args = parse_args(argv)
    try:
        repo_dir = validate_base_dir(args.dir)
        remote = validate_remote(args.remote)
        python_files = write_skeleton_files(repo_dir)
        compile_python_files(python_files)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop Step 2 skeletons synchronized at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())