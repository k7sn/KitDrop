# AGENTS.md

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
- **Staging and Integrity**: Write incoming payloads to `<filename>.part` staging files with strict path containment, verify SHA-256 checksums, and atomically rename to the final target path only after full verification. Interrupted transfers resume from verified `.part` offsets.
- **Credentials**: Never embed tokens, passwords, private keys, or credentials in source code, configuration, or scripts.

## Implementation Rules

1. Deliver complete, runnable implementations in every change with zero placeholders, stubs, or incomplete omissions.
2. Enforce strict path traversal checks on all incoming filenames, transfer destinations, and workspace paths.
3. Preserve wire compatibility between Android and Windows using `shared-spec/` as the single source of truth.
4. Keep UI native, flat, and restrained on both Android (Kotlin/Compose) and Windows (.NET 8+): no gradients, no glassmorphism, no nested cards, and no emojis.
