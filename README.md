# KitDrop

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
