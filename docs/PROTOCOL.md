# KitDrop Wire and Security Protocol (v1)

Canonical specification for offline-first peer-to-peer LAN file transfer between Android (Kotlin / Jetpack Compose) and Windows (.NET 8+).

## 1. Protocol Constants

| Parameter | Value | Notes |
| --- | --- | --- |
| Protocol Version | `1` (`0x01`) | Enforced in discovery packets and binary frame headers |
| Discovery UDP Port | `53318` | Subnet broadcast and local multicast |
| Discovery IPv4 Multicast | `239.255.77.77` | Port `53318` |
| Discovery IPv6 Multicast | `ff02::4b44` | Link-local scope, port `53318` |
| mDNS Service Type | `_kitdrop._tcp.local.` | Resolves transfer endpoint and peer hint metadata |
| Transfer TCP/TLS Port | `53319` | Primary TLS 1.3 binary control and data channel |
| TLS Requirement | TLS 1.3 only | TLS 1.2 and below rejected; mutual certificate authentication required |
| TLS ALPN | `kitdrop/1` | Advertised during TLS 1.3 ClientHello/ServerHello |
| Max Chunk Size | `2,097,152` bytes (`2 MiB`) | Fixed ceiling per `CHUNK_DATA` payload |
| Max Frame Payload | `2,162,688` bytes (`2 MiB + 64 KiB`) | Prevents oversized allocations before reading body |
| In-Flight Chunk Window | `4` chunks (`8 MiB`) | Pipelined flow control ceiling per active file |
| Staging File Suffix | `.part` | Temporary staging file prior to SHA-256 verification |
| Metadata Sidecar Suffix | `.part.kdmeta` | Local resume metadata persisted by receiver |
| Integrity Algorithm | `SHA-256` | Per-chunk verification and full-file verification |

---

## 2. Offline LAN Discovery (mDNS + UDP 53318)

KitDrop runs dual parallel discovery so peers find each other across heterogeneous Android and Windows LAN segments (home routers, Wi-Fi hotspots, isolated VLANs where multicast filtering varies).

### 2.1 Security Boundary for Discovery

All mDNS and UDP `53318` announcements are **untrusted reachability hints**. Receiving a discovery packet NEVER establishes peer trust, NEVER overrides a pinned fingerprint, and NEVER triggers auto-accept. Identity and authenticity are enforced exclusively on the TLS 1.3 channel.

### 2.2 mDNS / DNS-SD (`_kitdrop._tcp.local.`)

- Service instance name: `<sanitized_display_name>-<short_id>._kitdrop._tcp.local.`
- SRV target: local hostname and transfer port (default `53319`).
- TXT record key-value pairs (UTF-8, each entry `<= 255` bytes):
  - `v=1` (protocol version)
  - `id=<uuid_v4_lowercase>` (stable 36-char device UUID)
  - `fp=<64_hex_sha256>` (lowercase hex SHA-256 of DER-encoded SubjectPublicKeyInfo)
  - `platform=android` or `platform=windows`
  - `name=<display_name>` (sanitized UTF-8 device name, max 64 bytes)
  - `port=53319` (bound transfer port)

### 2.3 UDP Discovery Datagram (Port `53318`)

All integer fields are big-endian (network byte order). Maximum packet size is `122` bytes to avoid IP fragmentation.

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | ASCII `KDD1` (`0x4B 0x44 0x44 0x31`) |
| `4` | `1` | `msg_type` | `0x01` = `ANNOUNCE`, `0x02` = `PROBE`, `0x03` = `GOODBYE` |
| `5` | `1` | `flags` | Bit `0`: `TLS13_REQUIRED` (must be `1`), Bit `1`: `SUPPORTS_RESUME` (`1`) |
| `6` | `2` | `transfer_port` | Bound TCP/TLS listening port (default `53319`) |
| `8` | `16` | `device_id` | Raw 16-byte UUIDv4 |
| `24` | `32` | `spki_sha256` | Raw SHA-256 of DER-encoded SubjectPublicKeyInfo |
| `56` | `1` | `platform` | `0x01` = Android, `0x02` = Windows |
| `57` | `1` | `name_len` | `N` in `0..64` |
| `58` | `N` | `display_name` | Sanitized UTF-8 string (control characters stripped) |

### 2.4 Timing and Pruning

- On foreground or share-sheet open: send `PROBE` immediately, then retry at `1s`, `2s`, `4s`; steady-state announce/probe interval while active is `10s`, background passive mode `30s` (or paused when receiver is off).
- On receiving `PROBE`: respond with unicast `ANNOUNCE` to sender IP:port or multicast/broadcast with `20..150 ms` jitter.
- On clean shutdown: broadcast `GOODBYE`.
- Peer liveness TTL: mark peer unreachable after `30s` without fresh `ANNOUNCE` or mDNS renewal; trusted peers remain visible in the Trust Store as offline.

---

## 3. Identity, TLS 1.3, TOFU, 6-Digit SAS, QR, and Pinning

### 3.1 Device Identity Certificate

Each installation generates a persistent **ECDSA P-256 (`secp256r1`)** keypair stored in platform-protected storage (Android Keystore / encrypted app storage; Windows CNG / DPAPI) and a self-signed X.509 v3 certificate:

- Subject Common Name (`CN`): `KitDrop-<short_device_id>`
- Subject Alternative Name (URI): `urn:kitdrop:device:<device_uuid>`
- Extended Key Usage: `id-kp-serverAuth`, `id-kp-clientAuth`
- Canonical Peer Fingerprint (`FP`): `SHA-256(DER(SubjectPublicKeyInfo))` (`32` bytes raw / `64` lowercase hex characters).
  - Kotlin / Android: `MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)`
  - .NET 8+ / Windows: `SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo())`

### 3.2 Mutual TLS 1.3 Handshake

1. TCP connection opens to peer port `53319`.
2. Both endpoints configure TLS 1.3 exclusively (`TLSv1.3` min and max) with ALPN `kitdrop/1`. Any attempt to negotiate TLS 1.2 or earlier terminates immediately.
3. Server requests a client certificate (`NeedClientAuth = true` / `ClientCertificateRequired = true`). Connections without a peer certificate fail at the TLS layer.
4. Custom certificate verification checks:
   - Peer certificate parses as valid X.509 v3, self-signature verifies against its embedded ECDSA P-256 public key, and certificate is within validity timestamps.
   - Peer `FP` is extracted for session binding and Trust Store evaluation.

### 3.3 Trust Store and TOFU + Key Pinning

The persistent Trust Store records each known peer keyed by `device_id`:

- `device_id`: 16-byte UUID
- `display_name`: last verified UTF-8 display name
- `pinned_fp`: 32-byte SPKI SHA-256
- `trust_state`: `TRUSTED_VERIFIED` or `UNVERIFIED`
- `verification_method`: `SAS_6DIGIT` or `QR_OOB`
- `auto_accept_policy`: `ALWAYS_ASK`, `TRUSTED_PEERS`, or `SESSION_ONLY`
- `session_expiry_utc`: optional timestamp for `SESSION_ONLY`

Pinning rules:

- **Known `device_id` with matching `pinned_fp`**: Identity authenticated immediately via mTLS 1.3; proceeds directly to `SESSION_ACTIVE`.
- **Known `device_id` with DIFFERENT `pinned_fp`**: **HARD SECURITY STOP (`ERR_FINGERPRINT_MISMATCH`)**. Never silently replace a pinned fingerprint under TOFU. Close transfer paths immediately, suppress auto-accept, and require explicit manual re-verification and pin replacement by the user.
- **Unknown `device_id` (first contact)**: Connection enters strict `TRUST_GATE` pairing state; `OFFER`, `ACCEPT`, and `CHUNK_DATA` frames MUST be rejected with `ERR_UNTRUSTED_PEER` until pairing verification completes.

### 3.4 6-Digit Short Authentication String (SAS)

Both sides exchange 32-byte CSPRNG nonces (`client_nonce` in `HELLO`, `server_nonce` in `HELLO_ACK`) over the mutual TLS 1.3 connection. Both peers then compute:

~~~text
sas_input  = "KitDrop-SAS-v1" || fp_client (32B) || fp_server (32B) || client_nonce (32B) || server_nonce (32B)
sas_digest = SHA-256(sas_input)
sas_u64    = uint64_big_endian(sas_digest[0..8])
sas_code   = format("%06d", sas_u64 % 1_000_000)
~~~

- Because `fp_client` and `fp_server` are extracted from the actual peer certificates observed on each side of the TLS 1.3 connection, any active MITM proxy substituting keys causes `sas_code` to diverge on the two screens.
- Both users visually compare the 6-digit code and confirm (`PAIR_REQUEST` / `PAIR_RESPONSE`). Only when both confirm does each peer pin the other's `spki_sha256` in its Trust Store.

### 3.5 QR Code Out-of-Band Pairing

A device may render a QR payload encoding its authentic fingerprint and a single-use 16-byte CSPRNG pairing token (`pair_token`):

~~~text
kitdrop://pair?v=1&id=<device_uuid>&fp=<64_hex_spki_sha256>&host=<ip>&port=53319&token=<32_hex>&name=<percent_encoded_utf8>
~~~

1. Scanning peer extracts `pinned_fp` and `pair_token` out-of-band.
2. Scanning peer dials `host:port` over TLS 1.3 and asserts the server certificate's SPKI SHA-256 matches `pinned_fp` before sending `HELLO`.
3. Scanning peer sends `PAIR_REQUEST` (`method = QR_OOB`, `qr_token = pair_token`).
4. Displaying peer validates `pair_token` is active and unexpired (TTL `120s`, single use), records the scanner's `spki_sha256` from the TLS session, and returns `PAIR_RESPONSE(ACCEPTED)`.
5. Both peers persist `TRUSTED_VERIFIED` pins in their Trust Store.

---

## 4. Auto-Accept Policies

Receiver evaluates `OFFER` against local policy before responding with `ACCEPT` or `DECLINE`:

| Policy | Scope | Requirements & Guardrails |
| --- | --- | --- |
| `ALWAYS_ASK` (Default) | All peers | User must explicitly approve every `OFFER` in UI before any chunk is received. |
| `TRUSTED_PEERS` | Pinned `TRUSTED_VERIFIED` peers only | Automatically accepts incoming `OFFER` if peer `pinned_fp` matches Trust Store, total batch size fits configured storage quota and free disk space, and all filenames pass sanitization. |
| `SESSION_ONLY` | Single pinned peer for bounded window | Enabled explicitly by user for up to `10 minutes` (or active transfer batch); automatically reverts to `ALWAYS_ASK` on timer expiry or application restart. |

Mandatory invariants across all policies:

1. Unverified or first-time peers NEVER qualify for auto-accept.
2. Fingerprint mismatch immediately disables auto-accept and terminates the session.
3. Auto-accept NEVER bypasses path traversal validation, filename sanitization, disk quota enforcement, or SHA-256 verification.

---

## 5. Binary Framing Protocol (TLS 1.3 on Port `53319`)

Every message on the TLS 1.3 stream is length-prefixed with a fixed **12-byte big-endian header**.

### 5.1 Frame Header Layout (12 Bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `2` | `magic` | `0x4B 0x44` (`"KD"`) |
| `2` | `1` | `version` | `0x01` |
| `3` | `1` | `frame_type` | Frame opcode (`uint8`) |
| `4` | `1` | `flags` | Bitmask (frame-specific flags; unused bits `0`) |
| `5` | `3` | `reserved` | `0x00 0x00 0x00` |
| `8` | `4` | `payload_len` | Unsigned big-endian `uint32` (`0 <= payload_len <= 2,162,688`) |

If `magic != 0x4B44`, `version != 0x01`, or `payload_len > 2,162,688`, the receiver sends `ERROR` (if stream writable) and immediately closes the TLS connection.

### 5.2 Frame Opcodes

| Code | Name | Direction | Payload Fields (Big-Endian) |
| --- | --- | --- | --- |
| `0x01` | `HELLO` | Client -> Server | `version[1]`, `platform[1]`, `capabilities[4]`, `device_id[16]`, `client_nonce[32]`, `name_len[1]`, `display_name[name_len]` |
| `0x02` | `HELLO_ACK` | Server -> Client | `version[1]`, `platform[1]`, `capabilities[4]`, `device_id[16]`, `server_nonce[32]`, `trust_status[1]`, `name_len[1]`, `display_name[name_len]` |
| `0x03` | `PAIR_REQUEST` | Client <-> Server | `method[1]` (`1=SAS, 2=QR`), `action[1]` (`1=CONFIRM, 2=REJECT`), `token_len[1]`, `token[token_len]` |
| `0x04` | `PAIR_RESPONSE` | Client <-> Server | `status[1]` (`1=ACCEPTED, 2=REJECTED, 3=EXPIRED`), `reason_code[2]` |
| `0x10` | `OFFER` | Sender -> Receiver | `transfer_id[16]`, `total_bytes[8]`, `file_count[4]`, repeated `file_count` entries: (`file_id[4]`, `size_bytes[8]`, `mtime_ms[8]`, `file_sha256[32]`, `path_len[2]`, `rel_path[path_len]`) |
| `0x11` | `ACCEPT` | Receiver -> Sender | `transfer_id[16]`, `accepted_count[4]`, repeated `accepted_count` entries: (`file_id[4]`, `resume_offset[8]`, `prefix_sha256[32]`) |
| `0x12` | `DECLINE` | Receiver -> Sender | `transfer_id[16]`, `reason_code[2]` |
| `0x20` | `CHUNK_DATA` | Sender -> Receiver | `transfer_id[16]`, `file_id[4]`, `offset[8]`, `data_len[4]`, `chunk_sha256[32]`, `data[data_len]` (`flags` bit `0`: `TRUNCATE_PART`) |
| `0x21` | `CHUNK_ACK` | Receiver -> Sender | `transfer_id[16]`, `file_id[4]`, `acked_offset[8]`, `status[1]` (`0=OK, 1=CHUNK_HASH_MISMATCH, 2=IO_ERROR`) |
| `0x22` | `FILE_COMPLETE` | Sender -> Receiver | `transfer_id[16]`, `file_id[4]`, `total_bytes[8]`, `file_sha256[32]` |
| `0x23` | `FILE_VERIFIED` | Receiver -> Sender | `transfer_id[16]`, `file_id[4]`, `status[1]` (`0=VERIFIED_OK, 1=SHA256_MISMATCH, 2=IO_ERROR`) |
| `0x30` | `TRANSFER_COMPLETE` | Receiver -> Sender | `transfer_id[16]`, `verified_files[4]`, `failed_files[4]` |
| `0x31` | `CANCEL` | Either -> Peer | `transfer_id[16]`, `reason_code[2]` |
| `0x32` | `PING` | Either -> Peer | `nonce[8]` |
| `0x33` | `PONG` | Either -> Peer | `nonce[8]` |
| `0x7F` | `ERROR` | Either -> Peer | `error_code[2]`, `msg_len[2]`, `message_utf8[msg_len]` |

### 5.3 Canonical Error Codes

| Code | Constant | Meaning |
| --- | --- | --- |
| `0x0001` | `ERR_PROTOCOL_VERSION` | Unsupported frame or protocol version |
| `0x0002` | `ERR_FRAME_MALFORMED` | Invalid magic, truncated frame, or invalid encoding |
| `0x0003` | `ERR_FRAME_TOO_LARGE` | `payload_len` exceeds `2,162,688` bytes |
| `0x0004` | `ERR_UNEXPECTED_STATE` | Frame invalid for current session/transfer state |
| `0x0010` | `ERR_UNTRUSTED_PEER` | Transfer attempted prior to peer verification |
| `0x0011` | `ERR_FINGERPRINT_MISMATCH` | Known `device_id` presented unexpected SPKI SHA-256 |
| `0x0012` | `ERR_PAIRING_FAILED` | SAS rejected or QR token invalid/expired |
| `0x0020` | `ERR_INVALID_PATH` | Unsafe relative path or traversal attempt in `OFFER` |
| `0x0021` | `ERR_INSUFFICIENT_SPACE` | Receiver lacks disk space or quota for batch |
| `0x0022` | `ERR_CHUNK_DIGEST_MISMATCH` | `CHUNK_DATA` payload failed `chunk_sha256` verification |
| `0x0023` | `ERR_FILE_DIGEST_MISMATCH` | `.part` file failed final `file_sha256` verification |
| `0x0024` | `ERR_USER_DECLINED` | Receiver declined incoming transfer offer |
| `0x0025` | `ERR_USER_CANCELLED` | Active transfer cancelled by sender or receiver |

---

## 6. Chunking, `.part` Staging, Resume, and SHA-256 Verification

### 6.1 Path Sanitization and Containment

Before creating any `.part` staging file, the receiver validates every `rel_path` in `OFFER`:

1. Must be valid non-empty UTF-8 (NFC normalized), `<= 1024` bytes, free of NUL and ASCII control characters (`0x00..0x1F`, `0x7F`).
2. Must not contain backslashes (`\`), drive prefixes (`:`), or leading `/`.
3. Split on `/` into path segments; reject if any segment is empty, `.`, `..`, ends with `.` or space, contains Windows-illegal characters (`< > : " / \ | ? *`), or matches reserved Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extensions).
4. Reject paths ending in `.part` or `.kdmeta`.
5. Resolve canonical destination path under `receive_root` and verify strict containment (`resolved.is_relative_to(receive_root)`), rejecting any pre-existing symlink component inside `receive_root`.

### 6.2 Chunking Rules

- Sender splits each accepted file (`size_bytes > 0`) into contiguous chunks of `2,097,152` bytes (`2 MiB`), with the final chunk containing `1..2,097,152` remaining bytes.
- Sender computes `chunk_sha256 = SHA-256(data)` for every chunk before writing `CHUNK_DATA`.
- For zero-byte files (`size_bytes == 0`), Sender omits `CHUNK_DATA` and immediately sends `FILE_COMPLETE` with `file_sha256 = SHA-256(empty) = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

### 6.3 Atomic `.part` Staging and Verified Resume

1. Staging files are written to `<sanitized_target>.part` accompanied by local metadata `<sanitized_target>.part.kdmeta` containing `{ transfer_id, file_sha256, total_size, verified_offset, prefix_sha256 }`.
2. **Resume negotiation in `ACCEPT`**:
   - If `<target>.part` and `<target>.part.kdmeta` exist AND `kdmeta.file_sha256 == offered.file_sha256` AND `kdmeta.total_size == offered.size_bytes` AND `0 < kdmeta.verified_offset <= disk_part_length <= offered.size_bytes`:
     - Receiver truncates any unverified trailing bytes beyond `kdmeta.verified_offset` (which is always aligned to a `2 MiB` chunk boundary), verifies `SHA-256(part[0..verified_offset]) == kdmeta.prefix_sha256`, and sends `resume_offset = verified_offset` with `prefix_sha256` in `ACCEPT`.
   - Otherwise, Receiver truncates or creates a fresh `0`-byte `.part` file and sends `resume_offset = 0` with `prefix_sha256 = 0x00 * 32`.
3. **Sender resume validation**:
   - When `resume_offset > 0`, Sender computes `SHA-256(source[0..resume_offset])`.
   - If it matches `ACCEPT.prefix_sha256`, Sender starts streaming `CHUNK_DATA` at `offset = resume_offset`.
   - If it mismatches, Sender resets `offset = 0` and sets `FLAG_TRUNCATE_PART` (`flags |= 0x01`) on the first `CHUNK_DATA` frame so Receiver truncates `<target>.part` to `0` before writing.
4. **Per-chunk verification and write**:
   - Receiver verifies `chunk.offset == expected_offset` (unless `FLAG_TRUNCATE_PART` with `offset == 0`) and `SHA-256(chunk.data) == chunk.chunk_sha256`.
   - Only after digest match does Receiver write `chunk.data` to `<target>.part`, update `kdmeta.verified_offset`, and send `CHUNK_ACK(OK, offset + data_len)`.
   - On digest mismatch, Receiver discards the chunk, sends `CHUNK_ACK(CHUNK_HASH_MISMATCH, expected_offset)`, and terminates the file transfer (`FAILED`).

### 6.4 Full-File SHA-256 Verification and Promotion

Upon receiving `FILE_COMPLETE`:

1. Receiver verifies `total_bytes_written == offered.size_bytes == FILE_COMPLETE.total_bytes` and `FILE_COMPLETE.file_sha256 == offered.file_sha256`.
2. Receiver flushes and fsyncs `<target>.part`, then streams the full `.part` file from offset `0` to `size_bytes` to compute the whole-file `SHA-256`.
3. **On match**:
   - Resolve non-colliding final filename if `<target>` already exists (e.g., `name (1).ext`).
   - Atomically rename `<target>.part` to `<final_target>`.
   - Delete `<target>.part.kdmeta`.
   - Send `FILE_VERIFIED(VERIFIED_OK)`.
4. **On mismatch**:
   - Delete corrupted `<target>.part` and `<target>.part.kdmeta` so corrupted data can never be resumed.
   - Send `FILE_VERIFIED(SHA256_MISMATCH)`.

---

## 7. State Machines

### 7.1 Discovery and Trust State Machine

~~~text
+--------------+   mDNS/UDP    +----------------------+
| UNDISCOVERED | ------------> | DISCOVERED_UNTRUSTED |
+--------------+   ttl expired +----------------------+
       ^              |                    |
       +--------------+                    | TLS 1.3 + SAS or QR
                                           v
+----------------------+  key mismatch  +----------------+
| FINGERPRINT_MISMATCH | <------------- | TRUSTED_PINNED |
+----------------------+                +----------------+
~~~

- `DISCOVERED_UNTRUSTED` -> `PAIRING_PENDING` -> `TRUSTED_PINNED` requires explicit SAS 6-digit match or valid single-use QR token.
- `TRUSTED_PINNED` -> `FINGERPRINT_MISMATCH` occurs immediately if a peer presenting a known `device_id` fails SPKI SHA-256 pin comparison; requires explicit user re-pairing to clear.

### 7.2 Session State Machine (Port `53319`)

~~~text
IDLE -> TCP_CONNECTING -> TLS13_HANDSHAKE -> HELLO_EXCHANGE -> TRUST_GATE
                                                                  |
     +------------------------------------------------------------+
     | pinned & verified                        untrusted / pairing
     v                                                            v
SESSION_ACTIVE <-------------- PAIR_REQUEST / PAIR_RESPONSE --- PAIRING
     |
     +--> CLOSING -> CLOSED
~~~

- Any protocol violation, TLS version downgrade attempt, or `FINGERPRINT_MISMATCH` transitions directly to `CLOSING` -> `CLOSED` with error reporting.

### 7.3 Sender Transfer State Machine

~~~text
DRAFT -> CONNECTING -> OFFERING -> AWAITING_ACCEPT
                                       |
      +--------------------------------+----------------------------+
      | DECLINE                        | ACCEPT                     | CANCEL / IO_ERR
      v                                v                            v
  DECLINED                       TRANSFERRING                   CANCELLED / FAILED
                                       |
                                       | all files FILE_COMPLETE sent
                                       v
                                AWAITING_VERIFY -> COMPLETED (all VERIFIED_OK)
                                       |
                                       +--> FAILED (any SHA256_MISMATCH / error)
~~~

### 7.4 Receiver Transfer State Machine

~~~text
OFFER_RECEIVED -> POLICY_EVALUATION
                      |
      +---------------+------------------+
      | ALWAYS_ASK                       | auto-accept policy passed
      v                                  |
 AWAITING_USER --- DECLINE --> DECLINED  |
      |                                  |
      +----------- user approve ---------+
                                         v
                                   STAGING_INIT (validate paths, check .part resume)
                                         |
                                         v
                                 RECEIVING_CHUNKS (verify chunk_sha256, write .part)
                                         |
                                         v
                                 VERIFYING_SHA256 (full-file SHA-256 over .part)
                                         |
                  +----------------------+----------------------+
                  | match                                       | mismatch
                  v                                             v
           PROMOTING_PART (atomic rename, cleanup .kdmeta)    FAILED (purge .part)
                  |
                  v
              COMPLETED
~~~
