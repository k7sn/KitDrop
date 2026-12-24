# KitDrop Engineering Audit and Hardening Summary

Summary of reliability, security, and platform hardening fixes applied across Android (Kotlin), Windows (.NET 8+), and the shared TLS 1.3 binary transfer engine.

## 1. Android Hardening

| Area | Audit Finding | Fix Applied |
| --- | --- | --- |
| Doze & OEM Background Execution | Background LAN sockets (`53318`/`53319`) are throttled or torn down under Android Doze and aggressive OEM power managers (MIUI, OneUI, ColorOS). | Added `BatteryOptimizationHelper` (`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` permission + explicit Settings intent + OEM guidance), `START_STICKY` receiver restart mode, `30s` socket `soTimeout`, and `WifiNetworkMonitor` (`ConnectivityManager.NetworkCallback`). |
| Storage Access Framework (SAF) | Incoming OEM `DISPLAY_NAME` values can contain illegal characters or Windows reserved stems, and SAF destination writes lacked verified `.part` staging. | Hardened `ContentResolverPayloadSource.normalizeSafeFileName()` and added `SafDestinationManager` to stage and SHA-256-verify payloads in app storage before writing/promoting via `DocumentsContract`. |
| Dual-NIC Routing | Devices active on Cellular + Wi-Fi or VPN + Hotspot can route UDP `53318` probes/multicast over `rmnet` or `tun` interfaces instead of LAN NICs. | Added `LanInterfaceEnumerator` filtering loopback/down/tunnel interfaces and computing per-NIC subnet-directed broadcast addresses (`ip \| ~mask`). |

## 2. Windows Hardening

| Area | Audit Finding | Fix Applied |
| --- | --- | --- |
| Windows Defender Firewall | Inbound TCP `53319` and UDP `53318` packets are blocked on Windows profiles unless explicit rules exist. | Added `WindowsFirewallAdvisor` validating executable paths against command injection and generating exact `netsh advfirewall` rule commands. |
| NTFS Path Traversal | Long path segments (`> 255` UTF-16 chars) and NTFS directory junctions (`FileAttributes.ReparsePoint`) needed explicit rejection. | Hardened `PathSanitizer` (255-char segment cap, ADS `:`, reserved stems, illegal chars) and `PartFileManager` (`ReparsePoint` + `LinkTarget` checks). |
| Disk-Full Handling | Large `OFFER` batches were accepted before checking available space, and mid-transfer `ENOSPC` risked corrupting or deleting verified `.part` progress. | Added `DiskSpaceGuard` pre-flight check (with `64 MiB` safety reserve) returning `DECLINE(0x0021)` before allocation, plus `IsDiskFullException` handling preserving verified `.part` offsets for resume. |

## 3. Transport Backpressure, Deadlock Prevention, and Clock Skew

| Area | Audit Finding | Fix Applied |
| --- | --- | --- |
| Socket Backpressure & Deadlock | Unbounded pipelining risks full-duplex TCP deadlock while stop-and-wait limits LAN throughput; missing timeouts hang half-open Wi-Fi sockets. | Implemented a bounded `4`-chunk (`8 MiB`) pipelined window (`SemaphoreSlim` / `Semaphore` + concurrent full-duplex `ackReader` task), cancellation propagation on errors, `30s` read timeouts, and `PING`/`PONG` handling. |
| Certificate Clock Skew | Offline phones and PCs can differ by hours, causing premature `NotBefore`/`NotAfter` TLS failures. | Backdated newly issued self-signed certificates by `30 days` and enforced a `48h` clock-skew tolerance alongside strict ECDSA signature verification. |
| Wall-Clock Jumps | Wall-clock adjustments could corrupt `SESSION_ONLY` auto-accept windows and discovery TTL expiration. | Switched `TrustStore` session windows and `LanDiscoveryService` peer TTL checks to monotonic clock timestamps. |
