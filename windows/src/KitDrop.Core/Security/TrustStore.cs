using System.Text.Json;

namespace KitDrop.Core.Security;

public enum AutoAcceptPolicy { AlwaysAsk = 0, TrustedPeers = 1, SessionOnly = 2 }
public enum TrustEvaluation { Untrusted = 0, Trusted = 1, FingerprintMismatch = 2 }

public sealed record TrustEntry(
    string DeviceId,
    string DisplayName,
    string PinnedFingerprintHex,
    string VerifiedVia,
    AutoAcceptPolicy AutoAcceptPolicy,
    DateTimeOffset? SessionExpiryUtc,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc);

public sealed class TrustStore
{
    private readonly object _sync = new();
    private readonly string? _storagePath;
    private readonly TimeProvider _timeProvider;
    private readonly Dictionary<Guid, TrustEntry> _entries = new();
    private readonly Dictionary<Guid, (long StartTicks, TimeSpan Duration)> _monotonicSessions = new();

    public TrustStore(string? storagePath = null, TimeProvider? timeProvider = null)
    {
        _storagePath = storagePath;
        _timeProvider = timeProvider ?? TimeProvider.System;
        if (!string.IsNullOrWhiteSpace(_storagePath) && File.Exists(_storagePath))
        {
            var items = JsonSerializer.Deserialize<List<TrustEntry>>(File.ReadAllBytes(_storagePath));
            if (items is not null)
            {
                foreach (TrustEntry item in items)
                {
                    if (Guid.TryParse(item.DeviceId, out Guid id))
                    {
                        _entries[id] = item.AutoAcceptPolicy == AutoAcceptPolicy.SessionOnly
                            ? item with { AutoAcceptPolicy = AutoAcceptPolicy.AlwaysAsk, SessionExpiryUtc = null }
                            : item;
                    }
                }
            }
        }
    }

    public TrustEvaluation EvaluatePeer(Guid deviceId, string spkiSha256Hex)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(deviceId, out TrustEntry? entry)) return TrustEvaluation.Untrusted;
            return string.Equals(entry.PinnedFingerprintHex, spkiSha256Hex, StringComparison.OrdinalIgnoreCase)
                ? TrustEvaluation.Trusted
                : TrustEvaluation.FingerprintMismatch;
        }
    }

    public TrustEntry PinPeer(
        Guid deviceId,
        string displayName,
        string spkiSha256Hex,
        string verifiedVia,
        AutoAcceptPolicy policy = AutoAcceptPolicy.AlwaysAsk,
        TimeSpan? sessionDuration = null,
        bool allowReplaceMismatch = false)
    {
        string fp = spkiSha256Hex.ToLowerInvariant();
        DateTimeOffset now = _timeProvider.GetUtcNow();
        TimeSpan duration = sessionDuration ?? TimeSpan.FromMinutes(10);

        lock (_sync)
        {
            if (_entries.TryGetValue(deviceId, out TrustEntry? existing) &&
                !string.Equals(existing.PinnedFingerprintHex, fp, StringComparison.OrdinalIgnoreCase) &&
                !allowReplaceMismatch)
            {
                throw new InvalidOperationException($"Fingerprint mismatch for {deviceId}; explicit re-verification required.");
            }

            DateTimeOffset? exp = policy == AutoAcceptPolicy.SessionOnly ? now.Add(duration) : null;
            if (policy == AutoAcceptPolicy.SessionOnly)
            {
                _monotonicSessions[deviceId] = (_timeProvider.GetTimestamp(), duration);
            }
            else
            {
                _monotonicSessions.Remove(deviceId);
            }

            var updated = new TrustEntry(
                deviceId.ToString("D"),
                string.IsNullOrWhiteSpace(displayName) ? "KitDrop Peer" : displayName.Trim(),
                fp,
                verifiedVia,
                policy,
                exp,
                existing?.FirstSeenUtc ?? now,
                now);
            _entries[deviceId] = updated;
            Save();
            return updated;
        }
    }

    public bool ShouldAutoAccept(Guid deviceId, string spkiSha256Hex)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(deviceId, out TrustEntry? entry)) return false;
            if (!string.Equals(entry.PinnedFingerprintHex, spkiSha256Hex, StringComparison.OrdinalIgnoreCase)) return false;
            if (entry.AutoAcceptPolicy == AutoAcceptPolicy.TrustedPeers) return true;
            if (entry.AutoAcceptPolicy == AutoAcceptPolicy.SessionOnly)
            {
                if (_monotonicSessions.TryGetValue(deviceId, out (long StartTicks, TimeSpan Duration) session) &&
                    _timeProvider.GetElapsedTime(session.StartTicks) <= session.Duration)
                {
                    return true;
                }
                _monotonicSessions.Remove(deviceId);
                _entries[deviceId] = entry with { AutoAcceptPolicy = AutoAcceptPolicy.AlwaysAsk, SessionExpiryUtc = null };
                Save();
            }
            return false;
        }
    }

    private void Save()
    {
        if (string.IsNullOrWhiteSpace(_storagePath)) return;
        string? dir = Path.GetDirectoryName(_storagePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        string tmp = $"{_storagePath}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(_entries.Values.ToList(), new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, _storagePath, overwrite: true);
    }
}
