using System.Text;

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
            if (segment.Length > 255)
            {
                throw new ArgumentException("Path segment exceeds 255 characters.", nameof(rawPath));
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
