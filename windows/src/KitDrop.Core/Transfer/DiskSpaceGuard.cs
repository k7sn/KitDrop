namespace KitDrop.Core.Transfer;

public static class DiskSpaceGuard
{
    public const long DefaultSafetyReserveBytes = 64L * 1024 * 1024;
    private const int HResultWinErrorDiskFull = unchecked((int)0x80070070);
    private const int HResultWinErrorHandleDiskFull = unchecked((int)0x80070027);
    private const int PosixErrnoNoSpace = 28;

    public static void EnsureSufficientSpace(
        string targetDirectory,
        ulong requiredTotalBytes,
        ulong alreadyStagedBytes = 0,
        long safetyReserveBytes = DefaultSafetyReserveBytes,
        Func<string, long>? availableBytesProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetDirectory);
        Directory.CreateDirectory(targetDirectory);

        long netAdditionalBytes = requiredTotalBytes > alreadyStagedBytes
            ? (long)Math.Min(requiredTotalBytes - alreadyStagedBytes, (ulong)long.MaxValue)
            : 0L;

        string fullDir = Path.GetFullPath(targetDirectory);
        long freeBytes = availableBytesProvider is not null
            ? availableBytesProvider(fullDir)
            : GetDriveAvailableBytes(fullDir);

        long neededWithReserve = netAdditionalBytes > long.MaxValue - safetyReserveBytes
            ? long.MaxValue
            : netAdditionalBytes + safetyReserveBytes;

        if (freeBytes < neededWithReserve)
        {
            throw new IOException(
                $"Insufficient disk space at '{fullDir}': available={freeBytes} bytes, required={neededWithReserve} bytes.",
                HResultWinErrorDiskFull);
        }
    }

    public static bool IsDiskFullException(IOException ex)
    {
        int hr = ex.HResult;
        if (hr == HResultWinErrorDiskFull || hr == HResultWinErrorHandleDiskFull || hr == PosixErrnoNoSpace)
        {
            return true;
        }
        string msg = ex.Message;
        return msg.Contains("not enough space", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("no space left", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("disk full", StringComparison.OrdinalIgnoreCase);
    }

    private static long GetDriveAvailableBytes(string fullDir)
    {
        string? root = Path.GetPathRoot(fullDir);
        if (string.IsNullOrWhiteSpace(root)) return long.MaxValue;
        return new DriveInfo(root).AvailableFreeSpace;
    }
}
