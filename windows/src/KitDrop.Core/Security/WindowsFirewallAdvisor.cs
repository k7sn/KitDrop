using KitDrop.Core.Protocol;

namespace KitDrop.Core.Security;

public static class WindowsFirewallAdvisor
{
    public static IReadOnlyList<string> BuildNetshRuleCommands(
        string executablePath,
        ushort tcpPort = ProtocolConstants.TransferTcpPort,
        ushort udpPort = ProtocolConstants.DiscoveryUdpPort)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            throw new ArgumentException("Executable path must not be empty.", nameof(executablePath));
        }
        if (executablePath.IndexOfAny(new[] { '"', '\r', '\n', '\0', '&', '|', '>', '<', ';', '`' }) >= 0)
        {
            throw new ArgumentException("Executable path contains disallowed shell characters.", nameof(executablePath));
        }
        if (tcpPort == 0 || udpPort == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(tcpPort), "Ports must be non-zero.");
        }

        string fullExe = Path.GetFullPath(executablePath);
        return new[]
        {
            $"netsh advfirewall firewall add rule name=\"KitDrop TLS Transfer (TCP {tcpPort})\" dir=in action=allow program=\"{fullExe}\" protocol=TCP localport={tcpPort} profile=private,domain",
            $"netsh advfirewall firewall add rule name=\"KitDrop Discovery (UDP {udpPort})\" dir=in action=allow program=\"{fullExe}\" protocol=UDP localport={udpPort} profile=private,domain",
        };
    }

    public static string FormatFirewallGuidance(string executablePath)
    {
        IReadOnlyList<string> commands = BuildNetshRuleCommands(executablePath);
        return string.Join(Environment.NewLine, commands);
    }
}
