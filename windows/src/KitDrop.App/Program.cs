using KitDrop.Core.Security;
using KitDrop.Core.UI;

namespace KitDrop.App;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);

        string dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "KitDrop");
        string receiveDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Downloads",
            "KitDrop");

        using DeviceIdentity identity = DeviceIdentity.LoadOrCreate(dataDir);
        var trustStore = new TrustStore(Path.Combine(dataDir, "trust_store.json"));
        var controller = new DesktopUiController(identity, trustStore, receiveDir);

        using var trayContext = new TrayApplicationContext(controller);
        Application.Run(trayContext);
    }
}
