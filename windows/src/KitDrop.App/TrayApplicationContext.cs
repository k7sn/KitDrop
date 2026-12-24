using System.Drawing;
using KitDrop.Core.Protocol;
using KitDrop.Core.UI;

namespace KitDrop.App;

public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly DesktopUiController _controller;
    private readonly Control _uiInvoker;
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _trayIcon;
    private readonly DropzoneForm _dropzoneForm;

    public TrayApplicationContext(DesktopUiController controller)
    {
        _controller = controller;
        _uiInvoker = new Control();
        _ = _uiInvoker.Handle;

        _trayIcon = CreateFlatTrayIcon();
        _dropzoneForm = new DropzoneForm(_controller);
        _dropzoneForm.FormClosing += (_, e) =>
        {
            if (e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                _dropzoneForm.Hide();
            }
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add("Open Dropzone", null, (_, _) => _dropzoneForm.ShowSection(0));
        menu.Items.Add("Active Transfers", null, (_, _) => _dropzoneForm.ShowSection(1));
        menu.Items.Add("Settings", null, (_, _) => _dropzoneForm.ShowSection(2));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => ExitApplication());

        _notifyIcon = new NotifyIcon
        {
            Icon = _trayIcon,
            Text = "KitDrop (Offline LAN)",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _notifyIcon.DoubleClick += (_, _) => _dropzoneForm.ShowSection(0);

        _controller.ConfirmSasAsync = PromptSasOnUiThreadAsync;
        _controller.ConfirmOfferAsync = PromptOfferOnUiThreadAsync;
        _controller.StateChanged += () => MarshalToUi(() => _dropzoneForm.RefreshUi());
        _controller.NotificationRaised += evt => MarshalToUi(() =>
        {
            ToolTipIcon tip = evt.Kind == DesktopNotificationKind.Error ? ToolTipIcon.Error : ToolTipIcon.Info;
            _notifyIcon.ShowBalloonTip(4000, evt.Title, evt.Body, tip);
        });

        _controller.StartBackgroundServices();
    }

    private Task<bool> PromptSasOnUiThreadAsync(string peerName, string sas)
    {
        var tcs = new TaskCompletionSource<bool>();
        MarshalToUi(() =>
        {
            DialogResult res = MessageBox.Show(
                _dropzoneForm,
                $"Verify 6-digit SAS code for {peerName}:\n\n{sas}\n\nAccept pairing?",
                "KitDrop SAS Verification",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            tcs.TrySetResult(res == DialogResult.Yes);
        });
        return tcs.Task;
    }

    private Task<bool> PromptOfferOnUiThreadAsync(Guid _, string peerName, OfferPayload offer)
    {
        var tcs = new TaskCompletionSource<bool>();
        MarshalToUi(() =>
        {
            DialogResult res = MessageBox.Show(
                _dropzoneForm,
                $"Accept {offer.Files.Count} file(s) ({offer.TotalBytes} bytes) from {peerName}?",
                "Incoming KitDrop Transfer",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            tcs.TrySetResult(res == DialogResult.Yes);
        });
        return tcs.Task;
    }

    private void MarshalToUi(Action action)
    {
        if (_uiInvoker.IsDisposed) return;
        if (_uiInvoker.InvokeRequired) _uiInvoker.BeginInvoke(action);
        else action();
    }

    private void ExitApplication()
    {
        _notifyIcon.Visible = false;
        _controller.DisposeAsync().AsTask().GetAwaiter().GetResult();
        _dropzoneForm.Dispose();
        _notifyIcon.Dispose();
        _trayIcon.Dispose();
        _uiInvoker.Dispose();
        ExitThread();
    }

    private static Icon CreateFlatTrayIcon()
    {
        using var bmp = new Bitmap(16, 16);
        using var g = Graphics.FromImage(bmp);
        g.Clear(Color.FromArgb(15, 23, 42));
        using var pen = new Pen(Color.White, 1.5f);
        g.DrawRectangle(pen, 1, 1, 13, 13);
        g.DrawLine(pen, 5, 11, 5, 5);
        g.DrawLine(pen, 10, 5, 10, 11);
        return Icon.FromHandle(bmp.GetHicon());
    }
}
