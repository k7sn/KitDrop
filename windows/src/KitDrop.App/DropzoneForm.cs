using System.Drawing;
using KitDrop.Core.Discovery;
using KitDrop.Core.Security;
using KitDrop.Core.UI;

namespace KitDrop.App;

public sealed class DropzoneForm : Form
{
    private static readonly Color BgSurface = Color.FromArgb(248, 250, 252);
    private static readonly Color CardSurface = Color.White;
    private static readonly Color BorderHairline = Color.FromArgb(203, 213, 225);
    private static readonly Color TextPrimary = Color.FromArgb(15, 23, 42);
    private static readonly Color TextMuted = Color.FromArgb(71, 85, 105);

    private readonly DesktopUiController _controller;
    private readonly Button _tabDropzone;
    private readonly Button _tabTransfers;
    private readonly Button _tabSettings;
    private readonly Panel _panelDropzone;
    private readonly Panel _panelTransfers;
    private readonly Panel _panelSettings;
    private readonly ComboBox _peerCombo;
    private readonly ListView _transferList;
    private readonly TextBox _receiveDirBox;
    private readonly ComboBox _policyCombo;
    private readonly Label _statusLabel;
    private List<DiscoveredPeer> _cachedPeers = new();

    public DropzoneForm(DesktopUiController controller)
    {
        _controller = controller;
        Text = "KitDrop";
        ClientSize = new Size(560, 400);
        MinimumSize = new Size(520, 360);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = BgSurface;
        ForeColor = TextPrimary;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;

        var navBar = new Panel { Dock = DockStyle.Top, Height = 44, BackColor = CardSurface, Padding = new Padding(12, 8, 12, 8) };
        _tabDropzone = CreateFlatTabButton("Dropzone", 12);
        _tabTransfers = CreateFlatTabButton("Transfers", 116);
        _tabSettings = CreateFlatTabButton("Settings", 220);
        _tabDropzone.Click += (_, _) => SwitchView(0);
        _tabTransfers.Click += (_, _) => SwitchView(1);
        _tabSettings.Click += (_, _) => SwitchView(2);
        navBar.Controls.AddRange(new Control[] { _tabDropzone, _tabTransfers, _tabSettings });
        navBar.Paint += (_, e) =>
        {
            using var pen = new Pen(BorderHairline);
            e.Graphics.DrawLine(pen, 0, navBar.Height - 1, navBar.Width, navBar.Height - 1);
        };

        _statusLabel = new Label
        {
            Dock = DockStyle.Bottom,
            Height = 28,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(12, 0, 12, 0),
            BackColor = CardSurface,
            ForeColor = TextMuted,
            Text = "TLS 1.3 port 53319 | mDNS + UDP 53318",
        };

        _panelDropzone = BuildDropzonePanel();
        _panelTransfers = BuildTransfersPanel();
        _panelSettings = BuildSettingsPanel();
        Controls.AddRange(new Control[] { _panelDropzone, _panelTransfers, _panelSettings, navBar, _statusLabel });

        _peerCombo = (ComboBox)_panelDropzone.Controls["peerCombo"]!;
        _transferList = (ListView)_panelTransfers.Controls["transferList"]!;
        _receiveDirBox = (TextBox)_panelSettings.Controls["receiveDirBox"]!;
        _policyCombo = (ComboBox)_panelSettings.Controls["policyCombo"]!;

        SwitchView(0);
        RefreshUi();
    }

    public void ShowSection(int index)
    {
        SwitchView(index);
        if (!Visible) Show();
        Activate();
    }

    public void RefreshUi()
    {
        _cachedPeers = _controller.GetPeers().ToList();
        object? selectedItem = _peerCombo.SelectedItem;
        _peerCombo.Items.Clear();
        foreach (DiscoveredPeer p in _cachedPeers)
        {
            _peerCombo.Items.Add($"{p.DisplayName} ({p.Address}:{p.TransferPort})");
        }
        if (_peerCombo.Items.Count > 0 && _peerCombo.SelectedIndex < 0)
        {
            _peerCombo.SelectedIndex = 0;
        }
        else if (selectedItem is not null && _peerCombo.Items.Contains(selectedItem))
        {
            _peerCombo.SelectedItem = selectedItem;
        }

        _transferList.BeginUpdate();
        _transferList.Items.Clear();
        foreach (DesktopTransferRow row in _controller.GetTransfers())
        {
            var lvi = new ListViewItem(row.FileName);
            lvi.SubItems.Add(row.PeerName);
            lvi.SubItems.Add(row.Direction);
            lvi.SubItems.Add($"{row.Fraction * 100:F0}%");
            lvi.SubItems.Add(row.RateText);
            lvi.SubItems.Add(row.EtaText);
            lvi.SubItems.Add(row.StateText);
            _transferList.Items.Add(lvi);
        }
        _transferList.EndUpdate();

        _receiveDirBox.Text = _controller.ReceiveDirectory;
        int targetPolicyIndex = (int)_controller.DefaultPolicy;
        if (_policyCombo.SelectedIndex != targetPolicyIndex && targetPolicyIndex >= 0 && targetPolicyIndex < _policyCombo.Items.Count)
        {
            _policyCombo.SelectedIndex = targetPolicyIndex;
        }
    }

    private Panel BuildDropzonePanel()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), BackColor = BgSurface };
        var peerLabel = new Label { Text = "Target Peer", Left = 16, Top = 14, Width = 90, ForeColor = TextMuted };
        var peerCombo = new ComboBox { Name = "peerCombo", Left = 110, Top = 10, Width = 310, DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat };
        var scanBtn = CreateFlatButton("Scan", 432, 9, 100, 28);
        scanBtn.Click += async (_, _) =>
        {
            _statusLabel.Text = "Scanning LAN via mDNS and UDP 53318";
            await _controller.ScanNetworkAsync();
            RefreshUi();
            _statusLabel.Text = $"Found {_cachedPeers.Count} peer(s)";
        };

        var dropTarget = new Panel
        {
            Left = 16,
            Top = 52,
            Width = 516,
            Height = 200,
            BackColor = CardSurface,
            AllowDrop = true,
        };
        dropTarget.Paint += (_, e) =>
        {
            using var pen = new Pen(BorderHairline, 1);
            e.Graphics.DrawRectangle(pen, 0, 0, dropTarget.Width - 1, dropTarget.Height - 1);
        };
        var dropHint = new Label
        {
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            ForeColor = TextMuted,
            Text = "Drop files here to send over mutual TLS 1.3",
        };
        dropTarget.Controls.Add(dropHint);
        dropTarget.DragEnter += (_, e) =>
        {
            if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy;
        };
        dropTarget.DragDrop += async (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
            {
                await SendPathsAsync(files);
            }
        };

        var browseBtn = CreateFlatButton("Browse Files", 16, 266, 130, 30);
        browseBtn.Click += async (_, _) =>
        {
            using var dlg = new OpenFileDialog { Multiselect = true, Title = "Select files to send via KitDrop" };
            if (dlg.ShowDialog(this) == DialogResult.OK && dlg.FileNames.Length > 0)
            {
                await SendPathsAsync(dlg.FileNames);
            }
        };

        panel.Controls.AddRange(new Control[] { peerLabel, peerCombo, scanBtn, dropTarget, browseBtn });
        return panel;
    }

    private Panel BuildTransfersPanel()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), BackColor = BgSurface };
        var list = new ListView
        {
            Name = "transferList",
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true,
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = CardSurface,
        };
        list.Columns.Add("File", 130);
        list.Columns.Add("Peer", 90);
        list.Columns.Add("Direction", 70);
        list.Columns.Add("Done", 48);
        list.Columns.Add("Rate", 75);
        list.Columns.Add("ETA", 52);
        list.Columns.Add("Status", 72);
        panel.Controls.Add(list);
        return panel;
    }

    private Panel BuildSettingsPanel()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), BackColor = BgSurface };
        var idLbl = new Label { Left = 16, Top = 16, Width = 110, Text = "Device ID", ForeColor = TextMuted };
        var idBox = new TextBox { Left = 132, Top = 13, Width = 400, ReadOnly = true, BorderStyle = BorderStyle.FixedSingle, BackColor = CardSurface, Text = _controller.Identity.DeviceId.ToString("D") };

        var fpLbl = new Label { Left = 16, Top = 48, Width = 110, Text = "SPKI SHA-256", ForeColor = TextMuted };
        var fpBox = new TextBox { Left = 132, Top = 45, Width = 400, ReadOnly = true, BorderStyle = BorderStyle.FixedSingle, BackColor = CardSurface, Text = _controller.Identity.FingerprintHex };

        var rxLbl = new Label { Left = 16, Top = 84, Width = 110, Text = "Save Folder", ForeColor = TextMuted };
        var rxBox = new TextBox { Name = "receiveDirBox", Left = 132, Top = 81, Width = 310, ReadOnly = true, BorderStyle = BorderStyle.FixedSingle, BackColor = CardSurface, Text = _controller.ReceiveDirectory };
        var rxBtn = CreateFlatButton("Change", 448, 80, 84, 25);
        rxBtn.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { SelectedPath = _controller.ReceiveDirectory };
            if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
            {
                _controller.ReceiveDirectory = dlg.SelectedPath;
                rxBox.Text = dlg.SelectedPath;
            }
        };

        var polLbl = new Label { Left = 16, Top = 120, Width = 110, Text = "Auto-Accept", ForeColor = TextMuted };
        var polCombo = new ComboBox { Name = "policyCombo", Left = 132, Top = 117, Width = 220, DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat };
        polCombo.Items.AddRange(new object[] { "AlwaysAsk", "TrustedPeers", "SessionOnly" });
        polCombo.SelectedIndex = 0;
        polCombo.SelectedIndexChanged += (_, _) =>
        {
            _controller.DefaultPolicy = polCombo.SelectedIndex switch
            {
                1 => AutoAcceptPolicy.TrustedPeers,
                2 => AutoAcceptPolicy.SessionOnly,
                _ => AutoAcceptPolicy.AlwaysAsk,
            };
        };

        var defaultsLbl = new Label
        {
            Left = 16,
            Top = 164,
            Width = 516,
            Height = 48,
            ForeColor = TextMuted,
            Text = "Defaults: TLS 1.3 port 53319 | mDNS + UDP 53318 | 2 MiB chunks | .part resume + SHA-256",
        };

        panel.Controls.AddRange(new Control[] { idLbl, idBox, fpLbl, fpBox, rxLbl, rxBox, rxBtn, polLbl, polCombo, defaultsLbl });
        return panel;
    }

    private async Task SendPathsAsync(string[] paths)
    {
        if (_peerCombo.SelectedIndex < 0 || _peerCombo.SelectedIndex >= _cachedPeers.Count)
        {
            _statusLabel.Text = "Select or scan for a target peer before sending.";
            return;
        }
        DiscoveredPeer target = _cachedPeers[_peerCombo.SelectedIndex];
        SwitchView(1);
        try
        {
            await _controller.SendFilesToPeerAsync(target, paths);
            _statusLabel.Text = $"Sent {paths.Length} file(s) to {target.DisplayName}";
        }
        catch (Exception ex)
        {
            _statusLabel.Text = $"Send error: {ex.Message}";
        }
    }

    private void SwitchView(int idx)
    {
        _panelDropzone.Visible = idx == 0;
        _panelTransfers.Visible = idx == 1;
        _panelSettings.Visible = idx == 2;
    }

    private static Button CreateFlatTabButton(string text, int left) => CreateFlatButton(text, left, 8, 96, 28);

    private static Button CreateFlatButton(string text, int left, int top, int width, int height)
    {
        var btn = new Button
        {
            Text = text,
            Left = left,
            Top = top,
            Width = width,
            Height = height,
            FlatStyle = FlatStyle.Flat,
            BackColor = CardSurface,
            ForeColor = TextPrimary,
        };
        btn.FlatAppearance.BorderSize = 1;
        btn.FlatAppearance.BorderColor = BorderHairline;
        return btn;
    }
}
