using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Controls;
using Passw0rd.Core;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Services;

/// <summary>KeePass databases: creating one, changing its key (password, key file, YubiKey), and its
/// encryption settings (KeePassXC's decryption time, or cipher and KDF by hand).</summary>
internal static class KeePassDialogs
{
    /// <summary>A YubiKey slot as the core wants it (serial 0: the only key connected).</summary>
    public static HardwareKeyRef? Slot(int slot) => slot is 1 or 2 ? new HardwareKeyRef { Serial = 0, Slot = (uint)slot } : null;

    public static bool IsKeePassPath(string path)
        => path.EndsWith(FilePickers.KeePassExtension, StringComparison.OrdinalIgnoreCase);

    private const string YubiKeyHelp = "Use a slot set up for HMAC-SHA1 challenge-response (YubiKey Manager › Applications › OTP), as KeePassXC does. The same key and slot then open the database in KeePassXC.";

    /// <summary>A key-file chooser: none, an existing file, or a new one written on confirm.</summary>
    internal sealed class KeyFilePicker
    {
        public readonly StackPanel Panel = new() { Spacing = 6 };
        private readonly ComboBox _mode = new() { Header = "Key file", HorizontalAlignment = HorizontalAlignment.Stretch };
        private readonly TextBlock _path = new() { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
        private readonly bool _offerKeep;

        public KeyFilePicker(string suggestedName, bool offerKeep)
        {
            _offerKeep = offerKeep;
            _path.Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"];
            if (offerKeep)
                _mode.Items.Add("Keep the current key file (if any)");
            _mode.Items.Add("No key file");
            _mode.Items.Add("Use an existing key file…");
            _mode.Items.Add("Create a new key file…");
            _mode.SelectedIndex = 0;
            _mode.SelectionChanged += async (_, _) => await OnModeAsync(suggestedName);
            Panel.Children.Add(_mode);
            Panel.Children.Add(_path);
        }

        private int Mode => _mode.SelectedIndex - (_offerKeep ? 1 : 0);

        /// <summary>The chosen file; for a new one, where it will be written.</summary>
        public string? Path { get; private set; }

        public bool CreateNew => Mode == 2 && Path is not null;

        public bool Keep => _offerKeep && _mode.SelectedIndex == 0;

        public bool Remove => Mode == 0;

        private async Task OnModeAsync(string suggestedName)
        {
            Path = Mode switch
            {
                1 => await FilePickers.OpenKeyFileAsync(),
                2 => await FilePickers.NewKeyFileAsync(suggestedName),
                _ => null,
            };
            if (Path is not null && Mode == 2 && File.Exists(Path) && new FileInfo(Path).Length == 0)
                File.Delete(Path); // Placeholder some pickers create; the core never overwrites.
            if (Mode is 1 or 2 && Path is null)
            {
                _mode.SelectedIndex = 0;
                return;
            }
            _path.Text = Path is null ? "" : (Mode == 2 ? "Will be created: " : "") + Path;
            _path.Visibility = Path is null ? Visibility.Collapsed : Visibility.Visible;
        }

        /// <summary>Writes a new key file before it is used.</summary>
        public async Task PrepareAsync()
        {
            if (CreateNew && Path is not null && !File.Exists(Path))
                await App.Core.GenerateKeyFileAsync(Path);
        }
    }

    internal static ComboBox YubiKeyBox(bool offerKeep)
    {
        var box = new ComboBox { Header = "YubiKey", HorizontalAlignment = HorizontalAlignment.Stretch };
        if (offerKeep)
            box.Items.Add("Keep the current setting");
        box.Items.Add("No YubiKey");
        box.Items.Add("Slot 1 (challenge-response)");
        box.Items.Add("Slot 2 (challenge-response)");
        box.SelectedIndex = 0;
        ToolTipService.SetToolTip(box, YubiKeyHelp);
        return box;
    }

    // ---- Encryption settings (KeePassXC's "Encryption Settings": decryption time, or by hand) ----

    /// <summary>KeePassXC's range and default for the decryption time.</summary>
    private const uint MinDecryptionMs = 100, MaxDecryptionMs = 5000;
    internal const uint DefaultDecryptionMs = 1000;

    /// <summary>KeePassXC asks before saving more Argon2 rounds or fewer AES-KDF rounds than these.</summary>
    private const double ExcessiveArgon2Rounds = 10_000, WeakAesRounds = 100_000;

    /// <summary>"1.5 s", "300 ms".</summary>
    public static string Duration(uint ms) => ms < 1000
        ? $"{ms} ms"
        : (ms / 1000.0).ToString("0.#", System.Globalization.CultureInfo.CurrentCulture) + " s";

    private static readonly string[] CipherNames = ["AES 256-bit", "Twofish 256-bit", "ChaCha20 256-bit"];
    private static readonly string[] KdfNames = ["Argon2id", "Argon2d", "AES-KDF"];

    /// <summary>For the settings card: "AES 256-bit · Argon2id, 64 MiB, 20 rounds, 2 threads · Opens in about 1 s on this PC".</summary>
    public static string Describe(KdbxEncryption e)
    {
        var cipher = (int)e.Cipher < CipherNames.Length ? CipherNames[(int)e.Cipher] : "Unknown cipher";
        var kdf = (int)e.Kdf < KdfNames.Length ? KdfNames[(int)e.Kdf] : "Unknown KDF";
        var parameters = e.Kdf == KdbxKdf.Aes
            ? $"{kdf}, {e.Rounds:N0} rounds"
            : $"{kdf}, {e.MemoryMib} MiB, {e.Rounds:N0} rounds, {e.Parallelism} threads";
        var time = e.DecryptionTimeMs > 0
            ? $"Opens in about {Duration(e.DecryptionTimeMs)} on this PC"
            : "Set by hand";
        return $"{cipher} · {parameters} · {time}";
    }

    /// <summary>A slider for the decryption time (0.1 s steps), with its value shown beside the header.</summary>
    internal static (Slider Slider, FrameworkElement View) DecryptionTimeSlider(uint ms)
    {
        var value = new TextBlock { Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"] };
        var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        header.Children.Add(new TextBlock { Text = "Decryption time" });
        header.Children.Add(value);
        var slider = new Slider
        {
            Minimum = MinDecryptionMs / 100,
            Maximum = MaxDecryptionMs / 100,
            StepFrequency = 1,
            TickFrequency = 10,
            TickPlacement = Microsoft.UI.Xaml.Controls.Primitives.TickPlacement.Outside,
            Value = Math.Clamp(ms, MinDecryptionMs, MaxDecryptionMs) / 100,
            IsThumbToolTipEnabled = false,
        };
        AutomationProperties.SetName(slider, "Decryption time");
        void Show() => value.Text = Duration(Milliseconds(slider));
        slider.ValueChanged += (_, _) => Show();
        Show();
        var view = new StackPanel { Spacing = 4 };
        view.Children.Add(header);
        view.Children.Add(slider);
        var scale = new Grid();
        scale.Children.Add(new TextBlock { Text = Duration(MinDecryptionMs), Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"] });
        scale.Children.Add(new TextBlock { Text = Duration(MaxDecryptionMs), Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"], HorizontalAlignment = HorizontalAlignment.Right });
        view.Children.Add(scale);
        return (slider, view);
    }

    internal static uint Milliseconds(Slider slider) => (uint)Math.Round(slider.Value) * 100;

    private static TextBlock Note(string text) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
    };

    /// <summary>Vault settings › Encryption settings. Returns the new settings, or null if nothing changed.</summary>
    public static async Task<KdbxEncryption?> EncryptionAsync(VaultInfo vault, KdbxEncryption current)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(current);
        KdbxEncryption? saved = null;

        // Basic: the decryption time (KeePassXC opens here when the database has one).
        var (slider, sliderView) = DecryptionTimeSlider(current.DecryptionTimeMs > 0 ? current.DecryptionTimeMs : DefaultDecryptionMs);
        var basic = new StackPanel { Spacing = 12 };
        basic.Children.Add(Note(
            "How long opening this database should take on this PC. Longer makes guessing the master password slower too. "
            + "Passw0rd measures how many rounds of the key derivation function take that long here and keeps the function, its memory and threads. "
            + "Phones and older PCs can take several times as long."));
        basic.Children.Add(sliderView);

        // Advanced: everything by hand.
        var cipher = new ComboBox { Header = "Encryption algorithm", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (var c in CipherNames)
            cipher.Items.Add(c);
        cipher.SelectedIndex = (int)current.Cipher < CipherNames.Length ? (int)current.Cipher : 0;
        var kdf = new ComboBox { Header = "Key derivation function", HorizontalAlignment = HorizontalAlignment.Stretch };
        kdf.Items.Add("Argon2id (recommended)");
        kdf.Items.Add("Argon2d");
        kdf.Items.Add("AES-KDF");
        kdf.SelectedIndex = (int)current.Kdf < KdfNames.Length ? (int)current.Kdf : 0;
        var rounds = new NumberBox { Header = "Transform rounds", Minimum = 1, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact, HorizontalAlignment = HorizontalAlignment.Stretch };
        rounds.NumberFormatter = new Windows.Globalization.NumberFormatting.DecimalFormatter { FractionDigits = 0, IsGrouped = true };
        var benchmark = new Button { Content = "Benchmark " + Duration(DefaultDecryptionMs), VerticalAlignment = VerticalAlignment.Bottom };
        ToolTipService.SetToolTip(benchmark, "Sets the rounds that take " + Duration(DefaultDecryptionMs) + " on this PC with these settings.");
        var benchmarking = new ProgressRing { IsActive = false, Width = 20, Height = 20, VerticalAlignment = VerticalAlignment.Bottom, Margin = new Thickness(0, 0, 0, 6) };
        var roundsRow = new Grid { ColumnSpacing = 8 };
        roundsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        roundsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        roundsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        roundsRow.Children.Add(rounds);
        Grid.SetColumn(benchmark, 1);
        roundsRow.Children.Add(benchmark);
        Grid.SetColumn(benchmarking, 2);
        roundsRow.Children.Add(benchmarking);
        var memory = new NumberBox { Header = "Memory usage (MiB)", Minimum = 1, Maximum = 2048, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact, HorizontalAlignment = HorizontalAlignment.Stretch };
        var threads = new NumberBox { Header = "Parallelism (threads)", Minimum = 1, Maximum = 64, SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact, HorizontalAlignment = HorizontalAlignment.Stretch };
        var argon = new Grid { ColumnSpacing = 12 };
        argon.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        argon.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        argon.Children.Add(memory);
        Grid.SetColumn(threads, 1);
        argon.Children.Add(threads);
        var compressed = new CheckBox { Content = "Compress the database (gzip)", IsChecked = current.Compressed };
        var warning = new InfoBar { Severity = InfoBarSeverity.Warning, IsClosable = false };
        var advanced = new StackPanel { Spacing = 12 };
        advanced.Children.Add(cipher);
        advanced.Children.Add(kdf);
        advanced.Children.Add(roundsRow);
        advanced.Children.Add(argon);
        advanced.Children.Add(compressed);
        advanced.Children.Add(Note(current.FormatVersion is "" or "4.1"
            ? "Saved as KDBX 4.1, which KeePass 2.48+, KeePassXC 2.7+ and their ports open."
            : $"This file is KDBX {current.FormatVersion}; Passw0rd saves it as KDBX 4.1, which KeePass 2.48+, KeePassXC 2.7+ and their ports open."));
        advanced.Children.Add(warning);

        bool IsArgon(int index) => index is 0 or 1;
        void ShowKdf() => argon.Visibility = IsArgon(kdf.SelectedIndex) ? Visibility.Visible : Visibility.Collapsed;
        void LoadCurrent()
        {
            rounds.Value = current.Rounds;
            memory.Value = current.Kdf == KdbxKdf.Aes ? 64 : current.MemoryMib;
            threads.Value = current.Kdf == KdbxKdf.Aes ? Math.Min(Environment.ProcessorCount, 4) : current.Parallelism;
        }
        async Task BenchmarkAsync()
        {
            if (double.IsNaN(memory.Value) || double.IsNaN(threads.Value))
                return;
            benchmark.IsEnabled = false;
            benchmarking.IsActive = true;
            try
            {
                rounds.Value = await App.Core.BenchmarkKdbxKdfAsync((KdbxKdf)kdf.SelectedIndex, (uint)memory.Value, (uint)threads.Value, DefaultDecryptionMs);
            }
            catch (CoreException ex)
            {
                warning.Severity = InfoBarSeverity.Error;
                warning.Message = Dialogs.Describe(ex);
                warning.IsOpen = true;
            }
            finally
            {
                benchmark.IsEnabled = true;
                benchmarking.IsActive = false;
            }
        }
        LoadCurrent();
        ShowKdf();
        var lastKdf = kdf.SelectedIndex;
        kdf.SelectionChanged += async (_, _) =>
        {
            var family = IsArgon(kdf.SelectedIndex) != IsArgon(lastKdf);
            lastKdf = kdf.SelectedIndex;
            ShowKdf();
            // As KeePassXC: the database's own values for its function; defaults, measured, for another.
            if (kdf.SelectedIndex == (int)current.Kdf)
                LoadCurrent();
            else if (family)
            {
                memory.Value = 64;
                threads.Value = Math.Min(Environment.ProcessorCount, 4);
                await BenchmarkAsync();
            }
        };
        benchmark.Click += async (_, _) => await BenchmarkAsync();

        var basicItem = new SelectorBarItem { Text = "Decryption time" };
        var advancedItem = new SelectorBarItem { Text = "Advanced" };
        var mode = new SelectorBar();
        mode.Items.Add(basicItem);
        mode.Items.Add(advancedItem);
        var page = new Grid();
        page.Children.Add(basic);
        page.Children.Add(advanced);
        void ShowMode()
        {
            var isBasic = mode.SelectedItem == basicItem;
            basic.Visibility = isBasic ? Visibility.Visible : Visibility.Collapsed;
            advanced.Visibility = isBasic ? Visibility.Collapsed : Visibility.Visible;
        }
        mode.SelectedItem = current.DecryptionTimeMs > 0 ? basicItem : advancedItem;
        mode.SelectionChanged += (_, _) => ShowMode();
        ShowMode();

        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MinWidth = 420 };
        panel.Children.Add(mode);
        panel.Children.Add(page);
        panel.Children.Add(progress);
        panel.Children.Add(error);
        var dialog = new ContentDialog
        {
            Title = "Encryption settings",
            Content = new ScrollViewer { Content = panel },
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        // KeePassXC asks before keeping rounds that are far too many or too few; here a second Save confirms.
        string? confirmed = null;
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                if (mode.SelectedItem == basicItem)
                {
                    progress.Visibility = Visibility.Visible;
                    dialog.IsPrimaryButtonEnabled = false;
                    saved = await App.Core.SetKdbxDecryptionTimeAsync(vault.Id, Milliseconds(slider));
                    return;
                }
                if (double.IsNaN(rounds.Value) || (IsArgon(kdf.SelectedIndex) && (double.IsNaN(memory.Value) || double.IsNaN(threads.Value))))
                    throw new InvalidOperationException("Fill in every value.");
                var risk = IsArgon(kdf.SelectedIndex) && rounds.Value > ExcessiveArgon2Rounds
                    ? "That many Argon2 rounds can make the database take hours, days or longer to open."
                    : !IsArgon(kdf.SelectedIndex) && rounds.Value < WeakAesRounds
                        ? "So few AES-KDF rounds barely slow down guessing the master password."
                        : null;
                var key = $"{kdf.SelectedIndex}:{rounds.Value}";
                if (risk is not null && confirmed != key)
                {
                    confirmed = key;
                    warning.Severity = InfoBarSeverity.Warning;
                    warning.Message = risk + " Select Save again to keep the number.";
                    warning.IsOpen = true;
                    args.Cancel = true;
                    return;
                }
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                var settings = new KdbxEncryption
                {
                    Cipher = (KdbxCipher)cipher.SelectedIndex,
                    Kdf = (KdbxKdf)kdf.SelectedIndex,
                    Rounds = (ulong)rounds.Value,
                    Compressed = compressed.IsChecked == true,
                };
                if (IsArgon(kdf.SelectedIndex))
                {
                    settings.MemoryMib = (uint)memory.Value;
                    settings.Parallelism = (uint)threads.Value;
                }
                saved = await App.Core.SetKdbxEncryptionAsync(vault.Id, settings);
            }
            catch (Exception ex) when (ex is CoreException or InvalidOperationException)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                args.Cancel = true;
            }
            finally
            {
                progress.Visibility = Visibility.Collapsed;
                dialog.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        await Dialogs.ShowAsync(dialog);
        return saved;
    }

    /// <summary>The create flow for a .kdbx path chosen in the save picker.</summary>
    public static async Task CreateAsync(string path)
    {
        var name = new TextBox { Header = "Database name", Text = System.IO.Path.GetFileNameWithoutExtension(path) };
        var location = new TextBlock { Text = path, TextWrapping = TextWrapping.Wrap, Style = (Style)Application.Current.Resources["CaptionTextBlockStyle"] };
        var keyFile = new KeyFilePicker(System.IO.Path.GetFileNameWithoutExtension(path), offerKeep: false);
        var yubikey = YubiKeyBox(offerKeep: false);
        var (decryption, decryptionView) = DecryptionTimeSlider(DefaultDecryptionMs);
        ToolTipService.SetToolTip(decryption, "How long opening the database takes on this PC; longer also makes guessing the password slower. Vault settings can change it later.");
        var extra = new StackPanel { Spacing = 8 };
        extra.Children.Add(name);
        extra.Children.Add(location);
        extra.Children.Add(keyFile.Panel);
        extra.Children.Add(yubikey);
        extra.Children.Add(decryptionView);

        await SecureDialogs.NewSecretAsync(
            new SecureDialogs.NewSecretOptions(
                "Create a KeePass database",
                "Master password",
                0,
                "A KeePass database (KDBX 4.1) opens in KeePass, KeePassXC and their mobile ports. Its key is the master password, plus a key file or YubiKey if you add them; all of them are needed to open it. KeePass databases have no recovery key.",
                Confirm: "Create",
                Extra: extra),
            async (password, _) =>
            {
                var slot = yubikey.SelectedIndex; // 0 none, 1 or 2
                if (password.Length == 0 && keyFile.Path is null && slot == 0)
                    throw new InvalidOperationException("Enter a master password, or add a key file or a YubiKey.");
                if (password.Length is > 0 and < SecureDialogs.MasterPasswordMinLength && keyFile.Path is null && slot == 0)
                    throw new InvalidOperationException($"Use at least {SecureDialogs.MasterPasswordMinLength} characters, or add a key file or a YubiKey.");
                await keyFile.PrepareAsync();
                var created = await App.Core.CreateKeePassDatabaseAsync(path, name.Text, password, keyFile.Path, Slot(slot), Milliseconds(decryption));
                App.Settings.RememberKeePassKey(created.Vault.Path, keyFile.Path, slot);
                App.Vaults.AddLocal(created.Vault);
            });
    }

    /// <summary>Settings › Change key file or YubiKey (the password stays).</summary>
    public static async Task ChangeKeyAsync(VaultInfo vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var confirmsWithHello = false;
        try
        {
            confirmsWithHello = (await App.Core.GetHelloStatusAsync()).ConfirmsApprovals;
        }
        catch (CoreException)
        {
        }
        if (!confirmsWithHello
            && !await SecureDialogs.VerifyLocalCredentialAsync("Key file and YubiKey", vault))
            return;
        var keyFile = new KeyFilePicker(vault.Name, offerKeep: true);
        var yubikey = YubiKeyBox(offerKeep: true);
        var error = new InfoBar { Severity = InfoBarSeverity.Error, IsClosable = false };
        var progress = new ProgressBar { IsIndeterminate = true, Visibility = Visibility.Collapsed };
        var panel = new StackPanel { Spacing = 12, MinWidth = 380 };
        panel.Children.Add(new TextBlock
        {
            Text = "Choose what, besides the master password, opens this database. Keep a copy of a new key file: without it the database cannot be opened.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(keyFile.Panel);
        panel.Children.Add(yubikey);
        panel.Children.Add(Dialogs.HelloNote("Save", confirmsWithHello));
        panel.Children.Add(progress);
        panel.Children.Add(error);
        var dialog = new ContentDialog
        {
            Title = "Key file and YubiKey",
            Content = panel,
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        dialog.PrimaryButtonClick += async (_, args) =>
        {
            var deferral = args.GetDeferral();
            try
            {
                error.IsOpen = false;
                progress.Visibility = Visibility.Visible;
                dialog.IsPrimaryButtonEnabled = false;
                await keyFile.PrepareAsync();
                var slotIndex = yubikey.SelectedIndex; // 0 keep, 1 none, 2/3 slots
                var info = await App.Core.ChangeKeePassKeyAsync(
                    vault.Id,
                    newPassword: null,
                    keyFilePath: keyFile.Keep || keyFile.Remove ? null : keyFile.Path,
                    removeKeyFile: keyFile.Remove,
                    hardwareKey: slotIndex >= 2 ? Slot(slotIndex - 1) : null,
                    removeHardwareKey: slotIndex == 1,
                    hwnd: App.Window.Hwnd);
                var (oldFile, oldSlot) = App.Settings.KeePassKeyFor(vault.Path);
                App.Settings.RememberKeePassKey(
                    vault.Path,
                    keyFile.Keep ? oldFile : keyFile.Path,
                    slotIndex == 0 ? oldSlot : slotIndex >= 2 ? slotIndex - 1 : 0);
                App.Vaults.Publish(info);
            }
            catch (CoreException ex)
            {
                error.Message = Dialogs.Describe(ex);
                error.IsOpen = true;
                args.Cancel = true;
            }
            finally
            {
                progress.Visibility = Visibility.Collapsed;
                dialog.IsPrimaryButtonEnabled = true;
                deferral.Complete();
            }
        };
        await Dialogs.ShowAsync(dialog);
    }
}
