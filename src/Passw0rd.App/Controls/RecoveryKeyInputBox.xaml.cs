using Microsoft.UI.Dispatching;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Passw0rd.Core;
using Windows.System;
using Windows.UI.Core;

namespace Passw0rd.App.Controls;

/// <summary>
/// BitLocker-style grouped input for Passw0rd's 52-character recovery key (13 groups of 4
/// Crockford base32 characters) backed directly by a zeroizing Rust <see cref="SecureInputBuffer"/>.
/// While hidden (the default), no plaintext recovery-key characters ever cross into .NET memory
/// on keystroke, paste, or submit; revealing (bare Insert / Alt+S) auto-hides after 30 seconds,
/// on window deactivation, on clear, and on unload.
/// </summary>
public sealed partial class RecoveryKeyInputBox : UserControl
{
    public const int GroupCount = 13;
    public const int GroupLength = 4;
    public const int TotalLength = GroupCount * GroupLength;
    private const double BoxWidth = 52;
    private const double BoxHeight = 32;
    private const double DashWidth = 10;
    private const int ErrInvalidChar = -2;
    private const int ErrFullOrTooLong = -3;

    private static readonly string[] BulletStrings = ["", "●", "●●", "●●●", "●●●●"];

    private const string DefaultHint = "Paste a full key in any box. Press Insert to show or hide.";
    private const string InvalidCharHint = "Only 0–9 and A–Z (except U) are used in recovery keys.";
    private const string TooLongHint = "A recovery key has 13 groups (52 characters).";

    private static readonly int[] SingleRow = [13];
    private static readonly int[] TwoRows = [7, 6];
    private static readonly int[] ThreeRows = [5, 5, 3];

    public static readonly DependencyProperty HeaderProperty = DependencyProperty.Register(
        nameof(Header), typeof(string), typeof(RecoveryKeyInputBox),
        new PropertyMetadata(null, (d, _) => ((RecoveryKeyInputBox)d).UpdateHeader()));

    private sealed class GroupCell
    {
        public required ContentControl Host { get; init; }
        public required Border Frame { get; init; }
        public required TextBlock BeforeText { get; init; }
        public required Border Caret { get; init; }
        public required TextBlock AfterText { get; init; }
        public bool PointerOver { get; set; }
    }

    private readonly GroupCell[] _cells = new GroupCell[GroupCount];
    private readonly FontFamily _monoFont;
    private readonly FontFamily _bulletFont;
    private readonly Microsoft.UI.Dispatching.DispatcherQueueTimer _caretTimer;
    private readonly Microsoft.UI.Dispatching.DispatcherQueueTimer _revealTimer;
    private SecureInputBuffer? _buffer;
    private int[] _currentRows = SingleRow;
    private bool _revealed;
    private bool _altHints;
    private bool _caretOn = true;
    private int _activeGroup;
    private int _caret;
    private bool _hasFocus;
    private bool _activatedSubscribed;

    public RecoveryKeyInputBox()
    {
        InitializeComponent();
        _monoFont = new FontFamily("Cascadia Mono, Consolas");
        _bulletFont = new FontFamily("Segoe UI");
        var queue = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();
        _caretTimer = queue.CreateTimer();
        _caretTimer.Interval = TimeSpan.FromMilliseconds(530);
        _caretTimer.Tick += (_, _) =>
        {
            if (!_hasFocus)
            {
                _caretTimer.Stop();
                return;
            }
            _caretOn = !_caretOn;
            RenderCell(_activeGroup);
        };

        _revealTimer = queue.CreateTimer();
        _revealTimer.Interval = TimeSpan.FromSeconds(30);
        _revealTimer.IsRepeating = false;
        _revealTimer.Tick += (_, _) => HideReveal();

        CreateCells();
        ArrangeRows(SingleRow);
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private static Brush? TryBrush(string key)
        => Application.Current.Resources.TryGetValue(key, out var value) && value is Brush brush ? brush : null;

    public static double RowWidth(int count) => count * BoxWidth + Math.Max(0, count - 1) * DashWidth;

    /// <summary>Chooses 1 row (13), 2 rows (7+6), or 3 rows (5+5+3) to fit <paramref name="availableWidth"/>.</summary>
    public static double WidthFor(double availableWidth)
    {
        var rows = ChooseRowSizes(availableWidth);
        return Math.Max(380, RowWidth(rows[0]));
    }

    private static int[] ChooseRowSizes(double availableWidth)
    {
        if (availableWidth >= RowWidth(GroupCount))
            return SingleRow;
        if (availableWidth >= RowWidth(7))
            return TwoRows;
        return ThreeRows;
    }

    /// <summary>Arranges the 13 boxes into 1, 2, or 3 rows to fit <paramref name="availableWidth"/> without losing typed text or focus.</summary>
    public void SetMaxWidth(double availableWidth)
    {
        var rows = ChooseRowSizes(availableWidth);
        if (!ReferenceEquals(rows, _currentRows))
            ArrangeRows(rows);
    }

    public string? Header
    {
        get => (string?)GetValue(HeaderProperty);
        set => SetValue(HeaderProperty, value);
    }

    /// <summary>The core-side recovery-key buffer (created on first use).</summary>
    public SecureInputBuffer Buffer
    {
        get
        {
            _buffer ??= SecureInputBuffer.CreateRecovery();
            return _buffer;
        }
    }

    /// <summary>Total Crockford characters currently entered across all 13 groups (0–52).</summary>
    public int Length => _buffer?.Length ?? 0;

    /// <summary>Whether all 13 groups (52 characters) are filled.</summary>
    public bool IsComplete => Length == TotalLength;

    /// <summary>Raised whenever the recovery key's contents change.</summary>
    public event EventHandler? Changed;

    /// <summary>Enter was pressed inside a recovery-key box.</summary>
    public event EventHandler? Submitted;

    public void FocusFirst() => FocusCell(0, GroupLen(0));

    public void ToggleReveal()
    {
        if (_revealed)
            HideReveal();
        else
            ShowReveal();
        FocusCell(_activeGroup, Math.Min(_caret, GroupLen(_activeGroup)));
    }

    /// <summary>Shows or hides Alt shortcut hints on the Show/Hide and Clear links.</summary>
    public void SetAltHints(bool altHeld)
    {
        if (_altHints == altHeld)
            return;
        _altHints = altHeld;
        UpdateActionLabels();
    }

    /// <summary>Handles Alt+S/Alt+H (show/hide) and Alt+L (clear) when Alt is held.</summary>
    public bool TryHandleAltKey(VirtualKey key)
    {
        if ((key == VirtualKey.S && !_revealed) || (key == VirtualKey.H && _revealed))
        {
            ToggleReveal();
            return true;
        }
        if (key == VirtualKey.L && Length > 0)
        {
            Clear();
            FocusFirst();
            return true;
        }
        return false;
    }

    /// <summary>Clears all groups, hides revealed characters, and resets focus state.</summary>
    public void Clear()
    {
        var hadContent = Length > 0;
        HideReveal(render: false);
        if (_buffer is not null)
        {
            try
            {
                _buffer.Clear();
            }
            catch (CoreException)
            {
                ReleaseBufferInternal();
            }
        }
        _activeGroup = 0;
        _caret = 0;
        SetHint(DefaultHint, isError: false);
        RenderAll();
        if (hadContent)
            Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Wipes and frees the core-side buffer immediately (used when switching to secure desktop or unloading).</summary>
    public void ReleaseBuffer()
    {
        var hadContent = Length > 0;
        HideReveal(render: false);
        ReleaseBufferInternal();
        _activeGroup = 0;
        _caret = 0;
        SetHint(DefaultHint, isError: false);
        RenderAll();
        if (hadContent)
            Changed?.Invoke(this, EventArgs.Empty);
    }

    private void ReleaseBufferInternal()
    {
        _buffer?.Dispose();
        _buffer = null;
    }

    private void ShowReveal()
    {
        _revealed = true;
        _revealTimer.Stop();
        _revealTimer.Start();
        UpdateActionLabels();
        RenderAll();
    }

    private void HideReveal(bool render = true)
    {
        _revealTimer.Stop();
        if (!_revealed)
            return;
        _revealed = false;
        UpdateActionLabels();
        if (render)
            RenderAll();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (!_activatedSubscribed)
        {
            App.Window.Activated += OnWindowActivated;
            _activatedSubscribed = true;
        }
        RenderAll();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _caretTimer.Stop();
        _revealTimer.Stop();
        _hasFocus = false;
        if (_activatedSubscribed)
        {
            App.Window.Activated -= OnWindowActivated;
            _activatedSubscribed = false;
        }
        HideReveal(render: false);
        ReleaseBufferInternal();
        _activeGroup = 0;
        _caret = 0;
        RenderAll();
    }

    private void OnWindowActivated(object sender, Microsoft.UI.Xaml.WindowActivatedEventArgs args)
    {
        if (args.WindowActivationState == WindowActivationState.Deactivated)
            HideReveal();
    }

    private void CreateCells()
    {
        var fg = TryBrush("TextControlForeground") ?? TryBrush("TextFillColorPrimaryBrush");
        var bg = TryBrush("TextControlBackground");
        var border = TryBrush("TextControlBorderBrush");
        for (var i = 0; i < GroupCount; i++)
        {
            var index = i;
            var before = new TextBlock
            {
                FontFamily = _bulletFont,
                FontSize = 13,
                IsTextScaleFactorEnabled = false,
                VerticalAlignment = VerticalAlignment.Center,
                Foreground = fg,
            };
            var caret = new Border
            {
                Width = 1.5,
                Height = 16,
                Margin = new Thickness(0.5, 0, 0.5, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Background = fg,
                Visibility = Visibility.Collapsed,
            };
            var after = new TextBlock
            {
                FontFamily = _bulletFont,
                FontSize = 13,
                IsTextScaleFactorEnabled = false,
                VerticalAlignment = VerticalAlignment.Center,
                Foreground = fg,
            };

            var content = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
            };
            content.Children.Add(before);
            content.Children.Add(caret);
            content.Children.Add(after);

            var frame = new Border
            {
                Width = BoxWidth,
                Height = BoxHeight,
                Background = bg,
                BorderBrush = border,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Child = content,
            };

            var host = new ContentControl
            {
                Width = BoxWidth,
                Height = BoxHeight,
                IsTabStop = true,
                UseSystemFocusVisuals = false,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                VerticalContentAlignment = VerticalAlignment.Stretch,
                Content = frame,
            };
            AutomationProperties.SetName(host, $"Recovery key group {i + 1} of {GroupCount}");

            var cell = new GroupCell
            {
                Host = host,
                Frame = frame,
                BeforeText = before,
                Caret = caret,
                AfterText = after,
            };
            _cells[i] = cell;

            host.PointerEntered += (_, _) => { cell.PointerOver = true; UpdateCellChrome(index); };
            host.PointerExited += (_, _) => { cell.PointerOver = false; UpdateCellChrome(index); };
            host.PointerPressed += (_, e) =>
            {
                _activeGroup = index;
                _caret = GroupLen(index);
                host.Focus(FocusState.Pointer);
                e.Handled = true;
            };
            host.GotFocus += (_, _) => OnCellGotFocus(index);
            host.LostFocus += (_, _) => OnCellLostFocus(index);
            host.CharacterReceived += (_, e) => OnCellCharacterReceived(index, e);
            host.KeyDown += (_, e) => OnCellKeyDown(index, e);
        }
    }

    private void ArrangeRows(int[] rowSizes)
    {
        var restoreFocus = _hasFocus;
        var savedGroup = _activeGroup;
        var savedCaret = _caret;
        _currentRows = rowSizes;
        foreach (var child in RowsPanel.Children)
        {
            if (child is StackPanel row)
                row.Children.Clear();
        }
        RowsPanel.Children.Clear();

        var index = 0;
        for (var r = 0; r < rowSizes.Length; r++)
        {
            var count = rowSizes[r];
            var row = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                VerticalAlignment = VerticalAlignment.Center,
            };
            for (var c = 0; c < count; c++)
            {
                row.Children.Add(_cells[index].Host);
                var isLastOverall = index == GroupCount - 1;
                if (c < count - 1 || !isLastOverall)
                {
                    row.Children.Add(new TextBlock
                    {
                        Text = "-",
                        Width = DashWidth,
                        TextAlignment = TextAlignment.Center,
                        VerticalAlignment = VerticalAlignment.Center,
                        IsTextScaleFactorEnabled = false,
                        Foreground = TryBrush("TextFillColorSecondaryBrush"),
                        IsHitTestVisible = false,
                    });
                }
                index++;
            }
            RowsPanel.Children.Add(row);
        }

        if (restoreFocus && IsLoaded)
            FocusCell(savedGroup, savedCaret);
    }

    private void OnCellGotFocus(int index)
    {
        var previous = _activeGroup;
        _activeGroup = index;
        _caret = Math.Clamp(_caret, 0, GroupLen(index));
        _hasFocus = true;
        _caretOn = true;
        _caretTimer.Stop();
        _caretTimer.Start();
        if (previous != index)
            RenderCell(previous);
        RenderCell(index);
    }

    private void OnCellLostFocus(int index)
    {
        var anyFocused = false;
        for (var i = 0; i < GroupCount; i++)
        {
            if (_cells[i].Host.FocusState != FocusState.Unfocused)
            {
                anyFocused = true;
                break;
            }
        }
        if (!anyFocused)
        {
            _hasFocus = false;
            _caretTimer.Stop();
        }
        RenderCell(index);
    }

    private void FocusCell(int index, int caret)
    {
        var previous = _activeGroup;
        _activeGroup = Math.Clamp(index, 0, GroupCount - 1);
        _caret = Math.Clamp(caret, 0, GroupLen(_activeGroup));
        _caretOn = true;
        if (_cells[_activeGroup].Host.FocusState == FocusState.Unfocused)
            _cells[_activeGroup].Host.Focus(FocusState.Programmatic);
        if (previous != _activeGroup)
            RenderCell(previous);
        RenderCell(_activeGroup);
    }

    private int GroupLen(int index)
    {
        if (_buffer is null)
            return 0;
        try
        {
            return _buffer.RecoveryGroup(index);
        }
        catch (CoreException)
        {
            ReleaseBufferInternal();
            return 0;
        }
    }

    private void OnCellCharacterReceived(int index, CharacterReceivedRoutedEventArgs e)
    {
        if (!IsEnabled || !IsLoaded)
            return;
        var ch = e.Character;
        if (ch < ' ' || ch == '\u007f')
            return;

        e.Handled = true;
        _caretOn = true;
        _caretTimer.Stop();
        _caretTimer.Start();

        if (ch is '-' or ' ')
        {
            SetHint(DefaultHint, isError: false);
            if (GroupLen(index) == GroupLength && index + 1 < GroupCount)
                FocusCell(index + 1, 0);
            return;
        }

        try
        {
            var result = Buffer.RecoveryInsert(index, _caret, ch);
            if (result == ErrInvalidChar)
            {
                SetHint(InvalidCharHint, isError: true);
                return;
            }
            if (result == ErrFullOrTooLong)
                return;

            SetHint(DefaultHint, isError: false);
            var nextGroup = result >> 8;
            var nextCaret = result & 0xFF;
            FocusCell(nextGroup, nextCaret);
            RenderAll();
            Changed?.Invoke(this, EventArgs.Empty);
        }
        catch (CoreException)
        {
            // Core rejected normal-desktop input (e.g. secure desktop is active).
            ReleaseBufferInternal();
            RenderAll();
        }
    }

    private void OnCellKeyDown(int index, KeyRoutedEventArgs e)
    {
        if (!IsEnabled || !IsLoaded)
            return;

        var ctrl = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(CoreVirtualKeyStates.Down);
        var shift = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Shift).HasFlag(CoreVirtualKeyStates.Down);
        var alt = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Menu).HasFlag(CoreVirtualKeyStates.Down);

        switch (e.Key)
        {
            case VirtualKey.Insert when !ctrl && !shift && !alt:
                ToggleReveal();
                e.Handled = true;
                return;

            case VirtualKey.Insert when shift && !ctrl && !alt:
            case VirtualKey.V when ctrl && !alt:
                PasteFromCore(index);
                e.Handled = true;
                return;

            case VirtualKey.Back when ctrl:
                Clear();
                FocusCell(0, 0);
                e.Handled = true;
                return;

            case VirtualKey.Back:
                DeleteChar(index, forward: false);
                e.Handled = true;
                return;

            case VirtualKey.Delete:
                DeleteChar(index, forward: true);
                e.Handled = true;
                return;

            case VirtualKey.Left:
                if (_caret > 0)
                    FocusCell(index, _caret - 1);
                else if (index > 0)
                    FocusCell(index - 1, GroupLen(index - 1));
                e.Handled = true;
                return;

            case VirtualKey.Right:
                if (_caret < GroupLen(index))
                    FocusCell(index, _caret + 1);
                else if (index + 1 < GroupCount)
                    FocusCell(index + 1, 0);
                e.Handled = true;
                return;

            case VirtualKey.Home:
                FocusCell(ctrl ? 0 : index, 0);
                e.Handled = true;
                return;

            case VirtualKey.End:
                var target = ctrl ? GroupCount - 1 : index;
                FocusCell(target, GroupLen(target));
                e.Handled = true;
                return;

            case VirtualKey.Enter when Submitted is not null:
                Submitted.Invoke(this, EventArgs.Empty);
                e.Handled = true;
                return;
        }
    }

    private void DeleteChar(int index, bool forward)
    {
        if (_buffer is null)
            return;
        try
        {
            var prevLen = Length;
            var result = _buffer.RecoveryDelete(index, _caret, forward);
            SetHint(DefaultHint, isError: false);
            var nextGroup = result >> 8;
            var nextCaret = result & 0xFF;
            FocusCell(nextGroup, nextCaret);
            RenderAll();
            if (Length != prevLen)
                Changed?.Invoke(this, EventArgs.Empty);
        }
        catch (CoreException)
        {
            ReleaseBufferInternal();
            RenderAll();
        }
    }

    private void PasteFromCore(int startGroup)
    {
        try
        {
            var prevLen = Length;
            var result = Buffer.RecoveryPaste(startGroup);
            if (result == ErrInvalidChar)
            {
                SetHint(InvalidCharHint, isError: true);
                return;
            }
            if (result == ErrFullOrTooLong)
            {
                SetHint(TooLongHint, isError: true);
                return;
            }

            SetHint(DefaultHint, isError: false);
            var nextGroup = result >> 8;
            var nextCaret = result & 0xFF;
            FocusCell(nextGroup, nextCaret);
            RenderAll();
            if (Length != prevLen || prevLen > 0)
                Changed?.Invoke(this, EventArgs.Empty);
        }
        catch (CoreException)
        {
            ReleaseBufferInternal();
            RenderAll();
        }
    }

    private void RenderAll()
    {
        for (var i = 0; i < GroupCount; i++)
            RenderCell(i);
        UpdateStatus();
    }

    private void RenderCell(int index)
    {
        var cell = _cells[index];
        var focused = _hasFocus && _activeGroup == index && cell.Host.FocusState != FocusState.Unfocused;
        var font = _revealed ? _monoFont : _bulletFont;
        var fontSize = _revealed ? 14.0 : 11.0;
        var spacing = _revealed ? 20 : 10;

        cell.BeforeText.FontFamily = font;
        cell.BeforeText.FontSize = fontSize;
        cell.BeforeText.CharacterSpacing = spacing;
        cell.AfterText.FontFamily = font;
        cell.AfterText.FontSize = fontSize;
        cell.AfterText.CharacterSpacing = spacing;

        var len = 0;
        Span<char> revealedChars = stackalloc char[GroupLength];
        if (_buffer is not null)
        {
            try
            {
                len = _revealed
                    ? _buffer.RecoveryGroup(index, revealedChars)
                    : _buffer.RecoveryGroup(index);
            }
            catch (CoreException)
            {
                ReleaseBufferInternal();
                len = 0;
            }
        }

        var caret = focused ? Math.Clamp(_caret, 0, len) : len;
        if (_revealed)
        {
            cell.BeforeText.Text = caret > 0 ? new string(revealedChars[..caret]) : "";
            cell.AfterText.Text = len > caret ? new string(revealedChars[caret..len]) : "";
            revealedChars.Clear();
        }
        else
        {
            // Masked mode: zero plaintext characters ever enter .NET memory.
            cell.BeforeText.Text = BulletStrings[caret];
            cell.AfterText.Text = BulletStrings[len - caret];
        }

        cell.Caret.Visibility = focused && _caretOn ? Visibility.Visible : Visibility.Collapsed;
        UpdateCellChrome(index);
    }

    private void UpdateCellChrome(int index)
    {
        var cell = _cells[index];
        var focused = _hasFocus && _activeGroup == index && cell.Host.FocusState != FocusState.Unfocused;
        if (!IsEnabled)
        {
            cell.Frame.Background = TryBrush("TextControlBackgroundDisabled");
            cell.Frame.BorderBrush = TryBrush("TextControlBorderBrushDisabled");
            cell.Frame.BorderThickness = new Thickness(1);
        }
        else if (focused)
        {
            cell.Frame.Background = TryBrush("TextControlBackgroundFocused");
            cell.Frame.BorderBrush = TryBrush("AccentFillColorDefaultBrush");
            cell.Frame.BorderThickness = new Thickness(1, 1, 1, 2);
        }
        else if (cell.PointerOver)
        {
            cell.Frame.Background = TryBrush("TextControlBackgroundPointerOver");
            cell.Frame.BorderBrush = TryBrush("TextControlBorderBrushPointerOver");
            cell.Frame.BorderThickness = new Thickness(1);
        }
        else
        {
            cell.Frame.Background = TryBrush("TextControlBackground");
            cell.Frame.BorderBrush = TryBrush("TextControlBorderBrush");
            cell.Frame.BorderThickness = new Thickness(1);
        }
    }

    private void OnRevealClick(object sender, RoutedEventArgs e) => ToggleReveal();

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        Clear();
        FocusFirst();
    }

    private void UpdateHeader()
    {
        HeaderText.Text = Header ?? "";
        HeaderText.Visibility = string.IsNullOrEmpty(Header) ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UpdateActionLabels()
    {
        RevealButton.Content = _revealed
            ? (_altHints ? "Hide key (H / Ins)" : "Hide key (Ins)")
            : (_altHints ? "Show key (S / Ins)" : "Show key (Ins)");
        ClearButton.Content = _altHints ? "Clear (L)" : "Clear";
    }

    private void UpdateStatus()
    {
        var total = Length;
        CounterText.Text = $"{total} / {TotalLength}";
        CounterText.Foreground = TryBrush(total == TotalLength ? "Passw0rdGoodBrush" : "TextFillColorSecondaryBrush");
        ClearButton.Visibility = total > 0 ? Visibility.Visible : Visibility.Collapsed;
        UpdateActionLabels();
    }

    private void SetHint(string text, bool isError)
    {
        HintText.Text = text;
        HintText.Foreground = TryBrush(isError ? "SystemFillColorCautionBrush" : "TextFillColorSecondaryBrush");
    }
}
