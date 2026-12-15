using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Passw0rd.Core;
using Windows.ApplicationModel.DataTransfer;
using Windows.System;
using Windows.UI.Core;

namespace Passw0rd.App.Controls;

/// <summary>
/// BitLocker-style grouped input for Passw0rd's 52-character recovery key (13 groups of 4
/// Crockford base32 characters): auto-advances between groups, supports pasting a full key into
/// any box, allows clicking any group to fix a typo, and forwards characters into a
/// <see cref="SecureInputBuffer"/> on submit.
/// </summary>
public sealed partial class RecoveryKeyInputBox : UserControl
{
    public const int GroupCount = 13;
    public const int GroupLength = 4;
    public const int TotalLength = GroupCount * GroupLength;

    private const string DefaultHint = "Paste a full key in any box. Dashes and letter case don't matter.";
    private const string InvalidCharHint = "Only 0–9 and A–Z (except U) are used in recovery keys.";

    private static readonly int[] RowSizes = [5, 5, 3];

    public static readonly DependencyProperty HeaderProperty = DependencyProperty.Register(
        nameof(Header), typeof(string), typeof(RecoveryKeyInputBox),
        new PropertyMetadata(null, (d, _) => ((RecoveryKeyInputBox)d).UpdateHeader()));

    private readonly TextBox[] _boxes = new TextBox[GroupCount];
    private readonly int[] _lastLengths = new int[GroupCount];
    private bool _updating;

    public RecoveryKeyInputBox()
    {
        InitializeComponent();
        BuildRows();
        Unloaded += (_, _) => Clear();
    }

    public string? Header
    {
        get => (string?)GetValue(HeaderProperty);
        set => SetValue(HeaderProperty, value);
    }

    /// <summary>Total Crockford characters currently entered across all 13 groups (0–52).</summary>
    public int Length
    {
        get
        {
            var total = 0;
            for (var i = 0; i < GroupCount; i++)
                total += _boxes[i].Text.Length;
            return total;
        }
    }

    /// <summary>Whether all 13 groups (52 characters) are filled.</summary>
    public bool IsComplete => Length == TotalLength;

    public event EventHandler? Changed;

    public void FocusFirst() => FocusBox(0, atEnd: true);

    public void Clear()
    {
        _updating = true;
        try
        {
            for (var i = 0; i < GroupCount; i++)
            {
                _boxes[i].Text = "";
                _lastLengths[i] = 0;
            }
        }
        finally
        {
            _updating = false;
        }
        ResetHint();
        UpdateChrome();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Copies the entered characters into a new <see cref="SecureInputBuffer"/> owned by the
    /// caller (dispose after the core request finishes).
    /// </summary>
    public SecureInputBuffer CreateBuffer()
    {
        var buffer = new SecureInputBuffer();
        for (var i = 0; i < GroupCount; i++)
        {
            foreach (var c in _boxes[i].Text)
                buffer.Append(c);
        }
        return buffer;
    }

    private void BuildRows()
    {
        var boxStyle = (Style)Resources["RecoveryGroupBoxStyle"];
        var dashBrush = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
        var index = 0;
        foreach (var count in RowSizes)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal };
            for (var col = 0; col < count; col++)
            {
                if (col > 0)
                {
                    row.Children.Add(new TextBlock
                    {
                        Text = "-",
                        VerticalAlignment = VerticalAlignment.Center,
                        Foreground = dashBrush,
                        Margin = new Thickness(5, 0, 5, 0),
                    });
                }
                var i = index++;
                var box = new TextBox { Style = boxStyle };
                AutomationProperties.SetName(box, $"Recovery key group {i + 1} of {GroupCount}");
                box.BeforeTextChanging += (_, args) => OnBeforeTextChanging(i, args);
                box.TextChanged += (_, _) => OnBoxTextChanged(i);
                box.PreviewKeyDown += (_, args) => OnBoxPreviewKeyDown(i, args);
                box.Paste += (_, args) => OnBoxPaste(i, args);
                _boxes[i] = box;
                row.Children.Add(box);
            }
            RowsPanel.Children.Add(row);
        }
    }

    private void UpdateHeader()
    {
        HeaderText.Text = Header ?? "";
        HeaderText.Visibility = string.IsNullOrEmpty(Header) ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        Clear();
        FocusFirst();
    }

    private void OnBeforeTextChanging(int index, TextBoxBeforeTextChangingEventArgs args)
    {
        if (_updating)
            return;

        var raw = args.NewText;
        var hasSeparator = false;
        var hasInvalid = false;
        var chars = new char[raw.Length];
        var len = 0;
        foreach (var ch in raw)
        {
            if (ch is '-' or ' ' or '\t' or '\r' or '\n')
            {
                hasSeparator = true;
                continue;
            }
            if (TryNormalizeChar(ch, out var norm))
                chars[len++] = norm;
            else
                hasInvalid = true;
        }

        if (hasInvalid)
        {
            args.Cancel = true;
            ShowInvalidHint();
            return;
        }

        ResetHint();
        var normalized = new string(chars, 0, len);

        // User typed a dash or space at the end of a full group: advance to the next group.
        if (hasSeparator && normalized.Length == GroupLength && _boxes[index].Text.Length == GroupLength && index < GroupCount - 1)
        {
            args.Cancel = true;
            DispatcherQueue.TryEnqueue(() => FocusBox(index + 1, atEnd: true));
            return;
        }

        // Full key pasted/inserted into any box: fill all 13 groups from group 0.
        // Defer after args.Cancel = true so WinUI doesn't revert the active box's Text.
        if (normalized.Length >= TotalLength)
        {
            args.Cancel = true;
            var full = normalized[..TotalLength];
            DispatcherQueue.TryEnqueue(() => Distribute(0, full.AsSpan()));
            return;
        }

        // Multi-group insert or typing past the 4th character: spill into subsequent groups.
        if (normalized.Length > GroupLength)
        {
            args.Cancel = true;
            if (normalized.Length == GroupLength + 1
                && _boxes[index].Text.Length == GroupLength
                && index < GroupCount - 1
                && _boxes[index + 1].Text.Length > 0)
            {
                // Editing an already-filled group when the next group already has text: don't clobber it.
                DispatcherQueue.TryEnqueue(() => FocusBox(index + 1, atEnd: false));
                return;
            }
            DispatcherQueue.TryEnqueue(() => Distribute(index, normalized.AsSpan()));
            return;
        }

        // Single-group edit that needed case/separator normalization.
        if (normalized != raw)
        {
            args.Cancel = true;
            var box = _boxes[index];
            var caret = Math.Clamp(box.SelectionStart + (normalized.Length - box.Text.Length), 0, normalized.Length);
            DispatcherQueue.TryEnqueue(() => ApplySingleBox(index, normalized, caret));
        }
    }

    private async void OnBoxPaste(int index, TextControlPasteEventArgs args)
    {
        args.Handled = true;
        string pasted;
        try
        {
            var data = Clipboard.GetContent();
            if (!data.Contains(StandardDataFormats.Text))
                return;
            pasted = await data.GetTextAsync();
        }
        catch (Exception)
        {
            return;
        }

        var chars = new char[pasted.Length];
        var len = 0;
        foreach (var ch in pasted)
        {
            if (ch is '-' or ' ' or '\t' or '\r' or '\n')
                continue;
            if (!TryNormalizeChar(ch, out var norm))
            {
                ShowInvalidHint();
                return;
            }
            chars[len++] = norm;
        }
        if (len == 0)
            return;

        ResetHint();
        var normalized = new string(chars, 0, len);
        if (normalized.Length >= TotalLength)
        {
            Distribute(0, normalized.AsSpan(0, TotalLength));
            return;
        }

        var box = _boxes[index];
        var before = box.Text[..box.SelectionStart];
        var after = box.Text[(box.SelectionStart + box.SelectionLength)..];
        var combined = before + normalized + after;
        if (combined.Length > GroupLength)
            Distribute(index, combined.AsSpan());
        else
            ApplySingleBox(index, combined, before.Length + normalized.Length);
    }

    private void ApplySingleBox(int index, string text, int caret)
    {
        var box = _boxes[index];
        var prev = _lastLengths[index];
        _updating = true;
        try
        {
            box.Text = text;
            box.SelectionStart = Math.Clamp(caret, 0, text.Length);
            box.SelectionLength = 0;
            _lastLengths[index] = text.Length;
        }
        finally
        {
            _updating = false;
        }
        UpdateChrome();
        Changed?.Invoke(this, EventArgs.Empty);
        if (text.Length == GroupLength && prev < GroupLength && box.SelectionStart == GroupLength && index < GroupCount - 1)
            FocusBox(index + 1, atEnd: true);
    }

    private void OnBoxTextChanged(int index)
    {
        if (_updating)
            return;

        var box = _boxes[index];
        var prev = _lastLengths[index];
        var curr = box.Text.Length;
        _lastLengths[index] = curr;
        UpdateChrome();
        Changed?.Invoke(this, EventArgs.Empty);

        if (curr == GroupLength && prev < GroupLength && box.SelectionStart == GroupLength && index < GroupCount - 1)
            FocusBox(index + 1, atEnd: true);
    }

    private void OnBoxPreviewKeyDown(int index, KeyRoutedEventArgs e)
    {
        var box = _boxes[index];
        var ctrl = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(CoreVirtualKeyStates.Down);
        switch (e.Key)
        {
            case VirtualKey.Back when ctrl:
                Clear();
                FocusFirst();
                e.Handled = true;
                break;

            case VirtualKey.Back when box.SelectionLength == 0 && box.SelectionStart == 0 && index > 0:
                var prev = _boxes[index - 1];
                if (prev.Text.Length > 0)
                {
                    _updating = true;
                    try
                    {
                        prev.Text = prev.Text[..^1];
                        _lastLengths[index - 1] = prev.Text.Length;
                    }
                    finally
                    {
                        _updating = false;
                    }
                    UpdateChrome();
                    Changed?.Invoke(this, EventArgs.Empty);
                }
                FocusBox(index - 1, atEnd: true);
                e.Handled = true;
                break;

            case VirtualKey.Left when box.SelectionLength == 0 && box.SelectionStart == 0 && index > 0:
                FocusBox(index - 1, atEnd: true);
                e.Handled = true;
                break;

            case VirtualKey.Right when box.SelectionLength == 0 && box.SelectionStart == box.Text.Length && index < GroupCount - 1:
                FocusBox(index + 1, atEnd: false);
                e.Handled = true;
                break;
        }
    }

    private void Distribute(int startGroup, ReadOnlySpan<char> text)
    {
        var target = startGroup;
        var caret = 0;
        _updating = true;
        try
        {
            var pos = 0;
            for (var g = startGroup; g < GroupCount && pos < text.Length; g++)
            {
                var take = Math.Min(GroupLength, text.Length - pos);
                _boxes[g].Text = text.Slice(pos, take).ToString();
                _lastLengths[g] = take;
                pos += take;
                target = g;
                caret = take;
            }
            if (startGroup == 0 && text.Length == TotalLength)
            {
                target = GroupCount - 1;
                caret = GroupLength;
            }
        }
        finally
        {
            _updating = false;
        }
        UpdateChrome();
        Changed?.Invoke(this, EventArgs.Empty);

        if (caret == GroupLength && target < GroupCount - 1)
            FocusBox(target + 1, atEnd: false);
        else
            FocusBox(target, caret);
    }

    private void FocusBox(int index, bool atEnd)
    {
        var box = _boxes[index];
        box.Focus(FocusState.Programmatic);
        box.SelectionStart = atEnd ? box.Text.Length : 0;
        box.SelectionLength = 0;
    }

    private void FocusBox(int index, int caret)
    {
        var box = _boxes[index];
        box.Focus(FocusState.Programmatic);
        box.SelectionStart = Math.Clamp(caret, 0, box.Text.Length);
        box.SelectionLength = 0;
    }

    private void UpdateChrome()
    {
        var length = Length;
        CounterText.Text = $"{length} / {TotalLength}";
        CounterText.Foreground = (Brush)Application.Current.Resources[
            length == TotalLength ? "Passw0rdGoodBrush" : "TextFillColorSecondaryBrush"];
        ClearButton.Visibility = length > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ShowInvalidHint()
    {
        HintText.Text = InvalidCharHint;
        HintText.Foreground = (Brush)Application.Current.Resources["SystemFillColorCautionBrush"];
    }

    private void ResetHint()
    {
        HintText.Text = DefaultHint;
        HintText.Foreground = (Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
    }

    /// <summary>Matches passw0rd-vault's Crockford base32 decoder (O→0, I/L→1, U rejected).</summary>
    private static bool TryNormalizeChar(char c, out char normalized)
    {
        var upper = char.ToUpperInvariant(c);
        switch (upper)
        {
            case >= '0' and <= '9':
                normalized = upper;
                return true;
            case 'O':
                normalized = '0';
                return true;
            case 'I' or 'L':
                normalized = '1';
                return true;
            case >= 'A' and <= 'Z' when upper != 'U':
                normalized = upper;
                return true;
            default:
                normalized = default;
                return false;
        }
    }
}
