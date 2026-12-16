using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Passw0rd.Core;
using Windows.Foundation;
using Windows.System;
using Windows.UI.Core;

namespace Passw0rd.App.Controls;

/// <summary>
/// A password box whose text never exists in .NET: each keystroke is forwarded to the core's
/// <see cref="SecureInputBuffer"/>, and the control only learns the character count. Use
/// <see cref="Buffer"/> to reference the text in core requests.
/// </summary>
public sealed partial class SecureInputBox : UserControl
{
    public static readonly DependencyProperty HeaderProperty = DependencyProperty.Register(
        nameof(Header), typeof(string), typeof(SecureInputBox),
        new PropertyMetadata(null, (d, _) => ((SecureInputBox)d).UpdateHeader()));

    public static readonly DependencyProperty PlaceholderTextProperty = DependencyProperty.Register(
        nameof(PlaceholderText), typeof(string), typeof(SecureInputBox),
        new PropertyMetadata(null, (d, _) =>
        {
            var box = (SecureInputBox)d;
            box.UpdateHeader();
            box.Render();
        }));

    private SecureInputBuffer? _buffer;

    public SecureInputBox()
    {
        InitializeComponent();
        CharacterReceived += OnCharacterReceived;
        KeyDown += OnKeyDown;
        PointerPressed += (_, _) => Focus(FocusState.Pointer);
        GotFocus += (_, _) => { SetFocusVisual(true); UpdateCapsLock(); };
        LostFocus += (_, _) => SetFocusVisual(false);
        Loaded += (_, _) => Render();
        // The buffer is wiped and released as soon as the control leaves the tree.
        Unloaded += (_, _) => ReleaseBuffer();
    }

    public string? Header
    {
        get => (string?)GetValue(HeaderProperty);
        set => SetValue(HeaderProperty, value);
    }

    public string? PlaceholderText
    {
        get => (string?)GetValue(PlaceholderTextProperty);
        set => SetValue(PlaceholderTextProperty, value);
    }

    /// <summary>The core-side text buffer (created on first use).</summary>
    public SecureInputBuffer Buffer
    {
        get
        {
            if (_buffer is null)
            {
                _buffer = new SecureInputBuffer();
                _buffer.Changed += (_, _) => { Render(); LengthChanged?.Invoke(this, EventArgs.Empty); };
            }
            return _buffer;
        }
    }

    public int Length => _buffer?.Length ?? 0;

    /// <summary>Enter was pressed.</summary>
    public event EventHandler? Submitted;

    public event EventHandler? LengthChanged;

    public void Clear()
    {
        if (_buffer is null)
            return;
        try
        {
            _buffer.Clear();
        }
        catch (CoreException)
        {
            ReleaseBuffer();
        }
    }

    /// <summary>Wipes and frees the core-side buffer immediately (used when switching to secure desktop).</summary>
    public void ReleaseBuffer()
    {
        var hadContent = Length > 0;
        _buffer?.Dispose();
        _buffer = null;
        Render();
        if (hadContent)
            LengthChanged?.Invoke(this, EventArgs.Empty);
    }

    private void OnCharacterReceived(UIElement sender, CharacterReceivedRoutedEventArgs e)
    {
        if (!IsEnabled || !IsLoaded)
            return;
        if (e.Character >= ' ' && e.Character != '\u007f')
        {
            try
            {
                Buffer.Append(e.Character);
            }
            catch (CoreException)
            {
                // Core rejected normal-desktop input (e.g. while secure desktop is active).
                ReleaseBuffer();
            }
            e.Handled = true;
        }
    }

    private void OnKeyDown(object sender, KeyRoutedEventArgs e)
    {
        if (!IsEnabled || !IsLoaded)
            return;
        var ctrl = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.Control).HasFlag(CoreVirtualKeyStates.Down);
        try
        {
            switch (e.Key)
            {
                case VirtualKey.Back when ctrl:
                    Buffer.Clear();
                    e.Handled = true;
                    break;
                case VirtualKey.Back:
                    Buffer.Backspace();
                    e.Handled = true;
                    break;
                case VirtualKey.Enter when Submitted is not null:
                    // Without a handler, Enter bubbles up (e.g. to a dialog's default button).
                    Submitted.Invoke(this, EventArgs.Empty);
                    e.Handled = true;
                    break;
                case VirtualKey.V when ctrl:
                    Buffer.Paste();
                    e.Handled = true;
                    break;
                case VirtualKey.CapitalLock:
                    break;
            }
        }
        catch (CoreException)
        {
            ReleaseBuffer();
        }
        UpdateCapsLock();
    }

    private void UpdateCapsLock()
    {
        var on = InputKeyboardSource.GetKeyStateForCurrentThread(VirtualKey.CapitalLock).HasFlag(CoreVirtualKeyStates.Locked);
        CapsLockIcon.Visibility = on && FocusState != FocusState.Unfocused ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SetFocusVisual(bool focused)
    {
        Frame.BorderBrush = (Brush)Application.Current.Resources[focused ? "AccentFillColorDefaultBrush" : "TextControlBorderBrush"];
        Frame.BorderThickness = focused ? new Thickness(1, 1, 1, 2) : new Thickness(1);
        if (!focused)
            CapsLockIcon.Visibility = Visibility.Collapsed;
    }

    private void UpdateHeader()
    {
        HeaderText.Text = Header ?? "";
        HeaderText.Visibility = string.IsNullOrEmpty(Header) ? Visibility.Collapsed : Visibility.Visible;
        AutomationProperties.SetName(this, Header ?? PlaceholderText ?? "Password");
    }

    private void Render()
    {
        var length = Length;
        // Bullets are capped so the width does not grow without bound.
        Bullets.Text = new string('●', Math.Min(length, 48));
        Placeholder.Text = PlaceholderText ?? "";
        Placeholder.Visibility = length == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (length > 0)
            DispatcherQueue?.TryEnqueue(() => BulletsScroll.ChangeView(BulletsScroll.ScrollableWidth, null, null, disableAnimation: true));
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var desired = base.MeasureOverride(availableSize);
        // Never widen a dialog or parent layout as bullets are typed (like PasswordBox):
        // width comes from the parent container or explicit Width/MinWidth.
        var headerWidth = HeaderText.Visibility == Visibility.Visible ? HeaderText.DesiredSize.Width : 0;
        var placeholderWidth = string.IsNullOrEmpty(PlaceholderText) ? 0 : Placeholder.DesiredSize.Width + 28;
        var stableWidth = Math.Max(MinWidth, Math.Max(64, Math.Max(headerWidth, placeholderWidth)));
        var width = double.IsNaN(Width)
            ? Math.Min(availableSize.Width, stableWidth)
            : Math.Min(availableSize.Width, Width);
        return new Size(width, desired.Height);
    }

    protected override AutomationPeer OnCreateAutomationPeer() => new SecureInputAutomationPeer(this);

    /// <summary>
    /// Exposes the box to UI Automation like a PasswordBox: assistive technology and automation can
    /// set the value (it is forwarded into the core one character at a time) but never read it.
    /// </summary>
    private sealed partial class SecureInputAutomationPeer(SecureInputBox owner)
        : FrameworkElementAutomationPeer(owner), Microsoft.UI.Xaml.Automation.Provider.IValueProvider
    {
        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Edit;

        protected override bool IsPasswordCore() => true;

        protected override string GetClassNameCore() => nameof(SecureInputBox);

        protected override bool IsKeyboardFocusableCore() => true;

        protected override object? GetPatternCore(PatternInterface patternInterface) =>
            patternInterface == PatternInterface.Value ? this : base.GetPatternCore(patternInterface);

        public bool IsReadOnly => false;

        /// <summary>Never reveals the text (same contract as PasswordBox).</summary>
        public string Value => "";

        public void SetValue(string value)
        {
            var box = (SecureInputBox)Owner;
            if (!box.IsEnabled || box.Visibility != Visibility.Visible || !box.IsLoaded)
                return;
            try
            {
                box.Buffer.Clear();
                foreach (var c in value ?? "")
                {
                    if (c >= ' ' && c != '\u007f')
                        box.Buffer.Append(c);
                }
            }
            catch (CoreException)
            {
                box.ReleaseBuffer();
            }
        }
    }
}
