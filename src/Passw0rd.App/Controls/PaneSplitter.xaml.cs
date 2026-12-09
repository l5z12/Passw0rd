using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Windows.System;

namespace Passw0rd.App.Controls;

/// <summary>
/// A vertical strip between two panes that the user drags (or moves with the arrow keys) to change
/// the width of the pane on its left. Double-click or Home goes back to the default width. The
/// page connects it with <see cref="Attach"/>; the width chosen is kept in the settings by key.
/// </summary>
public sealed partial class PaneSplitter : UserControl
{
    private const double SmallStep = 16;
    private const double LargeStep = 64;

    private string _key = "";
    private Func<double> _maximum = () => double.MaxValue;
    private Action<double>? _apply;
    /// <summary>The width the user chose; <see cref="Length"/> fits it into the room there is.</summary>
    private double _preferred;
    private double _dragStartLength;
    private double _dragStartX;
    private bool _dragging;

    public PaneSplitter()
    {
        InitializeComponent();
        ProtectedCursor = InputSystemCursor.Create(InputSystemCursorShape.SizeWestEast);
        PointerEntered += (_, _) =>
        {
            _pointerOver = true;
            ShowLine();
        };
        PointerExited += (_, _) =>
        {
            _pointerOver = false;
            ShowLine();
        };
        PointerPressed += OnPointerPressed;
        PointerMoved += OnPointerMoved;
        PointerReleased += (_, e) => EndDrag(e.Pointer);
        PointerCaptureLost += (_, _) => EndDrag(null);
        DoubleTapped += (_, e) =>
        {
            e.Handled = true;
            SetLength(DefaultLength, save: true);
        };
        KeyDown += OnKeyDown;
        GotFocus += (_, _) => ShowLine();
        LostFocus += (_, _) => ShowLine();
    }

    public double Minimum { get; private set; }

    /// <summary>The widest the pane may get now (the room the other pane needs is left free).</summary>
    public double Maximum => Math.Max(Minimum, _maximum());

    public double DefaultLength { get; private set; }

    /// <summary>The pane's width now: the preferred one, within <see cref="Minimum"/> and <see cref="Maximum"/>.</summary>
    public double Length => Math.Clamp(_preferred, Minimum, Maximum);

    /// <summary>
    /// Connects the splitter to a pane: <paramref name="apply"/> sets its width, and is called again
    /// when <paramref name="host"/> changes size so the width keeps within <paramref name="maximum"/>.
    /// </summary>
    public void Attach(string key, double defaultLength, double minimum, Func<double> maximum, FrameworkElement host, Action<double> apply)
    {
        ArgumentNullException.ThrowIfNull(maximum);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(apply);
        _key = key;
        DefaultLength = defaultLength;
        Minimum = minimum;
        _maximum = maximum;
        _apply = apply;
        _preferred = App.Settings.Current.PaneWidths.TryGetValue(key, out var saved) && saved > 0 ? saved : defaultLength;
        host.SizeChanged += (_, _) => Apply();
        Apply();
    }

    private void Apply() => _apply?.Invoke(Length);

    private void SetLength(double length, bool save)
    {
        _preferred = Math.Clamp(length, Minimum, Maximum);
        Apply();
        if (save)
            Save();
    }

    private void Save()
    {
        var width = Math.Round(_preferred);
        try
        {
            App.Settings.Update(s =>
            {
                if (Math.Abs(width - DefaultLength) < 1)
                    s.PaneWidths.Remove(_key);
                else
                    s.PaneWidths[_key] = width;
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The width still applies until Passw0rd closes.
        }
    }

    private bool _pointerOver;

    /// <summary>The line shows while the splitter is hovered, dragged or focused from the keyboard.</summary>
    private void ShowLine() =>
        Line.Opacity = _dragging || _pointerOver || FocusState == FocusState.Keyboard ? 1 : 0;

    /// <summary>Pointer x in window coordinates (the splitter itself moves while dragged), mirrored for right-to-left.</summary>
    private double PointerX(PointerRoutedEventArgs e)
    {
        var x = e.GetCurrentPoint(null).Position.X;
        return FlowDirection == FlowDirection.RightToLeft ? -x : x;
    }

    private void OnPointerPressed(object sender, PointerRoutedEventArgs e)
    {
        if (_apply is null || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
            return;
        _dragStartLength = Length;
        _dragStartX = PointerX(e);
        _dragging = CapturePointer(e.Pointer);
        ShowLine();
        e.Handled = true;
    }

    private void OnPointerMoved(object sender, PointerRoutedEventArgs e)
    {
        if (!_dragging)
            return;
        SetLength(_dragStartLength + PointerX(e) - _dragStartX, save: false);
        e.Handled = true;
    }

    private void EndDrag(Pointer? pointer)
    {
        if (!_dragging)
            return;
        _dragging = false;
        if (pointer is not null)
            ReleasePointerCapture(pointer);
        ShowLine();
        Save();
    }

    private void OnKeyDown(object sender, KeyRoutedEventArgs e)
    {
        double? next = e.Key switch
        {
            VirtualKey.Left => Length - SmallStep,
            VirtualKey.Right => Length + SmallStep,
            VirtualKey.PageUp => Length - LargeStep,
            VirtualKey.PageDown => Length + LargeStep,
            VirtualKey.Home => DefaultLength,
            _ => null,
        };
        if (next is null || _apply is null)
            return;
        if (FlowDirection == FlowDirection.RightToLeft && e.Key is VirtualKey.Left or VirtualKey.Right)
            next = 2 * Length - next.Value;
        e.Handled = true;
        SetLength(next.Value, save: true);
    }

    protected override AutomationPeer OnCreateAutomationPeer() => new PaneSplitterAutomationPeer(this);

    /// <summary>Exposes the width as a range value, so assistive technology can read and set it.</summary>
    private sealed partial class PaneSplitterAutomationPeer(PaneSplitter owner)
        : FrameworkElementAutomationPeer(owner), IRangeValueProvider
    {
        private PaneSplitter Splitter => (PaneSplitter)Owner;

        protected override AutomationControlType GetAutomationControlTypeCore() => AutomationControlType.Thumb;

        protected override string GetClassNameCore() => nameof(PaneSplitter);

        protected override bool IsKeyboardFocusableCore() => true;

        protected override object? GetPatternCore(PatternInterface patternInterface) =>
            patternInterface == PatternInterface.RangeValue ? this : base.GetPatternCore(patternInterface);

        public bool IsReadOnly => false;
        public double LargeChange => LargeStep;
        public double SmallChange => SmallStep;
        public double Maximum => Splitter.Maximum;
        public double Minimum => Splitter.Minimum;
        public double Value => Splitter.Length;

        public void SetValue(double value) => Splitter.SetLength(value, save: true);
    }
}
