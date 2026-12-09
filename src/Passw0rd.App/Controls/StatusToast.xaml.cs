using System.Windows.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Controls;

namespace Passw0rd.App.Controls;

/// <summary>
/// A short confirmation ("Saved", "Password copied") floating over a page: shown while
/// <see cref="Message"/> has text, collapsed otherwise. Replaces an InfoBar, which sometimes stayed
/// on screen as an empty bar with only its icon. With <see cref="ActionText"/> set it also offers
/// one follow-up (Undo), which runs <see cref="ActionCommand"/>.
/// </summary>
public sealed partial class StatusToast : UserControl
{
    public static readonly DependencyProperty MessageProperty = DependencyProperty.Register(
        nameof(Message), typeof(string), typeof(StatusToast),
        new PropertyMetadata(null, (d, _) => ((StatusToast)d).Render()));

    public static readonly DependencyProperty ActionTextProperty = DependencyProperty.Register(
        nameof(ActionText), typeof(string), typeof(StatusToast),
        new PropertyMetadata(null, (d, _) => ((StatusToast)d).Render()));

    public static readonly DependencyProperty ActionCommandProperty = DependencyProperty.Register(
        nameof(ActionCommand), typeof(ICommand), typeof(StatusToast), new PropertyMetadata(null));

    public static readonly DependencyProperty IsWarningProperty = DependencyProperty.Register(
        nameof(IsWarning), typeof(bool), typeof(StatusToast),
        new PropertyMetadata(false, (d, _) => ((StatusToast)d).Render()));

    public StatusToast()
    {
        InitializeComponent();
    }

    public string? Message
    {
        get => (string?)GetValue(MessageProperty);
        set => SetValue(MessageProperty, value);
    }

    public string? ActionText
    {
        get => (string?)GetValue(ActionTextProperty);
        set => SetValue(ActionTextProperty, value);
    }

    public ICommand? ActionCommand
    {
        get => (ICommand?)GetValue(ActionCommandProperty);
        set => SetValue(ActionCommandProperty, value);
    }

    /// <summary>A caution icon instead of the check mark: the message points something out.</summary>
    public bool IsWarning
    {
        get => (bool)GetValue(IsWarningProperty);
        set => SetValue(IsWarningProperty, value);
    }

    private void OnAction(object sender, RoutedEventArgs e)
    {
        if (ActionCommand is { } command && command.CanExecute(null))
            command.Execute(null);
    }

    private void Render()
    {
        var text = Message ?? "";
        var changed = MessageText.Text != text;
        MessageText.Text = text;
        ActionButton.Content = ActionText;
        DoneIcon.Visibility = IsWarning ? Visibility.Collapsed : Visibility.Visible;
        WarningIcon.Visibility = IsWarning ? Visibility.Visible : Visibility.Collapsed;
        ActionButton.Visibility = text.Length > 0 && !string.IsNullOrEmpty(ActionText) ? Visibility.Visible : Visibility.Collapsed;
        Visibility = text.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        // Screen readers announce the message (MessageText is a polite live region).
        if (changed && text.Length > 0)
            FrameworkElementAutomationPeer.CreatePeerForElement(MessageText)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
}
