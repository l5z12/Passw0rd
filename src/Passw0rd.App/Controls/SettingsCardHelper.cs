using CommunityToolkit.WinUI.Controls;
using Microsoft.UI.Xaml;

namespace Passw0rd.App.Controls;

/// <summary>
/// <c>VerticalContentSpacing="True"</c> on a <see cref="SettingsCard"/> with
/// <c>ContentAlignment="Vertical"</c> puts the card in the toolkit's own <c>ContentSpacing</c>
/// state, which leaves <c>SettingsCardVerticalHeaderContentSpacing</c> between the description and
/// the content. Without it the content touches the description. The toolkit picks that state in
/// OnApplyTemplate, before the <c>Vertical</c> state trigger has fired, so it picks
/// <c>NoContentSpacing</c>. Its only other chance is <c>CurrentStateChanged</c>, and WinUI doesn't
/// raise that event for state changes made by a trigger.
/// </summary>
public static class SettingsCardHelper
{
    private const string ContentSpacingState = "ContentSpacing";

    public static readonly DependencyProperty VerticalContentSpacingProperty = DependencyProperty.RegisterAttached(
        "VerticalContentSpacing",
        typeof(bool),
        typeof(SettingsCardHelper),
        new PropertyMetadata(false, OnVerticalContentSpacingChanged));

    public static bool GetVerticalContentSpacing(SettingsCard card) => (bool)card.GetValue(VerticalContentSpacingProperty);

    public static void SetVerticalContentSpacing(SettingsCard card, bool value) => card.SetValue(VerticalContentSpacingProperty, value);

    private static void OnVerticalContentSpacingChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not SettingsCard card)
            return;
        card.Loaded -= OnCardLoaded;
        if (e.NewValue is true)
        {
            card.Loaded += OnCardLoaded;
            if (card.IsLoaded)
                ApplySpacing(card);
        }
    }

    // Loaded fires again each time a collapsed SettingsExpander opens; the state is reapplied then too.
    private static void OnCardLoaded(object sender, RoutedEventArgs e) => ApplySpacing((SettingsCard)sender);

    private static void ApplySpacing(SettingsCard card)
    {
        if (card.ContentAlignment != ContentAlignment.Vertical || card.Content is null)
            return;
        // OnApplyTemplate resets the state to NoContentSpacing, so make sure it has already run.
        // ApplyTemplate does nothing when the template is already applied.
        card.ApplyTemplate();
        VisualStateManager.GoToState(card, ContentSpacingState, false);
    }
}
