using CommunityToolkit.WinUI.Controls;
using Microsoft.UI.Xaml.Automation.Peers;
using Microsoft.UI.Xaml.Automation.Provider;

namespace Passw0rd.App.Controls;

/// <summary>
/// A clickable <see cref="SettingsCard"/> that UI Automation can activate (screen readers, UI tests).
/// The toolkit's peer announces the Invoke pattern but derives from ButtonBaseAutomationPeer, which
/// doesn't implement it, so invoking the card throws an invalid cast. Use <c>Command</c>, not Click:
/// the peer runs the command, as a click does.
/// </summary>
public partial class InvokableSettingsCard : SettingsCard
{
    protected override AutomationPeer OnCreateAutomationPeer() => new InvokableSettingsCardAutomationPeer(this);
}

public sealed partial class InvokableSettingsCardAutomationPeer(InvokableSettingsCard owner)
    : SettingsCardAutomationPeer(owner), IInvokeProvider
{
    public void Invoke()
    {
        if (Owner is InvokableSettingsCard { IsEnabled: true, IsClickEnabled: true, Command: { } command } card
            && command.CanExecute(card.CommandParameter))
        {
            command.Execute(card.CommandParameter);
        }
    }
}
