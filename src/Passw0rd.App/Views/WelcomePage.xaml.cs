using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Passw0rd.App.Services;

namespace Passw0rd.App.Views;

public sealed partial class WelcomePage : Page
{
    public WelcomePage()
    {
        InitializeComponent();
        Loaded += (_, _) => CreateButton.Focus(FocusState.Programmatic);
    }

    private async void OnCreate(object sender, RoutedEventArgs e) => await SecureDialogs.CreateVaultAsync();

    private async void OnOpen(object sender, RoutedEventArgs e) => await SecureDialogs.OpenVaultAsync();

    private void OnBitwarden(object sender, RoutedEventArgs e) => App.Window.ShowBitwardenLogin();
}
