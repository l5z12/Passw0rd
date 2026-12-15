using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Passw0rd.App.Services;
using Passw0rd.App.ViewModels;

namespace Passw0rd.App.Views;

public sealed partial class AboutPage : Page
{
    private static readonly Uri s_licenseUri = new("https://www.gnu.org/licenses/gpl-3.0.html");
    private static readonly Uri s_repositoryUri = new("https://github.com/l5z12/passw0rd");

    public AboutPage()
    {
        InitializeComponent();
    }

    public AboutViewModel ViewModel { get; } = new();

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        ViewModel.RefreshCommand.Execute(null);
    }

    private async void OnOpenLicense(object sender, RoutedEventArgs e) =>
        await Links.OpenAsync(s_licenseUri);

    private async void OnOpenRepository(object sender, RoutedEventArgs e) =>
        await Links.OpenAsync(s_repositoryUri);
}
