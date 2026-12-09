using Microsoft.UI.Xaml.Data;

namespace Passw0rd.App.Converters;

/// <summary>True when the bound value is non-null (and non-empty for strings).</summary>
public sealed partial class NotNullConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) =>
        value is string s ? s.Length > 0 : value is not null;

    public object ConvertBack(object value, Type targetType, object parameter, string language) =>
        throw new NotSupportedException();
}
