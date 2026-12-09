using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Foundation;

namespace Passw0rd.App.Controls;

/// <summary>
/// Lays its children out left to right and starts a new line when one doesn't fit (tags such as
/// the domains of an equivalent-domain group). The toolkit's WrapPanel is in a package Passw0rd
/// doesn't otherwise need.
/// </summary>
public sealed partial class WrapPanel : Panel
{
    public double HorizontalSpacing { get; set; } = 6;

    public double VerticalSpacing { get; set; } = 6;

    protected override Size MeasureOverride(Size availableSize)
    {
        double x = 0, y = 0, line = 0, width = 0;
        foreach (var child in Children)
        {
            child.Measure(new Size(availableSize.Width, double.PositiveInfinity));
            var size = child.DesiredSize;
            if (size.Width == 0 && size.Height == 0)
                continue;
            if (x > 0 && x + size.Width > availableSize.Width)
            {
                y += line + VerticalSpacing;
                x = line = 0;
            }
            width = Math.Max(width, x + size.Width);
            x += size.Width + HorizontalSpacing;
            line = Math.Max(line, size.Height);
        }
        return new Size(width, y + line);
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        double x = 0, y = 0, line = 0;
        foreach (var child in Children)
        {
            var size = child.DesiredSize;
            if (size.Width == 0 && size.Height == 0)
                continue;
            if (x > 0 && x + size.Width > finalSize.Width)
            {
                y += line + VerticalSpacing;
                x = line = 0;
            }
            child.Arrange(new Rect(x, y, Math.Min(size.Width, finalSize.Width), size.Height));
            x += size.Width + HorizontalSpacing;
            line = Math.Max(line, size.Height);
        }
        return finalSize;
    }
}
