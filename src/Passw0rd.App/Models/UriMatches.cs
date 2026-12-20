using System.Collections.ObjectModel;
using Passw0rd.Core.Protocol;

namespace Passw0rd.App.Models;

/// <summary>Labels and ordering for <see cref="UriMatch"/> choices across Settings and item views.</summary>
public static class UriMatches
{
    private static readonly UriMatch[] s_perUri =
    [
        UriMatch.Default,
        UriMatch.Domain,
        UriMatch.Host,
        UriMatch.StartsWith,
        UriMatch.Regex,
        UriMatch.Exact,
        UriMatch.Never,
    ];

    private static readonly ReadOnlyCollection<string> s_perUriLabels =
        Array.AsReadOnly(Array.ConvertAll(s_perUri, Label));

    private static readonly (string Label, int Value)[] s_defaultChoices =
    [
        (Label(UriMatch.Domain), (int)UriMatch.Default),
        (Label(UriMatch.Host), (int)UriMatch.Host),
        (Label(UriMatch.StartsWith), (int)UriMatch.StartsWith),
        (Label(UriMatch.Regex), (int)UriMatch.Regex),
        (Label(UriMatch.Exact), (int)UriMatch.Exact),
        (Label(UriMatch.Never), (int)UriMatch.Never),
    ];

    /// <summary>Per-URI match labels in Bitwarden's order ("Default" first, then each explicit rule).</summary>
    public static IReadOnlyList<string> PerUriLabels => s_perUriLabels;

    /// <summary>Default URI match choices in Settings (<c>UriMatch</c> numbers; 0 means base domain).</summary>
    public static IReadOnlyList<(string Label, int Value)> DefaultChoices => s_defaultChoices;

    public static string Label(UriMatch match) => NonDefaultLabel(match) ?? "Default";

    /// <summary>Display label for an explicit match rule, or <see langword="null"/> for <see cref="UriMatch.Default"/> and unknown values.</summary>
    public static string? NonDefaultLabel(UriMatch match) => match switch
    {
        UriMatch.Domain => "Base domain",
        UriMatch.Host => "Host",
        UriMatch.StartsWith => "Starts with",
        UriMatch.Exact => "Exact",
        UriMatch.Regex => "Regular expression",
        UriMatch.Never => "Never",
        _ => null,
    };

    /// <summary>Resolves <see cref="UriMatch.Default"/> against the global default setting (unknown defaults to <see cref="UriMatch.Domain"/>).</summary>
    public static UriMatch Effective(UriMatch match, int defaultUriMatch) => match != UriMatch.Default
        ? match
        : (UriMatch)defaultUriMatch switch
        {
            UriMatch.Host => UriMatch.Host,
            UriMatch.StartsWith => UriMatch.StartsWith,
            UriMatch.Exact => UriMatch.Exact,
            UriMatch.Regex => UriMatch.Regex,
            UriMatch.Never => UriMatch.Never,
            _ => UriMatch.Domain,
        };

    public static int IndexOf(UriMatch match)
    {
        var index = Array.IndexOf(s_perUri, match);
        return index >= 0 ? index : 0;
    }

    public static int DefaultIndexOf(int value)
    {
        var index = Array.FindIndex(s_defaultChoices, x => x.Value == value);
        return index >= 0 ? index : 0;
    }

    public static UriMatch At(int index) =>
        (uint)index < (uint)s_perUri.Length ? s_perUri[index] : UriMatch.Default;
}
