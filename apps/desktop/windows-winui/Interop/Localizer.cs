using System.Text.RegularExpressions;
using Microsoft.Windows.ApplicationModel.Resources;

namespace Claviger.WinUI.Interop;

/// <summary>
/// Dynamic 22-locale lookup over Spina-generated `Strings/&lt;locale&gt;/Resources.resw`
/// bundled in the unpackaged WinUI 3 PRI archive. Falls back cleanly to English.
/// </summary>
public static class Localizer
{
    private static readonly object Sync = new();
    private static readonly Regex CFormatToken = new("%(?:d|s)", RegexOptions.Compiled);
    private static ResourceManager? _manager;
    private static ResourceContext? _context;
    private static string _locale = "en-US";

    public static string CurrentLocale => _locale;

    public static string Format(string key, string fallback, params object[] args)
    {
        string template = Get(key, fallback);
        if (args.Length == 0) return template;
        string escaped = template.Replace("{", "{{").Replace("}", "}}");
        int idx = 0;
        string dotNetTemplate = CFormatToken.Replace(escaped, _ => idx < args.Length ? $"{{{idx++}}}" : string.Empty);
        return string.Format(System.Globalization.CultureInfo.CurrentCulture, dotNetTemplate, args);
    }

    public static void SetLocale(string locale)
    {
        if (string.IsNullOrWhiteSpace(locale)) return;
        lock (Sync)
        {
            _locale = locale;
            try
            {
                _manager ??= new ResourceManager();
                _context ??= _manager.CreateResourceContext();
                _context.QualifierValues["Language"] = NormalizeTag(locale);
            }
            catch
            {
                _context = null;
            }
        }
    }

    public static string Get(string key, string fallback)
    {
        if (string.IsNullOrWhiteSpace(key)) return fallback;
        lock (Sync)
        {
            try
            {
                _manager ??= new ResourceManager();
                if (_context is null)
                {
                    _context = _manager.CreateResourceContext();
                    _context.QualifierValues["Language"] = NormalizeTag(_locale);
                }
                var candidate = _manager.MainResourceMap.TryGetValue($"Resources/{key}", _context);
                if (candidate is not null && !string.IsNullOrEmpty(candidate.ValueAsString))
                {
                    return candidate.ValueAsString;
                }
            }
            catch
            {
                // Keep UI responsive if a PRI qualifier lookup is unavailable.
            }
            return fallback;
        }
    }

    private static string NormalizeTag(string locale) => locale switch
    {
        "en" => "en-US",
        "ja" => "ja-JP",
        _ => locale,
    };
}
