using Microsoft.Windows.ApplicationModel.Resources;

namespace Claviger.WinUI.Interop;

/// <summary>
/// Dynamic 22-locale lookup over Spina-generated `Strings/&lt;locale&gt;/Resources.resw`
/// bundled in the unpackaged WinUI 3 PRI archive. Falls back cleanly to English.
/// </summary>
public static class Localizer
{
    private static readonly object Sync = new();
    private static ResourceManager? _manager;
    private static ResourceContext? _context;
    private static string _locale = "en-US";

    public static string CurrentLocale => _locale;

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
