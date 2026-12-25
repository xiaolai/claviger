using Claviger.WinUI.Interop;
using Claviger.WinUI.State;
using Microsoft.UI.Xaml;
using Microsoft.Win32;

namespace Claviger.WinUI;

public partial class App : Application
{
    public static KernelClient Kernel { get; private set; } = null!;
    public static ClavigerVaultStore Store { get; private set; } = null!;
    public static MainWindow? MainWin { get; private set; }

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            string msg = $"[{DateTime.UtcNow:o}] {e.Exception?.GetType().Name}: {e.Message}\n{e.Exception?.StackTrace}\n";
            System.Diagnostics.Debug.WriteLine(msg);
#if CLAVIGER_FIXTURE
            try { File.AppendAllText(Path.Combine(Path.GetTempPath(), "claviger-winui-diag.log"), msg); } catch { }
#endif
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        string[] cmdArgs = Environment.GetCommandLineArgs();
        string? routeArg = ParseArg(cmdArgs, "--route");
        string? themeArg = ParseArg(cmdArgs, "--theme");
        string? localeArg = ParseArg(cmdArgs, "--locale");
        string? fixtureArg = ParseArg(cmdArgs, "--fixture");
        string? capturePath = ParseArg(cmdArgs, "--capture-exit");

        Kernel = new KernelClient();
        Store = new ClavigerVaultStore(Kernel, new DpapiCacheService(), new WindowsHelloService());

        MainWin = new MainWindow(Store, routeArg, themeArg, localeArg, fixtureArg, capturePath);
        MainWin.Activate();

        SystemEvents.SessionSwitch += (_, e) =>
        {
            if (e.Reason == SessionSwitchReason.SessionLock || e.Reason == SessionSwitchReason.RemoteDisconnect)
            {
                // Synchronously invalidate all in-flight auth/reveal/generation operations before queuing UI lock.
                Store.InvalidateSession();
                MainWin?.DispatcherQueue.TryEnqueue(() => _ = Store.LockAsync());
            }
        };
    }

    private static string? ParseArg(string[] args, string flag)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                return args[i + 1];
            }
            if (args[i].StartsWith(flag + "=", StringComparison.OrdinalIgnoreCase))
            {
                return args[i][(flag.Length + 1)..];
            }
        }
        return null;
    }
}
