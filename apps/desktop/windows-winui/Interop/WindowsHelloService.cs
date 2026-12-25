using System.Runtime.InteropServices;
using Windows.Security.Credentials.UI;
using WinRT;

namespace Claviger.WinUI.Interop;

/// <summary>
/// Windows Hello biometric / PIN gate for desktop WinUI 3 via
/// `IUserConsentVerifierInterop::RequestVerificationForWindowAsync(hwnd, ...)`.
/// Fails closed and returns explicit status reasons instead of swallowing errors silently.
/// </summary>
public sealed class WindowsHelloService
{
    [ComImport]
    [Guid("39E050C3-4E74-441A-8DC0-B81104DF949C")]
    [InterfaceType(ComInterfaceType.InterfaceIsIInspectable)]
    private interface IUserConsentVerifierInterop
    {
        IntPtr RequestVerificationForWindowAsync(
            IntPtr appWindow,
            [MarshalAs(UnmanagedType.HString)] string message,
            [In] ref Guid riid);
    }

    private static readonly Guid IAsyncOperationResultGuid = typeof(Windows.Foundation.IAsyncOperation<UserConsentVerificationResult>).GUID;

    public async Task<bool> IsAvailableAsync()
    {
        try
        {
            var avail = await UserConsentVerifier.CheckAvailabilityAsync();
            return avail == UserConsentVerifierAvailability.Available;
        }
        catch
        {
            return false;
        }
    }

    public async Task<(bool Verified, string? Error)> VerifyForWindowAsync(IntPtr hwnd, string prompt)
    {
        if (hwnd == IntPtr.Zero)
        {
            return (false, "Missing parent window handle for Windows Hello.");
        }
        try
        {
            var interop = UserConsentVerifier.As<IUserConsentVerifierInterop>();
            Guid riid = IAsyncOperationResultGuid;
            IntPtr asyncPtr = interop.RequestVerificationForWindowAsync(hwnd, prompt, ref riid);
            if (asyncPtr == IntPtr.Zero)
            {
                return (false, "Windows Hello failed to start verification.");
            }
            var asyncOp = MarshalInterface<Windows.Foundation.IAsyncOperation<UserConsentVerificationResult>>.FromAbi(asyncPtr);
            Marshal.Release(asyncPtr);
            var result = await asyncOp;
            return result switch
            {
                UserConsentVerificationResult.Verified => (true, null),
                UserConsentVerificationResult.Canceled => (false, "Windows Hello verification was canceled."),
                UserConsentVerificationResult.RetriesExhausted => (false, "Windows Hello retries exhausted."),
                UserConsentVerificationResult.DisabledByPolicy => (false, "Windows Hello is disabled by policy."),
                _ => (false, $"Windows Hello verification failed ({result})."),
            };
        }
        catch (Exception ex)
        {
            return (false, $"Windows Hello error: {ex.Message}");
        }
    }
}
