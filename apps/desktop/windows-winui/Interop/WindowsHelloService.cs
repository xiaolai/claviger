using System.Runtime.InteropServices;
using Windows.Foundation;
using Windows.Security.Credentials.UI;
using WinRT;

namespace Claviger.WinUI.Interop;

/// <summary>
/// Windows Hello biometric / PIN gate for desktop WinUI 3 via raw `combase.dll`
/// activation of `IUserConsentVerifierInterop::RequestVerificationForWindowAsync`
/// using explicit `IntPtr` HSTRINGs (zero deprecated `UnmanagedType.HString`).
/// </summary>
public sealed class WindowsHelloService
{
    private const string RuntimeClassName = "Windows.Security.Credentials.UI.UserConsentVerifier";
    private static readonly Guid InteropIid = new("39E050C3-4E74-441A-8DC0-B81104DF949C");
    private static readonly Guid AsyncOpIid = typeof(IAsyncOperation<UserConsentVerificationResult>).GUID;

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int WindowsCreateString(
        [MarshalAs(UnmanagedType.LPWStr)] string sourceString,
        int length,
        out IntPtr hstring);

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int WindowsDeleteString(IntPtr hstring);

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int RoGetActivationFactory(
        IntPtr activatableClassId,
        [In] ref Guid iid,
        out IntPtr factory);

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
            IAsyncOperation<UserConsentVerificationResult>? op = StartWindowVerification(hwnd, prompt);
            if (op is null)
            {
                return (false, "Windows Hello failed to start verification.");
            }
            var result = await op;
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

    private static unsafe IAsyncOperation<UserConsentVerificationResult>? StartWindowVerification(IntPtr hwnd, string prompt)
    {
        IntPtr classHstr = IntPtr.Zero;
        IntPtr promptHstr = IntPtr.Zero;
        IntPtr factoryPtr = IntPtr.Zero;
        IntPtr asyncPtr = IntPtr.Zero;
        try
        {
            Marshal.ThrowExceptionForHR(WindowsCreateString(RuntimeClassName, RuntimeClassName.Length, out classHstr));
            Marshal.ThrowExceptionForHR(WindowsCreateString(prompt, prompt.Length, out promptHstr));
            Guid iid = InteropIid;
            Marshal.ThrowExceptionForHR(RoGetActivationFactory(classHstr, ref iid, out factoryPtr));
            if (factoryPtr == IntPtr.Zero) return null;

            // IUserConsentVerifierInterop inherits IInspectable (6 vtable slots: 3 IUnknown + 3 IInspectable).
            // Slot 6: RequestVerificationForWindowAsync(HWND, HSTRING, REFIID, void**).
            void** vtable = *(void***)factoryPtr;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, Guid*, IntPtr*, int>)vtable[6];
            Guid opIid = AsyncOpIid;
            Marshal.ThrowExceptionForHR(fn(factoryPtr, hwnd, promptHstr, &opIid, &asyncPtr));
            if (asyncPtr == IntPtr.Zero) return null;
            return MarshalInterface<IAsyncOperation<UserConsentVerificationResult>>.FromAbi(asyncPtr);
        }
        finally
        {
            if (asyncPtr != IntPtr.Zero) Marshal.Release(asyncPtr);
            if (factoryPtr != IntPtr.Zero) Marshal.Release(factoryPtr);
            if (promptHstr != IntPtr.Zero) _ = WindowsDeleteString(promptHstr);
            if (classHstr != IntPtr.Zero) _ = WindowsDeleteString(classHstr);
        }
    }
}
