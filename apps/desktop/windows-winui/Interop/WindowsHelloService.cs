using Windows.Security.Credentials.UI;

namespace Claviger.WinUI.Interop;

/// <summary>
/// Windows Hello biometric / PIN gate via `UserConsentVerifier`. Fails closed when unavailable.
/// </summary>
public sealed class WindowsHelloService
{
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

    public async Task<bool> VerifyAsync(string prompt)
    {
        try
        {
            var result = await UserConsentVerifier.RequestVerificationAsync(prompt);
            return result == UserConsentVerificationResult.Verified;
        }
        catch
        {
            return false;
        }
    }
}
