using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Claviger.WinUI.Interop;

public enum CacheLoadStatus
{
    Ok,
    Missing,
    Corrupt,
}

public readonly record struct CacheLoadResult(
    CacheLoadStatus Status,
    byte[]? Key32 = null,
    byte[]? Envelope = null,
    string? Error = null);

/// <summary>
/// Windows DPAPI offline cache envelope reader/writer compatible byte-for-byte with
/// frozen Win32 C17 `apps/desktop/windows/cache.c`:
///   [uint32 LE dpapi_key_len][dpapi_encrypted_32B_key][claviger_desktop_seal_envelope]
/// Supports the full 64 MiB legacy envelope limit (paired with 96 MiB kernel command cap)
/// and validates reparse-point + size strictly on the opened file handle (no TOCTOU).
/// </summary>
public sealed class DpapiCacheService
{
    private const uint CryptProtectUiForbidden = 0x1;
    private const uint GenericRead = 0x80000000;
    private const uint FileShareReadDelete = 0x1 | 0x4;
    private const uint OpenExisting = 3;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileAttributeReparsePoint = 0x00000400;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int MaxKeyBlob = 65_536;
    private const int MaxEnvelope = 64 * 1024 * 1024;

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public uint cbData;
        public IntPtr pbData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [DllImport("Crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("Crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("Kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("Kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle hFile,
        out ByHandleFileInformation lpFileInformation);

    [DllImport("Kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public string CacheDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Claviger");

    public string GetCachePath(string cacheId)
    {
        if (string.IsNullOrWhiteSpace(cacheId) || cacheId.Contains('/') || cacheId.Contains('\\') || cacheId.Contains(".."))
        {
            throw new ArgumentException("Invalid cache identifier.", nameof(cacheId));
        }
        return Path.Combine(CacheDirectory, cacheId + ".cache");
    }

    public bool Exists(string cacheId) => File.Exists(GetCachePath(cacheId));

    public void Save(string cacheId, byte[] rawKey32, byte[] envelope)
    {
        if (rawKey32.Length != 32) throw new ArgumentException("Expected 32-byte cache key.", nameof(rawKey32));
        if (envelope.Length == 0 || envelope.Length > MaxEnvelope)
        {
            throw new ArgumentException($"Offline cache envelope must be 1–{MaxEnvelope / (1024 * 1024)} MiB.", nameof(envelope));
        }

        Directory.CreateDirectory(CacheDirectory);
        byte[] protectedKey = Protect(rawKey32, "Claviger offline vault");
        if (protectedKey.Length == 0 || protectedKey.Length > MaxKeyBlob)
        {
            throw new InvalidOperationException("DPAPI protected key exceeded safe size bounds.");
        }

        string dest = GetCachePath(cacheId);
        string temp = dest + ".tmp." + Guid.NewGuid().ToString("N");
        try
        {
            using (var fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            using (var bw = new BinaryWriter(fs))
            {
                bw.Write((uint)protectedKey.Length);
                bw.Write(protectedKey);
                bw.Write(envelope);
                fs.Flush(flushToDisk: true);
            }
            File.Move(temp, dest, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            throw;
        }
    }

    public CacheLoadResult TryLoad(string cacheId)
    {
        string path;
        try
        {
            path = GetCachePath(cacheId);
        }
        catch (ArgumentException ex)
        {
            return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: ex.Message);
        }

        try
        {
            // Open directly with FILE_FLAG_OPEN_REPARSE_POINT and inspect the handle itself (zero TOCTOU).
            using SafeFileHandle handle = CreateFileW(
                path, GenericRead, FileShareReadDelete, IntPtr.Zero, OpenExisting, FileFlagOpenReparsePoint, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                if (err is ErrorFileNotFound or ErrorPathNotFound)
                {
                    return new CacheLoadResult(CacheLoadStatus.Missing);
                }
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: $"Unable to open offline cache (win32 {err}).");
            }
            if (!GetFileInformationByHandle(handle, out ByHandleFileInformation info))
            {
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Unable to inspect offline cache metadata.");
            }
            if ((info.dwFileAttributes & FileAttributeReparsePoint) != 0)
            {
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Offline cache file is a reparse point.");
            }
            long fileSize = ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
            if (fileSize <= sizeof(uint) || fileSize > (long)MaxEnvelope + MaxKeyBlob + sizeof(uint))
            {
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Offline cache file size is invalid.");
            }

            using var fs = new FileStream(handle, FileAccess.Read);
            using var br = new BinaryReader(fs);
            uint keyLen = br.ReadUInt32();
            if (keyLen == 0 || keyLen > MaxKeyBlob || sizeof(uint) + (long)keyLen >= fileSize)
            {
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Offline cache header is corrupted.");
            }

            byte[] protectedKey = br.ReadBytes((int)keyLen);
            int envLen = (int)(fileSize - sizeof(uint) - keyLen);
            if (envLen <= 0 || envLen > MaxEnvelope)
            {
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Offline cache envelope exceeds safe bounds.");
            }

            byte[] envelope = br.ReadBytes(envLen);
            if (protectedKey.Length != keyLen || envelope.Length != envLen)
            {
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Offline cache file was truncated.");
            }

            byte[] plainKey = Unprotect(protectedKey);
            if (plainKey.Length != 32)
            {
                CryptographicOperations.ZeroMemory(plainKey);
                return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Decrypted offline cache key has invalid length.");
            }
            return new CacheLoadResult(CacheLoadStatus.Ok, Key32: plainKey, Envelope: envelope);
        }
        catch (CryptographicException)
        {
            return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: "Offline cache could not be decrypted for this Windows user.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new CacheLoadResult(CacheLoadStatus.Corrupt, Error: $"Unable to read offline cache: {ex.Message}");
        }
    }

    public void Forget(string cacheId)
    {
        string path = GetCachePath(cacheId);
        if (File.Exists(path)) File.Delete(path);
    }

    private static byte[] Protect(byte[] plaintext, string description)
    {
        GCHandle pin = GCHandle.Alloc(plaintext, GCHandleType.Pinned);
        try
        {
            var input = new DataBlob { cbData = (uint)plaintext.Length, pbData = pin.AddrOfPinnedObject() };
            if (!CryptProtectData(ref input, description, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out DataBlob output))
            {
                throw new CryptographicException(Marshal.GetLastWin32Error());
            }
            try
            {
                byte[] copy = new byte[output.cbData];
                Marshal.Copy(output.pbData, copy, 0, copy.Length);
                return copy;
            }
            finally
            {
                if (output.pbData != IntPtr.Zero) LocalFree(output.pbData);
            }
        }
        finally
        {
            pin.Free();
        }
    }

    private static unsafe byte[] Unprotect(byte[] ciphertext)
    {
        GCHandle pin = GCHandle.Alloc(ciphertext, GCHandleType.Pinned);
        try
        {
            var input = new DataBlob { cbData = (uint)ciphertext.Length, pbData = pin.AddrOfPinnedObject() };
            if (!CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out DataBlob output))
            {
                throw new CryptographicException(Marshal.GetLastWin32Error());
            }
            try
            {
                byte[] copy = new byte[output.cbData];
                Marshal.Copy(output.pbData, copy, 0, copy.Length);
                CryptographicOperations.ZeroMemory(new Span<byte>((void*)output.pbData, (int)output.cbData));
                return copy;
            }
            finally
            {
                if (output.pbData != IntPtr.Zero) LocalFree(output.pbData);
            }
        }
        finally
        {
            pin.Free();
        }
    }
}
