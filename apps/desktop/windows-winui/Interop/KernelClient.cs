using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Spina.Generated;

namespace Claviger.WinUI.Interop;

/// <summary>
/// Thread-safe, zeroizing managed wrapper over the fixed 7-symbol `cabi-bytes v1` boundary.
/// Checks `spina_kernel_abi_version()` on open and wipes every sensitive buffer via ZeroMemory
/// before calling `spina_buf_free`.
/// </summary>
public sealed class KernelClient : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IntPtr _handle = IntPtr.Zero;
    private bool _disposed;

    public uint AbiVersion { get; private set; }
    public bool IsOpen => _handle != IntPtr.Zero;

    public async Task<JsonObject> OpenAsync(string? locale = null, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await Task.Run(() => OpenCore(locale), ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private JsonObject OpenCore(string? locale)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_handle != IntPtr.Zero) return SnapshotCore();

        uint abi = SpinaKernelBridge.spina_kernel_abi_version();
        AbiVersion = abi;
        if (abi != SpinaKernelBridge.ExpectedAbiVersion)
        {
            throw new InvalidOperationException(
                $"spina_kernel ABI mismatch: expected v{SpinaKernelBridge.ExpectedAbiVersion}, loaded v{abi}.");
        }

        var cfgObj = new JsonObject();
        if (!string.IsNullOrWhiteSpace(locale)) cfgObj["locale"] = locale;
        byte[] cfgBytes = Encoding.UTF8.GetBytes(cfgObj.ToJsonString());
        try
        {
            GCHandle pin = GCHandle.Alloc(cfgBytes, GCHandleType.Pinned);
            try
            {
                int rc = SpinaKernelBridge.spina_kernel_open(
                    pin.AddrOfPinnedObject(), (nuint)cfgBytes.Length, out IntPtr handle, out SpinaKernelBridge.SpinaBuf buf);
                JsonObject payload = ConsumeAndWipeBuffer(buf);
                if (rc != 0 || handle == IntPtr.Zero)
                {
                    string err = payload["error"]?.GetValue<string>() ?? $"kernel open failed ({rc})";
                    throw new InvalidOperationException(err);
                }
                _handle = handle;
                return payload;
            }
            finally
            {
                pin.Free();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cfgBytes);
        }
    }

    public async Task<JsonObject> DispatchAsync(JsonObject command, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await Task.Run(() => DispatchCore(command), ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private JsonObject DispatchCore(JsonObject command)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_handle == IntPtr.Zero) throw new InvalidOperationException("Kernel handle is not open.");

        byte[] cmdBytes = Encoding.UTF8.GetBytes(command.ToJsonString());
        try
        {
            GCHandle pin = GCHandle.Alloc(cmdBytes, GCHandleType.Pinned);
            try
            {
                int rc = SpinaKernelBridge.spina_kernel_dispatch(
                    _handle, pin.AddrOfPinnedObject(), (nuint)cmdBytes.Length, out SpinaKernelBridge.SpinaBuf buf);
                JsonObject payload = ConsumeAndWipeBuffer(buf);
                if (rc != 0)
                {
                    payload["ok"] = false;
                    payload["rc"] = rc;
                }
                return payload;
            }
            finally
            {
                pin.Free();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cmdBytes);
        }
    }

    public async Task<JsonObject> SnapshotAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await Task.Run(SnapshotCore, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private JsonObject SnapshotCore()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_handle == IntPtr.Zero) throw new InvalidOperationException("Kernel handle is not open.");

        int rc = SpinaKernelBridge.spina_kernel_snapshot(_handle, out SpinaKernelBridge.SpinaBuf buf);
        JsonObject payload = ConsumeAndWipeBuffer(buf);
        if (rc != 0) throw new InvalidOperationException($"snapshot failed ({rc})");
        return payload;
    }

    public async Task<JsonArray> PollEffectsAsync(uint maxItems = 16, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await Task.Run(() =>
            {
                if (_disposed || _handle == IntPtr.Zero) return new JsonArray();
                int rc = SpinaKernelBridge.spina_kernel_poll_effects(_handle, maxItems, out SpinaKernelBridge.SpinaBuf buf);
                JsonObject payload = ConsumeAndWipeBuffer(buf);
                if (rc != 0) return new JsonArray();
                return payload["effects"] as JsonArray ?? new JsonArray();
            }, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private static unsafe JsonObject ConsumeAndWipeBuffer(SpinaKernelBridge.SpinaBuf buf)
    {
        if (buf.Ptr == IntPtr.Zero || buf.Len == 0)
        {
            if (buf.Ptr != IntPtr.Zero) SpinaKernelBridge.spina_buf_free(buf);
            return new JsonObject();
        }

        int len = checked((int)buf.Len);
        byte[] copy = new byte[len];
        try
        {
            Marshal.Copy(buf.Ptr, copy, 0, len);
            CryptographicOperations.ZeroMemory(new Span<byte>((void*)buf.Ptr, len));
            var node = JsonNode.Parse(copy);
            return node as JsonObject ?? new JsonObject();
        }
        catch (JsonException)
        {
            return new JsonObject { ["ok"] = false, ["error"] = "Invalid JSON response from kernel" };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
            SpinaKernelBridge.spina_buf_free(buf);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_handle != IntPtr.Zero)
        {
            SpinaKernelBridge.spina_kernel_close(_handle);
            _handle = IntPtr.Zero;
        }
        _gate.Dispose();
    }
}
