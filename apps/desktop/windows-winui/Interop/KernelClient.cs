using System.Buffers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Spina.Generated;

namespace Claviger.WinUI.Interop;

/// <summary>
/// Thread-safe, zeroizing managed wrapper over the fixed 7-symbol `cabi-bytes v1` boundary.
/// Serializes commands directly to UTF-8 byte buffers (no intermediate credential `string`),
/// serializes disposal with `_gate` so native close never races active calls, and zeroes
/// native `SpinaBuf`, input command buffers, and copied UTF-8 response buffers via `ZeroMemory`
/// (parsed `JsonNode` objects remain in managed heap memory until GC).
/// </summary>
public sealed class KernelClient : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IntPtr _handle = IntPtr.Zero;
    private volatile bool _disposed;

    public uint AbiVersion { get; private set; }
    public bool IsOpen => !_disposed && _handle != IntPtr.Zero;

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
        byte[] cfgBytes = SerializeZeroizing(cfgObj, out int cfgLen);
        try
        {
            GCHandle pin = GCHandle.Alloc(cfgBytes, GCHandleType.Pinned);
            try
            {
                int rc = SpinaKernelBridge.spina_kernel_open(
                    pin.AddrOfPinnedObject(), (nuint)cfgLen, out IntPtr handle, out SpinaKernelBridge.SpinaBuf buf);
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

        byte[] cmdBytes = SerializeZeroizing(command, out int cmdLen);
        try
        {
            GCHandle pin = GCHandle.Alloc(cmdBytes, GCHandleType.Pinned);
            try
            {
                int rc = SpinaKernelBridge.spina_kernel_dispatch(
                    _handle, pin.AddrOfPinnedObject(), (nuint)cmdLen, out SpinaKernelBridge.SpinaBuf buf);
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

    /// <summary>
    /// Writes JSON directly to a UTF-8 byte buffer with `Utf8JsonWriter`, avoiding any
    /// immutable managed `string` copy of passwords, OTPs, or cache keys.
    /// </summary>
    private static byte[] SerializeZeroizing(JsonObject obj, out int length)
    {
        var writerBuffer = new ZeroizingBufferWriter(256);
        try
        {
            using (var writer = new Utf8JsonWriter(writerBuffer))
            {
                obj.WriteTo(writer);
                writer.Flush();
            }
            length = writerBuffer.Length;
            byte[] result = new byte[length];
            writerBuffer.WrittenSpan.CopyTo(result);
            return result;
        }
        finally
        {
            writerBuffer.Wipe();
        }
    }

    private sealed class ZeroizingBufferWriter(int initialCapacity) : IBufferWriter<byte>
    {
        private byte[] _buffer = new byte[Math.Max(64, initialCapacity)];
        public int Length { get; private set; }
        public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, Length);

        public void Advance(int count) => Length += count;

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            EnsureCapacity(Math.Max(1, sizeHint));
            return _buffer.AsMemory(Length);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            EnsureCapacity(Math.Max(1, sizeHint));
            return _buffer.AsSpan(Length);
        }

        private void EnsureCapacity(int needed)
        {
            if (_buffer.Length - Length >= needed) return;
            int nextSize = Math.Max(_buffer.Length * 2, Length + needed);
            byte[] next = new byte[nextSize];
            _buffer.AsSpan(0, Length).CopyTo(next);
            CryptographicOperations.ZeroMemory(_buffer);
            _buffer = next;
        }

        public void Wipe()
        {
            CryptographicOperations.ZeroMemory(_buffer);
            Length = 0;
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

    /// <summary>
    /// Acquires `_gate` before closing the native handle so no in-flight call can race
    /// teardown. Intentionally does not dispose `_gate` so concurrent waiters observe
    /// `ObjectDisposedException` cleanly instead of throwing on `_gate.Release()`.
    /// </summary>
    public void Dispose()
    {
        _gate.Wait();
        try
        {
            if (_disposed) return;
            _disposed = true;
            if (_handle != IntPtr.Zero)
            {
                SpinaKernelBridge.spina_kernel_close(_handle);
                _handle = IntPtr.Zero;
            }
        }
        finally
        {
            _gate.Release();
        }
    }
}
