param([Parameter(Mandatory=$true)][string]$PackageDirectory,
      [Parameter(Mandatory=$true)][string]$ApprovedIcon)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class ClavigerTaskbarProbe {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    private struct StartupInfo {
        public uint Size;
        public string Reserved, Desktop, Title;
        public uint X, Y, Width, Height, XCount, YCount, FillAttribute, Flags;
        public ushort ShowWindow, ReservedSize;
        public IntPtr ReservedData, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo { public IntPtr Process, Thread; public int Pid, Tid; }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool CreateProcessW(string app, StringBuilder args, IntPtr proc, IntPtr thread,
        bool inherit, uint flags, IntPtr env, string cwd, ref StartupInfo startup, out ProcessInfo process);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    public static extern IntPtr FindWindowW(string className, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    public static extern IntPtr GetClassLongPtrW(IntPtr window, int index);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    public static extern IntPtr SendMessageTimeoutW(IntPtr window, uint message, UIntPtr wp, IntPtr lp,
        uint flags, uint timeout, out IntPtr result);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    public static extern IntPtr LoadImageW(IntPtr instance, string name, uint type, int width, int height, uint flags);
    [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr icon);

    public static int StartMinimized(string path, string directory) {
        // STARTF_USESHOWWINDOW and SW_SHOWMINNOACTIVE keep the foreground window in place.
        var startup = new StartupInfo { Size=(uint)Marshal.SizeOf(typeof(StartupInfo)), Flags=1, ShowWindow=7 };
        ProcessInfo process;
        if (!CreateProcessW(path, new StringBuilder("\"" + path + "\""), IntPtr.Zero, IntPtr.Zero,
                false, 0, IntPtr.Zero, directory, ref startup, out process))
            throw new System.ComponentModel.Win32Exception();
        CloseHandle(process.Thread);
        CloseHandle(process.Process);
        return process.Pid;
    }
}
'@

function Get-ClavigerTaskbarEntryCount {
    $taskbar = [ClavigerTaskbarProbe]::FindWindowW('Shell_TrayWnd', [NullString]::Value)
    if ($taskbar -eq [IntPtr]::Zero) { throw 'Explorer has no taskbar on this desktop.' }
    $root = [Windows.Automation.AutomationElement]::FromHandle($taskbar)
    $count = 0
    foreach ($element in $root.FindAll([Windows.Automation.TreeScope]::Descendants,
                                     [Windows.Automation.Condition]::TrueCondition)) {
        try {
            $properties = $element.Current
            if ($properties.Name -match '\bClaviger\b' -and $properties.ControlType -in @(
                [Windows.Automation.ControlType]::Button, [Windows.Automation.ControlType]::ListItem,
                [Windows.Automation.ControlType]::Custom)) { $count++ }
        }
        catch [Windows.Automation.ElementNotAvailableException] {}
    }
    return $count
}

function Compare-WindowIcon([IntPtr]$Window, [int]$Kind, [int]$ClassIndex) {
    $handle = [IntPtr]::Zero
    [void][ClavigerTaskbarProbe]::SendMessageTimeoutW($Window, 0x007F, [UIntPtr]::new([uint32]$Kind),
        [IntPtr]::Zero, 2, 1000, [ref]$handle)
    if ($handle -eq [IntPtr]::Zero) { $handle = [ClavigerTaskbarProbe]::GetClassLongPtrW($Window, $ClassIndex) }
    if ($handle -eq [IntPtr]::Zero) { throw 'The running Win32 window did not supply an icon.' }
    $icon = [Drawing.Icon]::FromHandle($handle)
    $live = $icon.ToBitmap()
    try {
        $expectedHandle = [ClavigerTaskbarProbe]::LoadImageW([IntPtr]::Zero, $ApprovedIcon, 1,
            $live.Width, $live.Height, 0x0010)
        if ($expectedHandle -eq [IntPtr]::Zero) { throw 'Unable to load the approved ICO.' }
        try {
            $expectedIcon = [Drawing.Icon]::FromHandle($expectedHandle)
            $expected = $expectedIcon.ToBitmap()
            try {
                for ($y=0; $y -lt $live.Height; $y++) {
                    for ($x=0; $x -lt $live.Width; $x++) {
                        if ($live.GetPixel($x,$y).ToArgb() -ne $expected.GetPixel($x,$y).ToArgb()) {
                            throw 'A running window icon differed from the approved ICO.'
                        }
                    }
                }
            } finally { $expected.Dispose(); $expectedIcon.Dispose() }
        } finally { [void][ClavigerTaskbarProbe]::DestroyIcon($expectedHandle) }
        return "$($live.Width)x$($live.Height)"
    } finally { $live.Dispose(); $icon.Dispose() }
}

$manifest = Get-Content (Join-Path $PackageDirectory 'artifact.json') -Raw | ConvertFrom-Json
if ($manifest.executable -ne 'Claviger.exe' -or $manifest.target -ne 'windows-x64') { throw 'Unexpected package.' }
$exe = Join-Path $PackageDirectory $manifest.executable
$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($hash -ne $manifest.sha256) { throw 'The executable hash changed during extraction.' }
if ((Get-Process -Name Claviger -ErrorAction SilentlyContinue) -or (Get-ClavigerTaskbarEntryCount)) {
    throw 'A pre-existing Claviger taskbar entry or process made the probe ambiguous.'
}
$foreground = [ClavigerTaskbarProbe]::GetForegroundWindow()
$testPid = [ClavigerTaskbarProbe]::StartMinimized($exe, $PackageDirectory)
$process = Get-Process -Id $testPid
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 300
        $process.Refresh()
        $window = $process.MainWindowHandle
        $taskbarButtons = Get-ClavigerTaskbarEntryCount
    } until (($window -ne [IntPtr]::Zero -and $taskbarButtons -gt 0) -or [DateTime]::UtcNow -ge $deadline)
    if ($window -eq [IntPtr]::Zero) { throw 'The packaged app produced no top-level window.' }
    if (-not [ClavigerTaskbarProbe]::IsIconic($window)) { throw 'The app did not open minimized.' }
    $normal = Compare-WindowIcon $window 1 -14
    $small = Compare-WindowIcon $window 0 -34
    if ($taskbarButtons -ne 1) { throw "Explorer exposed $taskbarButtons Claviger taskbar entries. The running window supplied $normal and $small approved icons." }
    if ([ClavigerTaskbarProbe]::GetForegroundWindow() -ne $foreground) { throw 'The foreground window changed.' }
} finally {
    if (-not $process.HasExited) {
        [void]$process.CloseMainWindow()
        if (-not $process.WaitForExit(3000)) { $process.Kill(); $process.WaitForExit() }
    }
    $process.Dispose()
}
$deadline = [DateTime]::UtcNow.AddSeconds(6)
while ((Get-ClavigerTaskbarEntryCount) -gt 0 -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 300 }
if (Get-ClavigerTaskbarEntryCount) { throw 'The unpinned taskbar button did not disappear after normal close.' }
[pscustomobject]@{
    executableSHA256=$hash; os=[Environment]::OSVersion.Version.ToString(); version=$manifest.version;
    normalIcon=$normal; smallIcon=$small; taskbarButtonCreated=$true; taskbarButtonRemoved=$true;
    minimized=$true; foregroundPreserved=$true
} | ConvertTo-Json -Compress
