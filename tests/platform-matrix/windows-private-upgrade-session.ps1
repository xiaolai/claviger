param(
    [Parameter(Mandatory=$true)][string]$Root,
    [switch]$SaveDialog,
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$BaselineVersion = '0.1.0',
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$CandidateVersion = '0.1.1',
    [switch]$CheckOfflineWriter,
    [switch]$CheckOfflineFilters,
    [switch]$CheckOfflineItemTypes
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
if ($SaveDialog -and !$PSBoundParameters.ContainsKey('CandidateVersion')) {
    $CandidateVersion = '0.1.2'
}
$fixture=Get-Content -Raw -LiteralPath (Join-Path $Root 'config.json') | ConvertFrom-Json
$endpoint=[Uri]$fixture.url
if ($endpoint.Scheme -ne 'https' -or $endpoint.Host -ne 'localhost' -or
    $endpoint.Port -le 1024 -or !$fixture.primaryEmail.EndsWith('@claviger.invalid')) {
    throw 'Use a disposable loopback fixture.'
}
# The test identity receives access to the fixture directory and private desktop only.
Add-Type @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public class ProfileProcess {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct Startup {
        public uint cb;
        public string reserved;
        public string desktop;
        public string title;
        public uint x, y, width, height, cols, rows, fill, flags;
        public ushort show, extra;
        public IntPtr data, stdin, stdout, stderr;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct Child {
        public IntPtr process, thread;
        public uint pid, tid;
    }
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern bool LogonUser(string name, string domain, string password, int type, int provider, out IntPtr token);
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern bool CreateProcessWithTokenW(IntPtr token, uint login, string application, StringBuilder command, uint flags,
        IntPtr environment, string workingDirectory, ref Startup startup, out Child child);
    [DllImport("kernel32", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32", SetLastError=true)]
    public static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32", SetLastError=true)]
    public static extern bool GetExitCodeProcess(IntPtr handle, out uint status);
    [DllImport("kernel32", SetLastError=true)]
    public static extern bool TerminateProcess(IntPtr handle, uint status);
    [StructLayout(LayoutKind.Sequential)]
    public struct Security {
        public uint length;
        public IntPtr descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool inherit;
    }
    [DllImport("advapi32", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string value, uint version, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32")]
    public static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("user32", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr CreateWindowStation(string name, uint flags, uint rights, ref Security attributes);
    [DllImport("user32", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr CreateDesktop(string name, string device, IntPtr mode, uint flags, uint rights, ref Security attributes);
    [DllImport("user32", SetLastError=true)]
    public static extern IntPtr GetProcessWindowStation();
    [DllImport("user32", SetLastError=true)]
    public static extern bool SetProcessWindowStation(IntPtr station);
    [DllImport("user32")]
    public static extern bool CloseWindowStation(IntPtr station);
    [DllImport("user32")]
    public static extern bool CloseDesktop(IntPtr desktop);

}
'@
$name='clvg'+[Guid]::NewGuid().ToString('N').Substring(0,12)
$plain='Bx1!'+[Guid]::NewGuid().ToString('N')
$password=ConvertTo-SecureString $plain -AsPlainText -Force
$user=New-LocalUser -Name $name -Password $password -Description 'Temporary Claviger DPAPI fixture'
$token=[IntPtr]::Zero
$station=[IntPtr]::Zero
$desktop=[IntPtr]::Zero
$descriptor=[IntPtr]::Zero
$originalStation=[ProfileProcess]::GetProcessWindowStation()
try {
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
    if (![ProfileProcess]::LogonUser($name,$env:COMPUTERNAME,$plain,2,0,[ref]$token)) {
        throw ('LogonUser failed: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }

    $acl=Get-Acl -LiteralPath $Root
    $rule=[Security.AccessControl.FileSystemAccessRule]::new($user.SID,'Modify','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Root -AclObject $acl
    $exe=Join-Path $PSHOME powershell.exe
    $startup=New-Object ProfileProcess+Startup

    $owner=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $sddl="D:(A;;GA;;;$owner)(A;;GA;;;$($user.SID.Value))"
    if (![ProfileProcess]::ConvertStringSecurityDescriptorToSecurityDescriptor($sddl,1,[ref]$descriptor,[IntPtr]::Zero)) { throw "Descriptor failed" }
    $attr=New-Object ProfileProcess+Security
    $attr.length=[Runtime.InteropServices.Marshal]::SizeOf($attr)
    $attr.descriptor=$descriptor
    $stationName=$name+'Test'
    $station=[ProfileProcess]::CreateWindowStation($stationName,0,0x000F037F,[ref]$attr)
    if ($station -eq [IntPtr]::Zero) { throw ('CreateWindowStation failed: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
    if (![ProfileProcess]::SetProcessWindowStation($station)) { throw ('SetProcessWindowStation failed: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
    try {
        $desktop=[ProfileProcess]::CreateDesktop('Fixture',[NullString]::Value,[IntPtr]::Zero,0,0x000F01FF,[ref]$attr)
        if ($desktop -eq [IntPtr]::Zero) { throw ('CreateDesktop failed: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
    } finally {
        if (![ProfileProcess]::SetProcessWindowStation($originalStation)) { throw 'Failed to restore launcher window station' }
    }
    $startup.cb=[Runtime.InteropServices.Marshal]::SizeOf($startup)
    $startup.desktop=$stationName+'\Fixture'


    function Invoke-Phase([string]$phase) {
        $template=@'
try{$r=$pwd.Path;$q=& ([scriptblock]::Create([IO.File]::ReadAllText((Join-Path $r 'windows-installed-upgrade.ps1')))) $r PHASE UPGRADE_ARGUMENTS;[IO.File]::WriteAllText('PHASE.json',$q)}catch{[IO.File]::WriteAllText('PHASE.error',($_.ToString()+' '+$_.ScriptStackTrace));exit 1}
'@
        $arguments="-BaselineVersion '$BaselineVersion' -CandidateVersion '$CandidateVersion'"
        if ($CheckOfflineWriter) { $arguments+=' -CheckOfflineWriter' }
        if ($CheckOfflineFilters) { $arguments+=' -CheckOfflineFilters' }
        if ($CheckOfflineItemTypes) { $arguments+=' -CheckOfflineItemTypes' }
        $nested=$template.Replace('PHASE',$phase).Replace('UPGRADE_ARGUMENTS',$arguments)
        # CreateProcessWithTokenW permits only 1024 characters in the command line.
        $phaseScript='claviger-phase-'+[Guid]::NewGuid().ToString('N')+'.ps1'
        $phasePath=Join-Path $Root $phaseScript
        $bootstrap="& ([scriptblock]::Create([IO.File]::ReadAllText('.\$phaseScript')))"
        $bits=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($bootstrap))
        $command=[Text.StringBuilder]::new(('"{0}" -NoLogo -NoProfile -NonInteractive -EncodedCommand {1}' -f $exe,$bits))
        $child=New-Object ProfileProcess+Child
        try {
            [IO.File]::WriteAllText($phasePath,$nested)
            if (![ProfileProcess]::CreateProcessWithTokenW($token,1,$exe,$command,0x08000000,[IntPtr]::Zero,$Root,[ref]$startup,[ref]$child)) {
                throw ('Profile process creation failed: '+[Runtime.InteropServices.Marshal]::GetLastWin32Error())
            }
            if ([ProfileProcess]::WaitForSingleObject($child.process,59000) -ne 0) {
                [void][ProfileProcess]::TerminateProcess($child.process,1)
                throw 'Profile process timed out'
            }
            [uint32]$status=1
            if (![ProfileProcess]::GetExitCodeProcess($child.process,[ref]$status) -or $status) {
                $errorPath=Join-Path $Root ($phase+'.error')
                if (Test-Path -LiteralPath $errorPath) { throw ([IO.File]::ReadAllText($errorPath)) }
                throw "Profile process exit code $status"
            }
        } finally {
            if ($child.thread -ne [IntPtr]::Zero) {[void][ProfileProcess]::CloseHandle($child.thread)}
            if ($child.process -ne [IntPtr]::Zero) {[void][ProfileProcess]::CloseHandle($child.process)}
            [IO.File]::Delete($phasePath)
        }
    }

    if ($SaveDialog) {
        Invoke-Phase 'dialog'
        [IO.File]::ReadAllText((Join-Path $Root 'dialog.json'))
        return
    }
    Invoke-Phase 'enroll'
    [Console]::WriteLine('CLAVIGER_ONLINE_COMPLETE')
    [Console]::Out.Flush()
    $deadline=[DateTime]::UtcNow.AddSeconds(24)
    $listener=$true
    while ($listener -and ([DateTime]::UtcNow -lt $deadline)) {
        $client=New-Object Net.Sockets.TcpClient
        try {$client.Connect('localhost',$endpoint.Port)} catch {$listener=$false} finally {$client.Dispose()}
        if ($listener) {Start-Sleep -Milliseconds 200}
    }
    if ($listener) {throw 'Loopback relay did not disconnect.'}
    Invoke-Phase 'replace'
    [IO.File]::ReadAllText((Join-Path $Root 'replace.json'))

} finally {
    if ($token -ne [IntPtr]::Zero) {[void][ProfileProcess]::CloseHandle($token)}
    if ($desktop -ne [IntPtr]::Zero) {[void][ProfileProcess]::CloseDesktop($desktop)}
    if ($station -ne [IntPtr]::Zero) {[void][ProfileProcess]::CloseWindowStation($station)}
    if ($descriptor -ne [IntPtr]::Zero) {[void][ProfileProcess]::LocalFree($descriptor)}
    $profile=Get-CimInstance Win32_UserProfile -Filter "SID='$($user.SID.Value)'"
    if ($profile) { $profile | Remove-CimInstance }
    Remove-LocalUser -SID $user.SID
}
