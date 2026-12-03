param(
    [Parameter(Mandatory=$true)][string]$Root,
    [Parameter(Mandatory=$true)][ValidateSet('enroll','replace','smoke','dialog','candidate-smoke')][string]$Phase,
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$BaselineVersion = '0.1.0',
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$CandidateVersion = '0.1.1',
    [switch]$CheckOfflineWriter,
    [switch]$CheckOfflineFilters,
    [switch]$CheckOfflineItemTypes
)

$ErrorActionPreference = 'Stop'
if ($Phase -in 'dialog','candidate-smoke' -and !$PSBoundParameters.ContainsKey('CandidateVersion')) {
    $CandidateVersion = '0.1.2'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type @'
using System;
using System.Text;
using System.Runtime.InteropServices;

public static class ClavigerWindow {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindow(string type, string name);
    [DllImport("user32.dll")]
    public static extern IntPtr GetDlgItem(IntPtr window, int identifier);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string type, string name);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW", ExactSpelling = true)]
    public static extern IntPtr WriteMessage(IntPtr window, uint message, IntPtr wparam, string text);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW", ExactSpelling = true)]
    public static extern IntPtr ReadMessage(IntPtr window, uint message, IntPtr wparam, StringBuilder buffer);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern bool PostMessage(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetClassName(IntPtr control, StringBuilder name, int capacity);
    [DllImport("user32.dll")]
    public static extern int GetDlgCtrlID(IntPtr control);
    [DllImport("user32.dll")]
    public static extern IntPtr GetParent(IntPtr control);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")]
    private static extern int GetWindowLong(IntPtr control, int index);
    public static bool HasVisibleStyle(IntPtr control) {
        return control != IntPtr.Zero && (GetWindowLong(control, -16) & 0x10000000) != 0;
    }
    public delegate bool EnumWindow(IntPtr control, IntPtr context);
    [DllImport("user32.dll")]
    public static extern bool EnumChildWindows(IntPtr window, EnumWindow callback, IntPtr context);
    public static IntPtr OwnedDialog(string title, uint expectedProcess) {
        IntPtr dialog = FindWindow("#32770", title);
        uint actualProcess;
        return dialog != IntPtr.Zero && GetWindowThreadProcessId(dialog, out actualProcess) != 0 &&
            actualProcess == expectedProcess ? dialog : IntPtr.Zero;
    }
    public static bool SetFilename(IntPtr dialog, string destination) {
        IntPtr edit = IntPtr.Zero;
        EnumChildWindows(dialog, (control, unused) => {
            var type = new StringBuilder(32);
            if (GetClassName(control, type, type.Capacity) > 0 && type.ToString() == "Edit" &&
                (GetDlgCtrlID(control) == 0x480 || GetDlgCtrlID(GetParent(control)) == 0x47c ||
                 Text(control) == "attachment")) {
                edit = control;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return edit != IntPtr.Zero && WriteMessage(edit, 0x000C, IntPtr.Zero, destination) != IntPtr.Zero;
    }
    public static string Text(IntPtr window) {
        var output = new StringBuilder(512);
        ReadMessage(window, 0x000D, (IntPtr)output.Capacity, output);
        return output.ToString();
    }
}
'@

function Require($condition, [string]$message) {
    if (!$condition) { throw $message }
}

function Wait-For($predicate, [string]$description) {
    $deadline = [DateTime]::UtcNow.AddSeconds(25)
    while ([DateTime]::UtcNow -lt $deadline) {
        $result = & $predicate
        if ($result) { return $result }
        Start-Sleep -Milliseconds 100
    }
    throw "Timed out waiting for $description."
}

$install = Join-Path $Root 'bin'
[void][IO.Directory]::CreateDirectory($install)
$executable = Join-Path $install 'Claviger.exe'
$cacheRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Claviger'
if ($Phase -notin 'smoke','candidate-smoke') {
    $config = Get-Content -Raw -LiteralPath (Join-Path $Root 'config.json') | ConvertFrom-Json
    $endpoint = [Uri]$config.url
    Require ($endpoint.Scheme -eq 'https' -and $endpoint.Host -eq 'localhost' -and
        $endpoint.Port -gt 1024 -and $endpoint.AbsolutePath -eq '/' -and !$endpoint.Query -and
        !$endpoint.Fragment -and $config.primaryEmail.EndsWith('@claviger.invalid')) 'Use a disposable fixture.'
}

function Install-Package([string]$name, [string]$version) {
    $path = Join-Path $Root $name
    $package = [IO.Compression.ZipFile]::OpenRead($path)
    $stage = Join-Path $install 'Claviger.stage'
    try {
        $prefix = "Claviger-$version-windows-x64"
        $entry = $package.GetEntry("$prefix/artifact.json")
        Require ($null -ne $entry) "The package has no manifest for Windows version $version."
        $reader = [IO.StreamReader]::new($entry.Open())
        try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
        Require ($manifest.name -ceq 'Claviger' -and $manifest.version -ceq $version -and
                 $manifest.target -ceq 'windows-x64' -and $manifest.executable -ceq 'Claviger.exe') 'Package identity mismatch.'
        [IO.Compression.ZipFileExtensions]::ExtractToFile($package.GetEntry("$prefix/Claviger.exe"), $stage, $false)
        $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $stage).Hash.ToLowerInvariant()
        Require ($digest -ceq $manifest.sha256) 'Package executable checksum mismatch.'
        if ([IO.File]::Exists($executable)) {
            [IO.File]::Replace($stage, $executable, [NullString]::Value)
        } else {
            [IO.File]::Move($stage, $executable)
        }
        Require ((Get-FileHash -Algorithm SHA256 -LiteralPath $executable).Hash.ToLowerInvariant() -ceq $digest) 'Installed executable checksum mismatch.'
        if ($version -ne '0.1.0') {
            $embeddedVersion = (Get-Item -LiteralPath $executable).VersionInfo.ProductVersion
            Require ($embeddedVersion -ceq $version) 'Windows executable version did not match its manifest.'
        }
        return @{
            version = $version
            archiveSHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
            executableSHA256 = $digest
        }
    } finally {
        $package.Dispose()
        if (Test-Path -LiteralPath $stage) { [IO.File]::Delete($stage) }
    }
}

function Test-VaultFilters([IntPtr]$Window, [IntPtr]$List, [switch]$ItemTypes) {
    $filterId = 118
    $filter = [ClavigerWindow]::GetDlgItem($Window, $filterId)
    Require ([ClavigerWindow]::HasVisibleStyle($filter)) 'The offline vault did not expose its filter.'
    function Select-Scope([int]$Index, [int]$Count, [int]$ControlId=118) {
        $control = [ClavigerWindow]::GetDlgItem($Window, $ControlId)
        $selected = [ClavigerWindow]::SendMessage($control, 0x014E, [IntPtr]$Index, [IntPtr]::Zero).ToInt32()
        Require ($selected -eq $Index) 'The package refused the requested filter.'
        [void][ClavigerWindow]::SendMessage($Window, 0x0111, [IntPtr]($ControlId -bor (1 -shl 16)), $control)
        $rows = [ClavigerWindow]::SendMessage($List, 0x018B, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
        Require ($rows -eq $Count) 'The package returned an incorrect filtered row count.'
    }
    function Contains-Row([string]$Title) {
        [ClavigerWindow]::WriteMessage($List, 0x01A2, [IntPtr](-1), $Title).ToInt32() -ge 0
    }
    $folder = [ClavigerWindow]::WriteMessage($filter, 0x0158, [IntPtr](-1), 'Claviger folder fixture').ToInt32()
    Require ($folder -ge 3) 'The fixture folder was missing from the installed app.'
    Select-Scope 1 1
    $favorite = 'Claviger exact fill fixture'
    if (!(Contains-Row $favorite)) { $favorite = 'Claviger conditional note contender' }
    Require (Contains-Row $favorite) 'The wrong item was displayed in Favorites.'
    Select-Scope $folder 1
    Require (Contains-Row $favorite) 'The expected item was missing from its folder.'
    $search = [ClavigerWindow]::GetDlgItem($Window, 103)
    Require ([ClavigerWindow]::WriteMessage($search, 0x000C, [IntPtr]::Zero, 'protected') -ne [IntPtr]::Zero) 'The search input was unavailable.'
    Require ([ClavigerWindow]::SendMessage($List, 0x018B, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32() -eq 0) 'Search left the selected folder.'
    Require ([ClavigerWindow]::WriteMessage($search, 0x000C, [IntPtr]::Zero, '') -ne [IntPtr]::Zero) 'The search input could not be cleared.'
    Select-Scope 2 5
    Require (!(Contains-Row $favorite)) 'The item in the folder appeared in No folder.'
    Select-Scope 0 6
    if ($ItemTypes) {
        $typeId = 119
        $types = [ClavigerWindow]::GetDlgItem($Window, $typeId)
        Require ([ClavigerWindow]::HasVisibleStyle($types)) 'The offline vault did not expose item types.'
        Require ([ClavigerWindow]::SendMessage($types, 0x0146, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32() -eq 5) 'The type selector had the wrong option count.'
        Select-Scope 1 3 $typeId
        Require ((Contains-Row $favorite) -and (Contains-Row 'Claviger protected fixture') -and
                 (Contains-Row 'Claviger TOTP fixture')) 'The login filter returned the wrong rows.'
        Select-Scope $folder 1
        Select-Scope 3 0 $typeId
        Select-Scope 0 1
        Require (Contains-Row 'Claviger card fixture') 'The card filter returned the wrong row.'
        Select-Scope 2 1 $typeId
        Require (Contains-Row 'Claviger secure note fixture') 'The note filter returned the wrong row.'
        Require ([ClavigerWindow]::WriteMessage($search, 0x000C, [IntPtr]::Zero, 'protected') -ne [IntPtr]::Zero) 'Could not enter the type-scoped search.'
        Require ([ClavigerWindow]::SendMessage($List, 0x018B, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32() -eq 0) 'Search left the selected type.'
        Require ([ClavigerWindow]::WriteMessage($search, 0x000C, [IntPtr]::Zero, '') -ne [IntPtr]::Zero) 'Could not clear the type-scoped search.'
        Select-Scope 4 1 $typeId
        Require (Contains-Row 'Claviger identity fixture') 'The identity filter returned the wrong row.'
    }
    return $filter
}

function Open-OfflineVault([switch]$Writer, [switch]$Filters, [switch]$ItemTypes) {
    $application = New-Object Diagnostics.Process
    $application.StartInfo.FileName = $executable
    $application.StartInfo.WorkingDirectory = $install
    $application.StartInfo.UseShellExecute = $false
    $application.StartInfo.CreateNoWindow = $true
    [void]$application.Start()
    $window = [IntPtr]::Zero
    try {
        $window = Wait-For {
            if ($application.HasExited) { throw "Claviger exited before creating a window with code $($application.ExitCode)." }
            $handle = [ClavigerWindow]::FindWindow('ClavigerVaultWindow', 'Claviger')
            if ($handle -ne [IntPtr]::Zero) { $handle }
        } 'Claviger Win32 window'
        $heading = [ClavigerWindow]::FindWindowEx($window, [IntPtr]::Zero, 'Static', [NullString]::Value)
        $list = [ClavigerWindow]::GetDlgItem($window, 104)
        $field = [IntPtr]::Zero
        foreach ($text in @($config.url, $config.primaryEmail, $config.password)) {
            $field = [ClavigerWindow]::FindWindowEx($window, $field, 'Edit', [NullString]::Value)
            Require ($field -ne [IntPtr]::Zero) 'Missing sign-in field.'
            Require ([ClavigerWindow]::WriteMessage($field, 0x000C, [IntPtr]::Zero, $text) -ne [IntPtr]::Zero) 'Could not write fixture input.'
        }
        $button = [ClavigerWindow]::GetDlgItem($window, 107)
        [void][ClavigerWindow]::SendMessage($window, 0x0111, [IntPtr]107, $button)
        [void](Wait-For { ([ClavigerWindow]::Text($heading) -like '*Offline vault') } 'offline vault heading')
        $rows = [ClavigerWindow]::SendMessage($list, 0x018B, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
        Require ($rows -eq 6) 'Expected six native vault rows.'
        foreach ($title in @('Claviger TOTP fixture', 'Claviger protected fixture')) {
            $row = [ClavigerWindow]::WriteMessage($list, 0x01A2, [IntPtr](-1), $title).ToInt32()
            Require ($row -ge 0) 'Expected fixture row is missing.'
        }
        if ($Writer) {
            $views = [ClavigerWindow]::GetDlgItem($window, 111)
            $move = [ClavigerWindow]::GetDlgItem($window, 112)
            $trash = [ClavigerWindow]::GetDlgItem($window, 113)
            $sync = [ClavigerWindow]::GetDlgItem($window, 110)
            Require ($views -ne [IntPtr]::Zero -and $move -ne [IntPtr]::Zero -and
                     $trash -ne [IntPtr]::Zero -and $sync -ne [IntPtr]::Zero) 'The candidate did not provide its native writer controls.'
            Require ([ClavigerWindow]::HasVisibleStyle($views) -and
                     ![ClavigerWindow]::HasVisibleStyle($sync)) 'The offline writer hid its views or exposed online sync.'
            $row = [ClavigerWindow]::WriteMessage($list, 0x01A2, [IntPtr](-1), 'Claviger protected fixture')
            [void][ClavigerWindow]::SendMessage($list, 0x0186, $row, [IntPtr]::Zero)
            [void][ClavigerWindow]::SendMessage($window, 0x0111, [IntPtr](104 -bor (1 -shl 16)), $list)
            Require (![ClavigerWindow]::HasVisibleStyle($move) -and
                     ![ClavigerWindow]::HasVisibleStyle($trash)) 'The offline vault exposed a write action.'
            foreach ($view in @(1, 2, 0)) {
                [void][ClavigerWindow]::SendMessage($views, 0x014E, [IntPtr]$view, [IntPtr]::Zero)
                [void][ClavigerWindow]::SendMessage($window, 0x0111, [IntPtr](111 -bor (1 -shl 16)), $views)
                $count = [ClavigerWindow]::SendMessage($list, 0x018B, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
                Require ($count -eq $(if ($view -eq 0) {6} else {0})) 'An offline lifecycle view showed the wrong rows.'
            }
        }
        if ($Filters -or $ItemTypes) { $filter = Test-VaultFilters $window $list -ItemTypes:$ItemTypes }
        $lock = [ClavigerWindow]::GetDlgItem($window, 102)
        [void][ClavigerWindow]::SendMessage($window, 0x0111, [IntPtr]102, $lock)
        Require (([ClavigerWindow]::Text($heading) -like '*Sign in') -and
                 ([ClavigerWindow]::SendMessage($list, 0x018B, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32() -eq 0)) 'Lock left the vault visible.'
        if ($Filters -or $ItemTypes) {
            Require ([ClavigerWindow]::SendMessage($filter, 0x0146, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32() -eq 0) 'Lock left folder names in the filter.'
        }
        if ($ItemTypes) {
            $types = [ClavigerWindow]::GetDlgItem($window, 119)
            Require (![ClavigerWindow]::HasVisibleStyle($types) -and
                     [ClavigerWindow]::SendMessage($types, 0x0147, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32() -eq 0) 'Lock did not clear the selected type.'
        }
    } finally {
        if (!$application.HasExited) {
            if ($window -ne [IntPtr]::Zero) {
                [void][ClavigerWindow]::SendMessage($window, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
            }
            if (!$application.WaitForExit(5000)) { $application.Kill(); $application.WaitForExit() }
        }
        $application.Dispose()
    }
}

function Snapshot {
    $files = @(Get-ChildItem -LiteralPath $cacheRoot -Filter '*.cache')
    Require ($files.Count -eq 1) 'Expected one DPAPI-backed vault cache.'
    $encrypted = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($files[0].FullName))
    Require (!$encrypted.Contains('Claviger TOTP fixture') -and
             !$encrypted.Contains('fixture-protected-password')) 'Offline cache contains fixture plaintext.'
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $files[0].FullName).Hash
}

function Invoke-Smoke {
    $start = [Diagnostics.ProcessStartInfo]::new($executable, '--smoke')
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(8000)) { $process.Kill(); throw 'Win32 startup timed out.' }
        Require ($process.ExitCode -eq 0 -and $output.Result -like '*stand-alone construction*') 'Win32 smoke check failed.'
    } finally { $process.Dispose() }
}

function Test-PackagedSaveDialog {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    Require ($identity -match '\\clvg[0-9a-f]{12}$') 'The fixture requires its own temporary Windows identity.'
    $anchorPath = Join-Path $Root 'fixture-ca.der'
    $anchor = [Security.Cryptography.X509Certificates.X509Certificate2]::new($anchorPath)
    $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'CurrentUser')
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    $app = $null
    $window = [IntPtr]::Zero
    $addedAnchor = $false
    try {
        Require (!$store.Certificates.Contains($anchor)) 'The fixture authority was already trusted by the test identity.'
        & certutil.exe -user -f -addstore Root $anchorPath | Out-Null
        Require ($LASTEXITCODE -eq 0) "Current-user fixture CA import failed with status $LASTEXITCODE."
        $addedAnchor = $true
        $start = [Diagnostics.ProcessStartInfo]::new($executable)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.WorkingDirectory = $install
        $app = [Diagnostics.Process]::Start($start)
        $window = Wait-For {
            if ($app.HasExited) { throw 'The installed app exited before showing its window.' }
            $handle = [ClavigerWindow]::FindWindow('ClavigerVaultWindow', 'Claviger')
            if ($handle -ne [IntPtr]::Zero) { $handle }
        } 'installed app window'

        $fields = @()
        $field = [IntPtr]::Zero
        do {
            $field = [ClavigerWindow]::FindWindowEx($window, $field, 'Edit', [NullString]::Value)
            if ($field -ne [IntPtr]::Zero) { $fields += $field }
        } while ($field -ne [IntPtr]::Zero)
        Require ($fields.Count -ge 7) 'The application did not show the expected sign-in and vault controls.'
        $credentials = @($config.url, $config.primaryEmail, $config.password)
        for ($index = 0; $index -lt $credentials.Count; $index++) {
            Require ([ClavigerWindow]::WriteMessage($fields[$index], 0x000C, [IntPtr]::Zero,
                 $credentials[$index]) -ne [IntPtr]::Zero) 'Could not write synthetic sign-in input.'
        }
        $signIn = [ClavigerWindow]::GetDlgItem($window, 101)
        [void][ClavigerWindow]::SendMessage($window, 0x0111, [IntPtr]101, $signIn)
        $list = [ClavigerWindow]::GetDlgItem($window, 104)
        $row = Wait-For {
            $index = [ClavigerWindow]::WriteMessage($list, 0x01A2, [IntPtr](-1),
              'Claviger conditional note contender').ToInt32()
            if ($index -ge 0) { $index + 1 }
        } 'protected attachment item'
        [void][ClavigerWindow]::SendMessage($list, 0x0186, [IntPtr]($row-1), [IntPtr]::Zero)
        [void][ClavigerWindow]::SendMessage($window, 0x0111, [IntPtr](104 -bor (1 -shl 16)), $list)
        $save = [ClavigerWindow]::GetDlgItem($window, 109)
        Require ($save -ne [IntPtr]::Zero) 'The native attachment action was missing.'
        $destination = Join-Path $Root 'Confirmed attachment.txt'

        function Open-SaveDialog {
            Require ([ClavigerWindow]::WriteMessage($fields[-1], 0x000C, [IntPtr]::Zero,
                $config.password) -ne [IntPtr]::Zero) 'Could not enter proof.'
            Require ([ClavigerWindow]::PostMessage($window, 0x0111, [IntPtr]109, $save)) 'Could not open the native file dialog.'
            Wait-For {
                $dialog = [ClavigerWindow]::OwnedDialog('Save attachment', $app.Id)
                if ($dialog -ne [IntPtr]::Zero) { $dialog }
            } 'native Save dialog'
        }
        $dialog = Open-SaveDialog
        $cancel = [ClavigerWindow]::GetDlgItem($dialog, 2)
        Require ([ClavigerWindow]::PostMessage($cancel, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)) 'Could not cancel the native dialog.'
        [void](Wait-For { [ClavigerWindow]::OwnedDialog('Save attachment', $app.Id) -eq [IntPtr]::Zero } 'dialog dismissal')
        Require (!(Test-Path -LiteralPath $destination)) 'The canceled dialog exported a file.'

        $dialog = Open-SaveDialog
        [void](Wait-For { [ClavigerWindow]::SetFilename($dialog, $destination) } 'native filename field')
        $accept = [ClavigerWindow]::GetDlgItem($dialog, 1)
        Require ([ClavigerWindow]::PostMessage($accept, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)) 'Could not accept the native dialog.'
        [void](Wait-For { Test-Path -LiteralPath $destination -PathType Leaf } 'saved attachment')
        $expected = [Text.Encoding]::ASCII.GetBytes('Claviger synthetic attachment preserved during conditional edit.')
        $actual = [IO.File]::ReadAllBytes($destination)
        Require ([Convert]::ToBase64String($actual) -ceq [Convert]::ToBase64String($expected)) 'The exported bytes differed.'
        Require (@(Get-ChildItem -LiteralPath $Root -Force -Filter '.claviger-*').Count -eq 0) 'A temporary export remained.'
        return 'Packaged Win32 Save dialog canceled, accepted the supplied path and exported exact protected bytes.'
    } finally {
        if ($app) {
            if (!$app.HasExited) {
                if ($window -ne [IntPtr]::Zero) {
                    [void][ClavigerWindow]::PostMessage($window, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
                }
                if (!$app.WaitForExit(3000)) { $app.Kill(); $app.WaitForExit() }
            }
            $app.Dispose()
        }
        $store.Close()
        if ($addedAnchor) {
            & certutil.exe -user -delstore Root $anchor.Thumbprint | Out-Null
            Require ($LASTEXITCODE -eq 0) "Current-user fixture CA removal failed with status $LASTEXITCODE."
        }
        $anchor.Dispose()
    }
}

if ($Phase -eq 'candidate-smoke') {
    $candidate = Install-Package 'candidate.zip' $CandidateVersion
    Invoke-Smoke
    @{ candidate = $candidate; outcome = "Installed Windows $CandidateVersion startup passed." } | ConvertTo-Json -Depth 4 -Compress
} elseif ($Phase -eq 'dialog') {
    $candidate = Install-Package 'candidate.zip' $CandidateVersion
    @{
        candidate = $candidate
        outcome = Test-PackagedSaveDialog
    } | ConvertTo-Json -Depth 4 -Compress
} elseif ($Phase -eq 'smoke') {
    $baseline = Install-Package 'baseline.zip' $BaselineVersion
    Invoke-Smoke
    $candidate = Install-Package 'candidate.zip' $CandidateVersion
    Invoke-Smoke
    $restored = Install-Package 'baseline.zip' $BaselineVersion
    Require ($restored.executableSHA256 -ceq $baseline.executableSHA256) 'Rollback restored an unexpected binary.'
    Invoke-Smoke
    @{
        baseline = $baseline
        candidate = $candidate
        phases = @('baseline startup', 'upgrade startup', 'rollback startup')
    } | ConvertTo-Json -Depth 4 -Compress
} elseif ($Phase -eq 'enroll') {
    $fixture = Join-Path $Root 'ClavigerFixture.exe'
    $anchor = Join-Path $Root 'fixture-ca.der'
    $start = [Diagnostics.ProcessStartInfo]::new($fixture, '--fixture-cache')
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        foreach ($line in @($config.url, $config.primaryEmail, $config.password, $anchor)) {
            $process.StandardInput.WriteLine($line)
        }
        $process.StandardInput.Close()
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(42000)) { $process.Kill(); throw 'Enrollment fixture timed out.' }
        Require ($process.ExitCode -eq 0 -and $output.Result -like '*Win32 vault UI passed*') ('Enrollment failed. ' + $errors.Result)
        @{
            cacheHash = (Snapshot)
            fixtureExecutableSHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $fixture).Hash.ToLowerInvariant()
        } | ConvertTo-Json -Compress
    } finally { $process.Dispose() }
} else {
    $baselineReceipt = Get-Content -Raw -LiteralPath (Join-Path $Root 'enroll.json') | ConvertFrom-Json
    $client = New-Object Net.Sockets.TcpClient
    $listenerReached = $false
    try { $client.Connect($endpoint.Host, $endpoint.Port); $listenerReached = $true } catch {} finally { $client.Dispose() }
    Require (!$listenerReached) 'The vault relay was still reachable during offline testing.'
    $baseline = Install-Package 'baseline.zip' $BaselineVersion
    Open-OfflineVault
    Require ((Snapshot) -ceq $baselineReceipt.cacheHash) 'The baseline changed the encrypted vault cache.'
    $candidate = Install-Package 'candidate.zip' $CandidateVersion
    Open-OfflineVault -Writer:$CheckOfflineWriter -Filters:$CheckOfflineFilters -ItemTypes:$CheckOfflineItemTypes
    Require ((Snapshot) -ceq $baselineReceipt.cacheHash) 'The upgrade changed the encrypted vault cache.'
    $restored = Install-Package 'baseline.zip' $BaselineVersion
    Require ($restored.executableSHA256 -ceq $baseline.executableSHA256) 'Rollback restored an unexpected binary.'
    Open-OfflineVault
    Require ((Snapshot) -ceq $baselineReceipt.cacheHash) 'The rollback changed the encrypted vault cache.'
    @{
        baseline = $baseline
        candidate = $candidate
        phases = @('online fixture enrollment', 'offline product baseline', 'offline product upgrade', 'offline product rollback')
        fixtureExecutableSHA256 = $baselineReceipt.fixtureExecutableSHA256
        cacheByteIdentical = $true
        recordsPerPhase = 6
        offlineWriterControlsChecked = [bool]$CheckOfflineWriter
        offlineFolderAndFavoritesChecked = $CheckOfflineFilters -or $CheckOfflineItemTypes
        offlineItemTypesChecked = [bool]$CheckOfflineItemTypes
    } | ConvertTo-Json -Depth 5 -Compress
}
