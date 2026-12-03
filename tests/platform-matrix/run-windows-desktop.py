#!/usr/bin/env python3
"""Run the hidden Win32 UI against a disposable fixture over SSH."""

import argparse
import base64
import json
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host")
    parser.add_argument("fixture", type=Path)
    parser.add_argument("configuration", type=Path)
    suite = parser.add_mutually_exclusive_group()
    suite.add_argument("--offline", action="store_true")
    suite.add_argument("--attachment", action="store_true")
    suite.add_argument("--dialog", action="store_true")
    suite.add_argument("--attachment-write", action="store_true")
    suite.add_argument("--sync", action="store_true")
    suite.add_argument("--lifecycle", action="store_true")
    suite.add_argument("--edit", action="store_true")
    suite.add_argument("--edit-stale", action="store_true")
    suite.add_argument("--edit-metadata", action="store_true")
    suite.add_argument("--password-change", action="store_true")
    suite.add_argument("--password-change-unsupported", action="store_true")
    suite.add_argument("--create", action="store_true")
    parser.add_argument("--filters", action="store_true", help="Use a folder and favorites fixture with --offline.")
    args = parser.parse_args()
    if args.filters and not args.offline:
        parser.error("--filters requires --offline")
    config = json.loads(args.configuration.read_text())
    endpoint = urlsplit(config["url"])
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", args.host)
            or endpoint.scheme != "https" or not endpoint.port or endpoint.netloc != f"localhost:{endpoint.port}"
            or endpoint.path or endpoint.query or endpoint.fragment
            or not config["primaryEmail"].endswith("@claviger.invalid")):
        parser.error("Use a configured SSH alias and the disposable loopback fixture.")

    leaf = f"claviger-native-fixture-{uuid4().hex}"
    options = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=8"]

    def invoke(script, *, forward=False, timeout=25):
        code = ("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
                f"$d=Join-Path $env:USERPROFILE '{leaf}'; " + script)
        command = base64.b64encode(code.encode("utf-16-le")).decode()
        forwarding = ["-R", f"127.0.0.1:{endpoint.port}:127.0.0.1:{endpoint.port}",
                      "-o", "ExitOnForwardFailure=yes"] if forward else []
        return subprocess.run(["ssh", "-n", "-T", *options, *forwarding, args.host,
                               "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive",
                               "-EncodedCommand", command], capture_output=True, text=True,
                              errors="replace", timeout=timeout)

    def invoke_interactive(phase, *, forward=False):
        # Use the existing desktop logon for user-scoped DPAPI. The task is hidden and transient.
        schedule = f"""
        $task='{leaf}'; $phase='{phase}';
        $launcher=Join-Path $d 'fixture-launcher.ps1';
        $status=Join-Path $d 'fixture-status';
        $stdout=Join-Path $d 'fixture-out';
        $stderr=Join-Path $d 'fixture-err';
        Remove-Item -LiteralPath $status,$stdout,$stderr -ErrorAction SilentlyContinue;
        $powershell=Join-Path $PSHOME 'powershell.exe';
        $quoted=$d.Replace("'","''");
        $source=('$d=' + "'" + $quoted + "'; " + '$Phase=' + "'" + $phase + "'; " + [IO.File]::ReadAllText($launcher));
        $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source));
        $action=New-ScheduledTaskAction -Execute $powershell -Argument ('-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand '+$encoded);
        $owner=[Security.Principal.WindowsIdentity]::GetCurrent().Name;
        $principal=New-ScheduledTaskPrincipal -UserId $owner -LogonType Interactive -RunLevel Limited;
        Register-ScheduledTask -TaskName $task -Action $action -Principal $principal | Out-Null;
        try {{
            Start-ScheduledTask -TaskName $task;
            $deadline=[DateTime]::UtcNow.AddSeconds(50);
            while (!(Test-Path -LiteralPath $status) -and [DateTime]::UtcNow -lt $deadline) {{ Start-Sleep -Milliseconds 250 }};
            if (!(Test-Path -LiteralPath $status)) {{
                $taskResult=(Get-ScheduledTaskInfo -TaskName $task).LastTaskResult;
                [Console]::Error.WriteLine('Hidden desktop fixture timed out with Task Scheduler result '+$taskResult+'.');
                exit 14
            }};
            if (Test-Path -LiteralPath $stdout) {{ Get-Content -LiteralPath $stdout }};
            if (Test-Path -LiteralPath $stderr) {{ [Console]::Error.WriteLine((Get-Content -LiteralPath $stderr -Raw)) }};
            exit [int]([IO.File]::ReadAllText($status))
        }} finally {{
            Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue;
            Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        }}
        """
        return invoke(schedule, forward=forward, timeout=65)

    created = invoke("if (Test-Path -LiteralPath $d) {exit 2}; "
                     "[void][IO.Directory]::CreateDirectory($d); $d")
    directory = created.stdout.strip()
    if created.returncode or not re.fullmatch(rf"[A-Za-z]:\\[^\r\n]+\\{leaf}", directory):
        parser.error("Could not verify the isolated Windows fixture directory.")
    run_fixture = """
    $config=[IO.File]::ReadAllText((Join-Path $d 'fixture-config.json')) | ConvertFrom-Json;
    $ca=Join-Path $d 'fixture-ca.der';
    $p=[Diagnostics.Process]::new();
    $p.StartInfo.FileName=Join-Path $d 'ClavigerFixture.exe';
    $p.StartInfo.Arguments=$mode;
    $p.StartInfo.WorkingDirectory=$d;
    $p.StartInfo.UseShellExecute=$false;
    $p.StartInfo.EnvironmentVariables['CLAVIGER_DESKTOP_FIXTURE_CACHE']=$d;
    $p.StartInfo.CreateNoWindow=$true;
    $p.StartInfo.RedirectStandardInput=$true;
    $p.StartInfo.RedirectStandardOutput=$true;
    $p.StartInfo.RedirectStandardError=$true;
    [void]$p.Start();
    @($config.url,$config.primaryEmail,$config.password,$ca) |
        ForEach-Object {$p.StandardInput.WriteLine($_)};
    if ($mode -in '--fixture-attachment','--fixture-dialog') {
        $p.StandardInput.WriteLine((Join-Path $d 'checked-attachment.txt'));
    };
    if ($mode -eq '--fixture-attachment-upload') {
        $p.StandardInput.WriteLine((Join-Path $d 'claviger-mobile-upload-proof.bin'));
    };
    $p.StandardInput.Close();
    $out=$p.StandardOutput.ReadToEndAsync();
    $err=$p.StandardError.ReadToEndAsync();
    if (-not $p.WaitForExit(42000)) {
        $p.Kill()
        if ($p.WaitForExit(2500)) { [Console]::Error.WriteLine($err.Result) };
        [Console]::Error.WriteLine('Windows fixture process timed out.');
        exit 18;
    };
    $out.Result;
    if ($p.ExitCode -ne 0) { [Console]::Error.WriteLine($err.Result); exit $p.ExitCode };
    """
    attachment_check = """
    $saved=Join-Path $d 'checked-attachment.txt';
    $expected='Claviger synthetic attachment preserved during conditional edit.';
    if (!(Test-Path -LiteralPath $saved -PathType Leaf)) {
        [Console]::Error.WriteLine('The attachment was missing from the selected destination.');
        exit 17;
    };
    $bytes=[IO.File]::ReadAllBytes($saved);
    if ([Convert]::ToBase64String($bytes) -cne [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($expected))) { exit 15 };
    if (@(Get-ChildItem -LiteralPath $d -Force -Filter '.claviger-*').Count -ne 0) { exit 16 };
    """
    offline_check = """
    $cache=Join-Path $d 'Claviger';
    $saved=@(Get-ChildItem -LiteralPath $cache -Filter '*.cache');
    if ($saved.Count -ne 1) { exit 10 };
    $contents=[Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($saved[0].FullName));
    if ($contents.Contains('fixture-protected-password') -or $contents.Contains('Claviger TOTP fixture')) { exit 11 };
    $mode='--fixture-offline';
    """
    launcher = """
$exitCode=1
try {
    $worker=Join-Path $d "$Phase.ps1"
    $quoted=$d.Replace("'","''");
    $source=('$d=' + "'" + $quoted + "'; " + [IO.File]::ReadAllText($worker));
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source));
    & (Join-Path $PSHOME 'powershell.exe') -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $encoded 1> (Join-Path $d 'fixture-out') 2> (Join-Path $d 'fixture-err')
    $exitCode=$LASTEXITCODE
} finally {
    [IO.File]::WriteAllText((Join-Path $d 'fixture-status'),[string]$exitCode)
}
"""
    try:
        if args.offline:
            console = invoke("$owner=[Security.Principal.WindowsIdentity]::GetCurrent().Name; "
                             "if ((Get-CimInstance Win32_ComputerSystem).UserName -ne $owner) { exit 13 }; exit 0")
            if console.returncode:
                parser.error("Offline DPAPI verification requires the test account’s active Windows console logon.")
        with tempfile.TemporaryDirectory(prefix="claviger-win-stage-") as stage:
            archive = Path(stage) / "fixture.zip"
            with ZipFile(archive, "w", ZIP_DEFLATED) as zipped:
                zipped.write(args.fixture, "ClavigerFixture.exe")
                if args.attachment_write:
                    zipped.writestr("claviger-mobile-upload-proof.bin",
                                    b"Claviger synthetic attachment preserved during conditional edit.")
                if args.offline:
                    worker = "$ErrorActionPreference='Stop'; "
                    enroll = "--fixture-filter-cache" if args.filters else "--fixture-cache"
                    reopen = "--fixture-filter-offline" if args.filters else "--fixture-offline"
                    zipped.writestr("fixture-launcher.ps1", launcher)
                    zipped.writestr("enroll.ps1", worker + f"$mode='{enroll}'; " + run_fixture + "exit 0")
                    zipped.writestr("reopen.ps1", worker + offline_check.replace("--fixture-offline", reopen) + run_fixture +
                                    "if (Test-Path -LiteralPath $saved[0].FullName) { exit 12 }; exit 0")
                anchor = ssl.PEM_cert_to_DER_cert(Path(config["certificate"]).read_text())
                zipped.writestr("fixture-ca.der", anchor)
                zipped.writestr("fixture-config.json", json.dumps(
                    {key: config[key] for key in ("url", "primaryEmail", "password")}))
            remote_sftp = "/" + directory.replace(chr(92), "/") + "/"
            subprocess.run(["scp", "-q", "-l", "4000", *options, str(archive), f"{args.host}:{remote_sftp}"],
                           check=True, timeout=180)

        def require(result, expected):
            if result.returncode or expected not in result.stdout:
                step = re.search(r"Native fixture failed at [a-z -]+\.", result.stderr)
                status = re.search(r"Vault core status [0-9]+\.", result.stderr)
                cache = re.search(r"Windows cache save stage [0-9]+ \(DPAPI status [0-9]+\)\.", result.stderr)
                scheduler = re.search(r"Hidden desktop fixture timed out with Task Scheduler result [0-9]+\.", result.stderr)
                dialog = re.search(
                    r"The Windows Save dialog returned a different destination\."
                    r"|The Windows file dialog did not close after the fixture action\."
                    r"|Open dialog cancellation failed\."
                    r"|Attachment proof rejection failed\."
                    r"|The attachment was missing from the selected destination\."
                    r"|Windows fixture process timed out\.", result.stderr)
                basename = re.search(r"The returned basename (matched|differed)\.", result.stderr)
                messages = [match.group(0) for match in (step, status, cache, scheduler, dialog, basename) if match]
                parser.error(" ".join(messages) or f"Windows fixture failed with exit {result.returncode}.")
            print(result.stdout.strip())

        expanded = invoke("Expand-Archive (Join-Path $d 'fixture.zip') -DestinationPath $d; exit 0")
        if expanded.returncode:
            parser.error("Could not expand the disposable Windows fixture archive.")
        online = ("$mode='--fixture'; " + run_fixture + "exit 0")
        if args.attachment_write:
            context = ssl.create_default_context(cafile=config["certificate"])

            def arm_fault():
                fault = Request(f"{config['url']}/fixture/fault/lost-attachment-response", data=b"", method="POST")
                with urlopen(fault, context=context, timeout=5) as response:
                    if response.status != 204:
                        parser.error("Could not arm the disposable attachment fault.")

            def attachment_phase(phase, expected):
                run = f"$mode='--fixture-attachment-{phase}'; " + run_fixture + "exit 0"
                require(invoke(run, forward=True, timeout=65), expected)

            def attachment_journal(expected):
                file = invoke(r"""
                    $plans=@(Get-ChildItem -LiteralPath (Join-Path $d 'Claviger') -Filter '*.attachment');
                    """ + f"if ($plans.Count -ne {expected}) {{ exit 1 }}; " + r"""
                    if ($plans.Count -eq 1) {
                        $sealed=[IO.File]::ReadAllText($plans[0].FullName);
                        $configuration=[IO.File]::ReadAllText((Join-Path $d 'fixture-config.json')) | ConvertFrom-Json;
                        if (!$sealed.StartsWith('2.') -or $sealed.Contains('claviger-mobile-upload-proof.bin') -or
                            $sealed.Contains($configuration.password)) { exit 2 };
                    }; exit 0
                    """)
                if file.returncode:
                    parser.error("Unexpected Windows attachment recovery journal state.")

            def official_readback(mode):
                subprocess.run(["python3", str(Path(__file__).with_name("attachment-official-readback.py")),
                                str(args.configuration), mode], check=True, timeout=90)

            arm_fault()
            attachment_phase("upload", "Win32 Open dialog, protected proof and pending upload passed.")
            attachment_journal(1)
            attachment_phase("retry", "Win32 recovered the saved attachment receipt")
            attachment_journal(0)
            official_readback("uploaded")
            arm_fault()
            attachment_phase("remove", "Win32 protected removal retained its pending receipt.")
            attachment_journal(1)
            attachment_phase("retry", "Win32 recovered the saved attachment receipt")
            attachment_journal(0)
            official_readback("removed")
        elif args.create:
            context = ssl.create_default_context(cafile=config["certificate"])
            fault = Request(f"{config['url']}/fixture/fault/lost-create-response", data=b"", method="POST")
            with urlopen(fault, context=context, timeout=5) as response:
                if response.status != 204:
                    parser.error("Could not arm the disposable create fault.")
            run = "$mode='--fixture-create'; " + run_fixture + "exit 0"
            require(invoke(run, forward=True, timeout=65), "Win32 retained the encrypted create plan")
            pending = invoke("""
                $file=@(Get-ChildItem -LiteralPath (Join-Path $d 'Claviger') -Filter '*.create');
                if ($file.Count -ne 1) {exit 1};
                $text=[IO.File]::ReadAllText($file[0].FullName);
                $config=[IO.File]::ReadAllText((Join-Path $d 'fixture-config.json')) | ConvertFrom-Json;
                if ($text.Contains('Win32 fixture login') -or $text.Contains('win32-fixture-site-password') -or
                    $text.Contains($config.password)) {exit 2}; exit 0
                """)
            if pending.returncode:
                parser.error("The staged Windows write did not retain exactly one encrypted plan.")
            recover = "$mode='--fixture-create-recover'; " + run_fixture + "exit 0"
            require(invoke(recover, forward=True, timeout=65), "Win32 recovered the original receipt")
        elif args.lifecycle:
            run = "$mode='--fixture-lifecycle'; " + run_fixture + "exit 0"
            require(invoke(run, forward=True, timeout=65), "Win32 lifecycle controls passed")
        elif args.edit_metadata:
            run = "$mode='--fixture-edit-metadata'; " + run_fixture + "exit 0"
            require(invoke(run, forward=True, timeout=65), "Win32 folder and favorite controls passed")
        elif args.password_change or args.password_change_unsupported:
            mode = "--fixture-password-change" if args.password_change else "--fixture-password-change-unsupported"
            expected = ("Win32 masked password editor passed" if args.password_change
                        else "Win32 hid the password editor")
            run = f"$mode='{mode}'; " + run_fixture + "exit 0"
            require(invoke(run, forward=True, timeout=65), expected)
        elif args.edit or args.edit_stale:
            mode = "--fixture-edit-stale" if args.edit_stale else "--fixture-edit"
            expected = "Win32 refused to save" if args.edit_stale else "Win32 editor passed"
            run = f"$mode='{mode}'; " + run_fixture + "exit 0"
            require(invoke(run, forward=True, timeout=65), expected)
        elif args.sync:
            sync = "$mode='--fixture-sync'; " + run_fixture + "exit 0"
            require(invoke(sync, forward=True, timeout=65), "Win32 Sync now preserved the vault")
        elif args.attachment or args.dialog:
            mode = "--fixture-dialog" if args.dialog else "--fixture-attachment"
            attachment = f"$mode='{mode}'; " + run_fixture + attachment_check + "exit 0"
            expected = "Win32 Save dialog" if args.dialog else "Win32 attachment selector"
            require(invoke(attachment, forward=True, timeout=65), expected)
        else:
            result = invoke_interactive("enroll", forward=True) if args.offline else invoke(online, forward=True, timeout=65)
            require(result, "Win32 vault folder and favorite filters passed" if args.filters else "Win32 vault UI passed")
        if args.offline:
            require(invoke_interactive("reopen"),
                    "Win32 vault folder and favorite filters passed" if args.filters else "Win32 passed offline reopen")

    finally:
        for attempt in range(3):
            if attempt:
                time.sleep(attempt)
            cleaned = invoke("if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Force -Recurse }; "
                             "if (Test-Path -LiteralPath $d) {exit 1}")
            if cleaned.returncode == 0:
                break
        else:
            raise RuntimeError(f"Disposable Windows directory pending removal: {leaf}")


if __name__ == "__main__":
    main()
