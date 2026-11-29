import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const helper = fileURLToPath(new URL("../../crates/client-core/src/update/windows-update.ps1", import.meta.url));
const windowsOnly = { skip: process.platform !== "win32" };
const script = `$ErrorActionPreference = 'Stop'
. ([scriptblock]::Create([IO.File]::ReadAllText($env:UNBIHEX_TEST_HELPER)))
$folder = Join-Path $env:UNBIHEX_TEST_ROOT 'Install Path'
$profile = Join-Path $env:UNBIHEX_TEST_ROOT 'profile'
$stage = Join-Path $profile 'unbihex-update-fixture'
$exe = Join-Path $folder 'Unbihex.exe'
$dll = Join-Path $folder 'wintun.dll'
$license = Join-Path $folder 'wintun-LICENSE.txt'
$lock = Join-Path $profile 'client.lock'
$note = Join-Path $profile 'update-error.txt'
[IO.Directory]::CreateDirectory($folder) | Out-Null
[IO.Directory]::CreateDirectory($stage) | Out-Null
[IO.File]::WriteAllText($exe, 'old executable')
[IO.File]::WriteAllText($dll, 'old library')
[IO.File]::WriteAllText($license, 'old license')
[IO.File]::WriteAllText($lock, '')
[IO.File]::WriteAllText((Join-Path $folder 'profile.txt'), 'user data')
$scenario = $env:UNBIHEX_TEST_SCENARIO
$setup = $scenario -in @('setup', 'unregistered', 'uac denied', 'elevated hash mismatch', 'elevated failure')
if ($setup) {
    $package = Join-Path $stage 'update.exe'
    [IO.File]::WriteAllText($package, 'installer fixture')
} else {
    $package = Join-Path $stage 'update.zip'
    $source = Join-Path $env:UNBIHEX_TEST_ROOT 'fixture'
    $bundle = Join-Path $source 'Unbihex'
    [IO.Directory]::CreateDirectory($bundle) | Out-Null
    [IO.File]::WriteAllText((Join-Path $bundle 'Unbihex.exe'), 'new executable')
    [IO.File]::WriteAllText((Join-Path $bundle 'wintun.dll'), 'new library')
    [IO.File]::WriteAllText((Join-Path $bundle 'wintun-LICENSE.txt'), 'new license')
    [IO.File]::WriteAllText((Join-Path $bundle 'profile.txt'), 'ignore this')
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($package, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in [IO.Directory]::GetFiles($bundle)) {
            $name = [IO.Path]::GetFileName($file)
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file, "Unbihex/$name") | Out-Null
        }
    } finally {
        $archive.Dispose()
    }
}
$env:UNBIHEX_UPDATE_STAGE = $stage
$env:UNBIHEX_UPDATE_PROFILE = $profile
$env:UNBIHEX_UPDATE_EXE = $exe
$env:UNBIHEX_UPDATE_PID = '123'
$env:UNBIHEX_UPDATE_MODE = if ($setup) { 'setup' } else { 'portable' }
$hasher = [Security.Cryptography.SHA256]::Create()
try {
    $env:UNBIHEX_UPDATE_SHA256 = if ($scenario -eq 'wrong hash') {
        'invalid'
    } else {
        [BitConverter]::ToString($hasher.ComputeHash([IO.File]::ReadAllBytes($package))).Replace('-', '')
    }
} finally {
    $hasher.Dispose()
}

function Get-Process {
    [CmdletBinding()] param([int]$Id)
    # The app has already exited. No real process is inspected or launched by the test.
}
function Get-UnbihexInstallDir { if ($scenario -eq 'unregistered') { 'C:\Elsewhere' } else { $folder } }
$script:installed = 0
$script:reopened = 0
$systemShell = [IO.Path]::Combine($env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
function Start-Process {
    param($FilePath, $ArgumentList, $Verb, $WindowStyle, [switch]$Wait, [switch]$PassThru, $WorkingDirectory)
    if ($FilePath -eq $package -or $FilePath -like "$stage*") { throw 'Elevated launch from the profile folder' }
    if ($FilePath -eq $systemShell) {
        if ($Verb -ne 'RunAs' -or !$Wait -or !$PassThru -or $WindowStyle -ne 'Hidden') { throw 'Wrong elevation arguments' }
        if ($scenario -eq 'uac denied') { throw [ComponentModel.Win32Exception]::new(1223) }
        $parts = "$ArgumentList" -split ' '
        if ($parts.Count -ne 7 -or $parts[0] -ne '-NoLogo' -or $parts[1] -ne '-NoProfile' -or $parts[2] -ne '-NonInteractive' -or
            $parts[3] -ne '-EncodedCommand' -or $parts[5] -ne '-EncodedArguments') { throw 'Wrong elevated command line' }
        $code = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($parts[4]))
        [scriptblock]::Create($code) | Out-Null
        foreach ($secret in @($package, $folder, $env:UNBIHEX_UPDATE_SHA256)) {
            if ($code.Contains($secret)) { throw 'A value was pasted into the elevated script' }
        }
        $xml = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($parts[6]))
        $values = @([regex]::Matches($xml, '<S>(.*?)</S>') | ForEach-Object { $_.Groups[1].Value })
        if ("$($values -join '|')" -ne "$package|$($env:UNBIHEX_UPDATE_SHA256)|$folder") { throw 'Wrong elevated arguments' }
        $script:installed++
        $exit = switch ($scenario) { 'elevated hash mismatch' { 4 } 'elevated failure' { 5 } default { 0 } }
        return @{ ExitCode = $exit }
    }
    if ($FilePath -ne $exe -or $WorkingDirectory -ne $folder) { throw 'Wrong restart arguments' }
    $check = [IO.File]::Open($lock, 'Open', 'ReadWrite', 'ReadWrite')
    try { $check.Lock(0, 1) } finally { $check.Dispose() }
    $script:reopened++
}
$handle = $null
try {
    if ($scenario -eq 'locked exe') { $handle = [IO.File]::Open($exe, 'Open', 'Read', 'Read') }
    Invoke-UnbihexUpdate
} finally {
    if ($null -ne $handle) { $handle.Dispose() }
}
if ($script:reopened -ne 1 -or [IO.Directory]::Exists($stage)) { throw 'Update did not finalize' }
if ($scenario -in @('portable', 'setup') -and [IO.File]::Exists($note)) { throw [IO.File]::ReadAllText($note) }
if ([IO.File]::ReadAllText((Join-Path $folder 'profile.txt')) -ne 'user data') { throw 'User file changed' }
if ($scenario -in @('setup', 'elevated hash mismatch', 'elevated failure') -and $script:installed -ne 1) { throw 'Setup not launched' }
if ($scenario -in @('unregistered', 'uac denied') -and $script:installed -ne 0) { throw 'Setup ran for an unregistered folder' }
$expected = if ($scenario -eq 'portable') { 'new' } else { 'old' }
if ([IO.File]::ReadAllText($exe) -ne "$expected executable" -or
    [IO.File]::ReadAllText($dll) -ne "$expected library" -or
    [IO.File]::ReadAllText($license) -ne "$expected license") {
    throw 'Distribution files are inconsistent'
}
if ([IO.File]::Exists($note) -ne ($scenario -in @('locked exe', 'wrong hash', 'unregistered', 'uac denied', 'elevated hash mismatch', 'elevated failure'))) {
    throw 'Wrong failure status'
}
`;

for (const scenario of ["portable", "locked exe", "wrong hash", "setup", "unregistered", "uac denied", "elevated hash mismatch", "elevated failure"]) {
  test("Windows update with " + scenario, windowsOnly, (t) => {
    const root = mkdtempSync(join(tmpdir(), "unbihex-updater-test-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const powershell = join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const encoded = Buffer.from(script, "utf16le").toString("base64");
    const result = spawnSync(powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
      env: {
        ...process.env,
        UNBIHEX_TEST_ROOT: root,
        UNBIHEX_TEST_HELPER: helper,
        UNBIHEX_TEST_SCENARIO: scenario,
      },
      encoding: "utf8",
      windowsHide: true,
      timeout: 15_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stdout + result.stderr);
  });
}

// Stage 2 (the elevated part) is called as a function; Start-Process is replaced and the
// secure folder is created under a temporary path for the current user instead of Administrators.
const elevatedScript = `$ErrorActionPreference = 'Stop'
. ([scriptblock]::Create([IO.File]::ReadAllText($env:UNBIHEX_TEST_HELPER)))
# The script expands 8.3 names (RUNNER~1 on CI) in the paths it gets: expect the long form.
$root = [IO.Path]::GetFullPath($env:UNBIHEX_TEST_ROOT)
$scenario = $env:UNBIHEX_TEST_SCENARIO
$folder = Join-Path $root 'Install Path'
$stage = Join-Path $root 'profile'
$stage = Join-Path $stage 'unbihex-update-fixture'
$temp = Join-Path $root 'temp'
[IO.Directory]::CreateDirectory($folder) | Out-Null
[IO.Directory]::CreateDirectory($stage) | Out-Null
[IO.Directory]::CreateDirectory($temp) | Out-Null
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Get-Hash([string]$path) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($h.ComputeHash([IO.File]::ReadAllBytes($path))).Replace('-', '') } finally { $h.Dispose() }
}

if ($scenario -eq 'acl') {
    $dir = Join-Path $temp 'secure'
    New-UnbihexSecureDirectory $dir @($me)
    $acl = [IO.Directory]::GetAccessControl($dir)
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if (!$acl.AreAccessRulesProtected) { throw 'The DACL inherits' }
    if ($rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $me -or $rules[0].IsInherited -or
        ($rules[0].FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -ne [Security.AccessControl.FileSystemRights]::FullControl) {
        throw 'Unexpected rules'
    }
    # The default principals are Administrators and SYSTEM.
    $defaults = (Get-Command New-UnbihexSecureDirectory).Parameters['Sids'].Attributes | Out-Null
    if ((Get-Command New-UnbihexSecureDirectory).ScriptBlock.ToString() -notmatch 'S-1-5-32-544.+S-1-5-18') { throw 'Wrong default principals' }
    return
}

$package = Join-Path $stage 'update.exe'
if ($scenario -eq 'outside profile folder') { $package = Join-Path $root 'update.exe' }
if ($scenario -eq 'other name') { $package = Join-Path $stage 'other.exe' }
[IO.File]::WriteAllText($package, 'installer fixture')
$hash = Get-Hash $package
$registered = $folder
if ($scenario -eq 'other install dir') { $registered = Join-Path $root 'Elsewhere' }
if ($scenario -eq 'bad hash') { $hash = 'xyz' }
if ($scenario -eq 'changed file') { $hash = '0' * 64 }
function Get-UnbihexInstallDir { $registered }
$script:started = 0
$script:copyOk = $false
function Start-Process {
    param($FilePath, $ArgumentList, $Verb, $WindowStyle, [switch]$Wait, [switch]$PassThru)
    $script:started++
    if ($FilePath -eq $package -or $FilePath -like "$stage*") { throw 'Installer started from the profile folder' }
    if ([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($FilePath)) -ne $temp -or
        [IO.Path]::GetFileName($FilePath) -ne 'update.exe') { throw 'Installer not in the secure folder' }
    if ([IO.File]::ReadAllText($FilePath) -ne 'installer fixture') { throw 'Wrong copy' }
    if ($ArgumentList -ne "/S /D=$folder" -or !$Wait -or !$PassThru) { throw 'Wrong NSIS arguments' }
    $script:copyOk = $true
    return @{ ExitCode = $(if ($scenario -eq 'installer fails') { 1 } else { 0 }) }
}

$code = Invoke-UnbihexElevatedInstall $package $hash $folder $temp @($me)
$expected = @{ ok = 0; 'bad hash' = 2; 'outside profile folder' = 2; 'other name' = 2; 'other install dir' = 3; 'changed file' = 4; 'installer fails' = 5 }[$scenario]
if ($code -ne $expected) { throw "Exit code $code, expected $expected" }
$wantStart = if ($scenario -in @('ok', 'installer fails')) { 1 } else { 0 }
if ($script:started -ne $wantStart) { throw "Installer launches: $($script:started)" }
if ($wantStart -eq 1 -and !$script:copyOk) { throw 'Copy not verified' }
if ([IO.Directory]::GetDirectories($temp).Count -ne 0) { throw 'Secure folder was left behind' }
if (![IO.File]::Exists($package)) { throw 'The staged file must stay for stage 1' }
`;

for (const scenario of ["acl", "ok", "bad hash", "outside profile folder", "other name", "other install dir", "changed file", "installer fails"]) {
  test("Windows elevated stage: " + scenario, windowsOnly, (t) => {
    const root = mkdtempSync(join(tmpdir(), "unbihex-elevated-test-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const powershell = join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const encoded = Buffer.from(elevatedScript, "utf16le").toString("base64");
    const result = spawnSync(powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
      env: { ...process.env, UNBIHEX_TEST_ROOT: root, UNBIHEX_TEST_HELPER: helper, UNBIHEX_TEST_SCENARIO: scenario },
      encoding: "utf8",
      windowsHide: true,
      timeout: 15_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stdout + result.stderr);
  });
}
