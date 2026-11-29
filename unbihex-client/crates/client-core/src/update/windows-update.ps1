function Install-UnbihexPortable([string]$Package, [string]$Folder) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $files = @('wintun.dll', 'wintun-LICENSE.txt', 'Unbihex.exe')
    $work = Join-Path $Folder ('.unbihex-update-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($work) | Out-Null
    $applied = [Collections.Generic.List[string]]::new()
    $keepBackup = $false
    try {
        $zip = [IO.Compression.ZipFile]::OpenRead($Package)
        try {
            foreach ($file in $files) {
                $entry = $zip.GetEntry("Unbihex/$file")
                if ($null -eq $entry) { $entry = $zip.GetEntry($file) }
                if ($null -eq $entry -or $entry.Length -le 0 -or $entry.Length -gt 128MB) {
                    throw "Missing or invalid file in portable package ($file)"
                }
                # Only the distribution files are extracted, using these fixed names.
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $work $file), $false)
            }
        } finally {
            $zip.Dispose()
        }

        foreach ($file in $files) {
            $source = Join-Path $work $file
            $target = Join-Path $Folder $file
            if ([IO.File]::Exists($target)) {
                [IO.File]::Replace($source, $target, (Join-Path $work "$file.previous"))
            } else {
                [IO.File]::Move($source, $target)
            }
            $applied.Add($file)
        }
    } catch {
        for ($i = $applied.Count - 1; $i -ge 0; $i--) {
            $file = $applied[$i]
            $target = Join-Path $Folder $file
            $backup = Join-Path $work "$file.previous"
            try {
                if ([IO.File]::Exists($backup)) {
                    [IO.File]::Replace($backup, $target, (Join-Path $work "$file.failed"))
                } else {
                    [IO.File]::Delete($target)
                }
            } catch {
                $keepBackup = $true
            }
        }
        if ($keepBackup) { throw "Portable rollback failed. Previous files are in $work" }
        throw
    } finally {
        if (!$keepBackup) {
            try {
                foreach ($file in $files) {
                    foreach ($suffix in @('', '.previous', '.failed')) {
                        [IO.File]::Delete((Join-Path $work ($file + $suffix)))
                    }
                }
                [IO.Directory]::Delete($work)
            } catch {
                Write-Verbose $_
            }
        }
    }
}

# The install folder the NSIS setup registered (64-bit view), or $null.
function Get-UnbihexInstallDir {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $key = $base.OpenSubKey('Software\Unbihex')
        if ($null -eq $key) { return $null }
        try { return [string]$key.GetValue('InstallDir') } finally { $key.Dispose() }
    } finally {
        $base.Dispose()
    }
}

# Creates $Path with an explicit, non-inherited DACL: Full Control for $Sids only. The ACL is
# applied by CreateDirectory itself, so no moment exists when the folder has other rights.
function New-UnbihexSecureDirectory([string]$Path, [string[]]$Sids = @('S-1-5-32-544', 'S-1-5-18')) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in $Sids) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.FileSystemRights]::FullControl,
            'ContainerInherit, ObjectInherit',
            'None',
            'Allow'))
    }
    # A folder that already exists would keep its own rights: only a new one is used.
    if ([IO.Directory]::Exists($Path) -or [IO.File]::Exists($Path)) { throw "already exists: $Path" }
    [IO.Directory]::CreateDirectory($Path, $security) | Out-Null
    $acl = [IO.Directory]::GetAccessControl($Path)
    if (-not $acl.AreAccessRulesProtected) { throw "inherited rights on $Path" }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($Sids -notcontains $rule.IdentityReference.Value) { throw "unexpected rights on $Path" }
    }
}

# Stage 2, runs elevated (a fixed script, values only as arguments). Returns an exit code:
# 0 done, 1 failure, 2 bad arguments, 3 not the registered folder, 4 copy differs from the hash,
# 5 installer failed. Nothing runs from a folder the user can write to: the setup is copied
# into a new folder only Administrators and SYSTEM can use, hashed there, and started there.
function Invoke-UnbihexElevatedInstall(
    [string]$Package, [string]$Sha256, [string]$InstallDir,
    [string]$TempRoot = (Join-Path ([Environment]::GetFolderPath('Windows')) 'Temp'),
    [string[]]$Sids = @('S-1-5-32-544', 'S-1-5-18')) {
    $ErrorActionPreference = 'Stop'
    $work = $null
    $source = $null
    try {
        if ($Sha256 -notmatch '^[0-9A-Fa-f]{64}$') { return 2 }
        if ([string]::IsNullOrEmpty($Package) -or [string]::IsNullOrEmpty($InstallDir)) { return 2 }
        $Package = [IO.Path]::GetFullPath($Package)
        $InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
        $stage = [IO.Path]::GetDirectoryName($Package)
        if ($Package.StartsWith('\') -or
            [IO.Path]::GetFileName($Package) -ne 'update.exe' -or
            [IO.Path]::GetFileName($stage) -notlike 'unbihex-update-*' -or
            [string]::IsNullOrEmpty([IO.Path]::GetDirectoryName($stage))) { return 2 }
        $registered = Get-UnbihexInstallDir
        if ([string]::IsNullOrEmpty($registered) -or
            [IO.Path]::GetFullPath($registered).TrimEnd('\') -ne $InstallDir) { return 3 }

        $work = Join-Path $TempRoot ('unbihex-setup-' + [guid]::NewGuid().ToString('N'))
        New-UnbihexSecureDirectory $work $Sids
        $copy = Join-Path $work 'update.exe'
        $source = [IO.File]::Open($Package, 'Open', 'Read', 'Read')
        $target = [IO.File]::Open($copy, 'CreateNew', 'Write', 'None')
        try { $source.CopyTo($target) } finally { $target.Dispose() }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $stream = [IO.File]::Open($copy, 'Open', 'Read', 'Read')
            try { $digest = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') } finally { $stream.Dispose() }
        } finally {
            $sha.Dispose()
        }
        if ($digest -ne $Sha256.ToUpperInvariant()) { return 4 }

        # NSIS requires /D at the end and accepts a path with spaces without quoting it.
        # NSIS unpacks its plugins into %TEMP%: keep them in the protected folder too.
        $env:TEMP = $work
        $env:TMP = $work
        $install = Start-Process -FilePath $copy -ArgumentList "/S /D=$InstallDir" -WorkingDirectory $work -WindowStyle Hidden -Wait -PassThru
        if ($install.ExitCode -ne 0) { return 5 }
        return 0
    } catch {
        return 1
    } finally {
        if ($null -ne $source) { $source.Dispose() }
        if ($null -ne $work) {
            try { [IO.Directory]::Delete($work, $true) } catch { Write-Verbose $_ }
        }
    }
}

# The stage 2 script: the functions above, copied as they are, and a fixed call that reads
# its three values from $args.
function Get-UnbihexElevatedScript {
    $text = foreach ($name in 'Get-UnbihexInstallDir', 'New-UnbihexSecureDirectory', 'Invoke-UnbihexElevatedInstall') {
        "function $name {`n" + (Get-Command $name -CommandType Function).ScriptBlock.ToString() + "`n}"
    }
    ($text -join "`n") + "`nexit (Invoke-UnbihexElevatedInstall `$args[0] `$args[1] `$args[2])`n"
}

# Command-line arguments of the elevated PowerShell. The values travel as CLIXML strings
# (-EncodedArguments), never inside the script text.
function Get-UnbihexElevatedArguments([string[]]$Values) {
    $script = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes((Get-UnbihexElevatedScript)))
    $items = ($Values | ForEach-Object { '<S>' + [Security.SecurityElement]::Escape($_) + '</S>' }) -join ''
    $xml = '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj RefId="0">' +
        '<TN RefId="0"><T>System.Collections.ArrayList</T><T>System.Object</T></TN><LST>' + $items + '</LST></Obj></Objs>'
    $values = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($xml))
    "-NoLogo -NoProfile -NonInteractive -EncodedCommand $script -EncodedArguments $values"
}

function Invoke-UnbihexUpdate {
    $ErrorActionPreference = 'Stop'
    $profile = [IO.Path]::GetFullPath($env:UNBIHEX_UPDATE_PROFILE)
    $stage = [IO.Path]::GetFullPath($env:UNBIHEX_UPDATE_STAGE)
    $exe = [IO.Path]::GetFullPath($env:UNBIHEX_UPDATE_EXE)
    $folder = [IO.Path]::GetDirectoryName($exe)
    if ([IO.Path]::GetDirectoryName($stage) -ne $profile -or
        [IO.Path]::GetFileName($stage) -notlike 'unbihex-update-*' -or
        [IO.Path]::GetFileName($exe) -ne 'Unbihex.exe') {
        throw 'Invalid update paths'
    }
    $package = switch ($env:UNBIHEX_UPDATE_MODE) {
        'setup' { Join-Path $stage 'update.exe' }
        'portable' { Join-Path $stage 'update.zip' }
        default { throw 'Unknown update format' }
    }
    $notice = Join-Path $profile 'update-error.txt'
    $profileLock = $null
    $packageFile = $null
    $restart = $false
    try {
        $parentProcess = Get-Process -Id ([int]$env:UNBIHEX_UPDATE_PID) -ErrorAction SilentlyContinue
        if ($parentProcess -and !$parentProcess.WaitForExit(120000)) {
            throw 'Timed out waiting for Unbihex to exit'
        }
        $restart = $true
        if ($env:UNBIHEX_UPDATE_MODE -eq 'setup') {
            # A setup may only replace the installation it registered, never another folder.
            $registered = Get-UnbihexInstallDir
            if ([string]::IsNullOrEmpty($registered) -or
                [IO.Path]::GetFullPath($registered).TrimEnd('\') -ne $folder.TrimEnd('\')) {
                throw 'Unbihex is not installed here by the setup program'
            }
        }
        $profileLock = [IO.File]::Open((Join-Path $profile 'client.lock'), 'Open', 'ReadWrite', 'ReadWrite')
        # Overlaps the exclusive lock the client takes on this file.
        $profileLock.Lock(0, 1)

        # Retain a read handle so the verified file cannot change before installation.
        $packageFile = [IO.File]::Open($package, 'Open', 'Read', 'Read')
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $digest = [BitConverter]::ToString($sha.ComputeHash($packageFile)).Replace('-', '')
        } finally {
            $sha.Dispose()
        }
        if ($digest -ne $env:UNBIHEX_UPDATE_SHA256) {
            throw 'Update file changed after download'
        }

        if ($env:UNBIHEX_UPDATE_MODE -eq 'setup') {
            # Only the system PowerShell is elevated, never a file from the profile folder.
            # From the API, not %SystemRoot%: the user's environment must not pick the elevated shell.
            $systemShell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
            $elevated = Get-UnbihexElevatedArguments @($package, $digest, $folder)
            try {
                $install = Start-Process -FilePath $systemShell -ArgumentList $elevated -Verb RunAs -WindowStyle Hidden -Wait -PassThru
            } catch {
                if ($_.Exception -is [ComponentModel.Win32Exception] -and $_.Exception.NativeErrorCode -eq 1223) {
                    throw 'Administrator permission was not granted. Nothing was changed'
                }
                throw
            }
            switch ($install.ExitCode) {
                0 { }
                2 { throw 'The installer was refused: invalid update arguments' }
                3 { throw 'Unbihex is not installed here by the setup program' }
                4 { throw 'Update file changed after download' }
                5 { throw 'The installer failed' }
                default { throw "Installer step failed (code $($install.ExitCode))" }
            }
        } else {
            Install-UnbihexPortable $package $folder
        }
    } catch {
        $message = 'Unbihex update failed. ' + $_.Exception.Message
        [IO.File]::WriteAllText($notice, $message)
    } finally {
        if ($null -ne $packageFile) { $packageFile.Dispose() }
        if ($null -ne $profileLock) { $profileLock.Dispose() }
        try {
            [IO.File]::Delete($package)
            [IO.Directory]::Delete($stage)
        } catch {
            Write-Verbose $_
        }
        if ($restart) {
            Start-Process -FilePath $exe -WorkingDirectory $folder
        }
    }
}
