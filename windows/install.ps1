#Requires -Version 5.1
<#
.SYNOPSIS
  Install the IPC360 RTSP bridge as a Windows service on the Blue Iris PC.

.DESCRIPTION
  Run from the camera repo folder, in an Administrator PowerShell:

    powershell -ExecutionPolicy Bypass -File .\windows\install.ps1

  Downloads pinned Windows amd64 builds, asks for the IPC360 account
  email, camera device id, and password once, and registers the
  IPC360Bridge service. Running it again repairs and restarts the
  service and keeps an existing account. The account is written only
  to windows\ipc360.ini. That file is gitignored and limited to SYSTEM
  and Administrators.

  If windows\ipc360.ini is missing and windows\ipc360-email.txt,
  windows\ipc360-device.txt, and windows\ipc360-password.txt are all
  present, those text files are copied into windows\ipc360.ini and
  deleted.

  -ResetAccount    prompt again and replace windows\ipc360.ini
  -ResetEmail      prompt again and replace only the email
  -ResetDevice     prompt again and replace only the device id
  -ResetPassword   prompt again and replace only the password
  -Redownload      replace mediamtx.exe, ffmpeg.exe, and nssm.exe

  -ResetEmail, -ResetDevice, and -ResetPassword change one field inside
  windows\ipc360.ini. If that file does not exist yet, the installer
  still asks for any field it does not already have.

  Pinned downloads (SHA-256 of the zip):
    MediaMTX 1.22.1 windows amd64
      https://github.com/bluenviron/mediamtx/releases/download/v1.22.1/mediamtx_v1.22.1_windows_amd64.zip
      6e089bab90e6bc95ac1493665935c27c6f0c317df085785f14ed704c366b80a2
    ffmpeg 9.1 essentials (GyanD / gyan.dev Windows build)
      https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.zip
      b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd
    NSSM 2.24-101-g897c7ad (the build nssm.cc tells Windows 10+ to use)
      https://nssm.cc/ci/nssm-2.24-101-g897c7ad.zip
      99f5045fffbffb745d67fe3a065a953c4a3d9c253b868892d9b685b0ee7d07b8
#>
[CmdletBinding()]
param(
    [switch]$ResetAccount,
    [switch]$ResetEmail,
    [switch]$ResetDevice,
    [switch]$ResetPassword,
    [switch]$Redownload
)

$ErrorActionPreference = "Stop"

$script:ServiceName = "IPC360Bridge"
$script:FirewallRule = "IPC360Bridge RTSP"
$script:OnvifFirewallRule = "IPC360Bridge ONVIF"
$script:WinDir = $PSScriptRoot
$script:Root = Split-Path -Parent $script:WinDir
$script:Bin = Join-Path $script:WinDir "bin"
$script:Logs = Join-Path $script:WinDir "logs"
$script:AccountFile = Join-Path $script:WinDir "ipc360.ini"
$script:LegacyEmailFile = Join-Path $script:WinDir "ipc360-email.txt"
$script:LegacyDeviceFile = Join-Path $script:WinDir "ipc360-device.txt"
$script:LegacyPasswordFile = Join-Path $script:WinDir "ipc360-password.txt"
$script:Runner = Join-Path $script:WinDir "service_runner.py"
$script:Curl = Join-Path $env:SystemRoot "System32\curl.exe"
$script:Sc = Join-Path $env:SystemRoot "System32\sc.exe"
$script:Netsh = Join-Path $env:SystemRoot "System32\netsh.exe"
$script:Icacls = Join-Path $env:SystemRoot "System32\icacls.exe"
$script:Nssm = Join-Path $script:Bin "nssm.exe"
$script:FirewallCommand = 'netsh advfirewall firewall add rule name="IPC360Bridge RTSP" dir=in action=allow protocol=TCP localport=8554 profile=any'
$script:OnvifFirewallCommand = 'netsh advfirewall firewall add rule name="IPC360Bridge ONVIF" dir=in action=allow protocol=TCP localport=8000 profile=any'

$script:MediamtxUrl = "https://github.com/bluenviron/mediamtx/releases/download/v1.22.1/mediamtx_v1.22.1_windows_amd64.zip"
$script:MediamtxSha = "6e089bab90e6bc95ac1493665935c27c6f0c317df085785f14ed704c366b80a2"
$script:FfmpegUrl = "https://github.com/GyanD/codexffmpeg/releases/download/9.1/ffmpeg-9.1-essentials_build.zip"
$script:FfmpegSha = "b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd"
$script:NssmUrl = "https://nssm.cc/ci/nssm-2.24-101-g897c7ad.zip"
$script:NssmSha = "99f5045fffbffb745d67fe3a065a953c4a3d9c253b868892d9b685b0ee7d07b8"

function Fail {
    param([string]$Message)
    Write-Host ""
    Write-Host $Message
    exit 1
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Format-NssmArg {
    param([string]$Text)
    if ($Text -match '[\s"]') {
        return '"' + ($Text -replace '"', '""') + '"'
    }
    return $Text
}

function Invoke-Nssm {
    param(
        [Parameter(Mandatory = $true)][string[]]$Words,
        [switch]$AllowFail
    )
    $pieces = @()
    foreach ($word in $Words) {
        $pieces += (Format-NssmArg $word)
    }
    $argLine = $pieces -join " "
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:Nssm
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $false
    $psi.WorkingDirectory = $script:Root
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.WaitForExit()
    if (-not $AllowFail -and $proc.ExitCode -ne 0) {
        throw "nssm $argLine failed with exit code $($proc.ExitCode)."
    }
    return $proc.ExitCode
}

function Save-Url {
    param([string]$Url, [string]$Dest)
    if (Test-Path -LiteralPath $script:Curl) {
        & $script:Curl -fL --retry 3 --retry-delay 2 --connect-timeout 30 --max-time 900 -A "IPC360Bridge-installer" -o $Dest $Url
        if ($LASTEXITCODE -ne 0) {
            throw "Download failed ($Url), curl exit $LASTEXITCODE."
        }
        return
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing -Headers @{ "User-Agent" = "IPC360Bridge-installer" }
}

function Save-CheckedZip {
    param([string]$Url, [string]$Dest, [string]$Sha256, [string]$Label)
    Write-Host "Downloading $Label"
    Write-Host "  $Url"
    Save-Url -Url $Url -Dest $Dest
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $Dest).Hash.ToLower()
    $want = $Sha256.ToLower()
    if ($got -ne $want) {
        Remove-Item -LiteralPath $Dest -Force
        throw "SHA256 mismatch for $Label.`nExpected $want`nGot      $got`nThe download was deleted."
    }
    Write-Host "  SHA256 ok"
}

function Copy-ExtractedExe {
    param([string]$Stage, [string]$Name, [string]$Dest, [string]$PreferRegex)
    $hits = @(Get-ChildItem -LiteralPath $Stage -Filter $Name -Recurse -File)
    if ($hits.Count -eq 0) {
        throw "Could not find $Name in the downloaded archive."
    }
    $pick = $null
    if ($PreferRegex) {
        $pick = $hits | Where-Object { $_.FullName -match $PreferRegex } | Select-Object -First 1
    }
    if (-not $pick) {
        $pick = $hits | Select-Object -First 1
    }
    Copy-Item -LiteralPath $pick.FullName -Destination $Dest -Force
    Write-Host "  installed $Dest"
}

function Show-ManualDownloads {
    Write-Host ""
    Write-Host "Automatic download failed. Download these files, check the SHA-256,"
    Write-Host "and copy these three programs into:"
    Write-Host "  $script:Bin"
    Write-Host ""
    Write-Host "mediamtx.exe from mediamtx_v1.22.1_windows_amd64.zip"
    Write-Host "  $script:MediamtxUrl"
    Write-Host "  SHA256 $script:MediamtxSha"
    Write-Host ""
    Write-Host "ffmpeg.exe from ffmpeg-9.1-essentials_build\bin inside the zip"
    Write-Host "  $script:FfmpegUrl"
    Write-Host "  SHA256 $script:FfmpegSha"
    Write-Host ""
    Write-Host "nssm.exe from the win64 folder of nssm-2.24-101-g897c7ad.zip"
    Write-Host "  $script:NssmUrl"
    Write-Host "  SHA256 $script:NssmSha"
    Write-Host ""
    Write-Host "Then run this installer again."
}

function Receive-Tools {
    $work = Join-Path $script:Bin "_download"
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $mtxZip = Join-Path $work "mediamtx.zip"
        $ffZip = Join-Path $work "ffmpeg.zip"
        $nssmZip = Join-Path $work "nssm.zip"
        Save-CheckedZip -Url $script:MediamtxUrl -Dest $mtxZip -Sha256 $script:MediamtxSha -Label "MediaMTX 1.22.1 (about 28 MB)"
        Save-CheckedZip -Url $script:FfmpegUrl -Dest $ffZip -Sha256 $script:FfmpegSha -Label "ffmpeg 9.1 essentials (about 114 MB)"
        Save-CheckedZip -Url $script:NssmUrl -Dest $nssmZip -Sha256 $script:NssmSha -Label "NSSM 2.24-101-g897c7ad"

        $mtxStage = Join-Path $work "mediamtx"
        $ffStage = Join-Path $work "ffmpeg"
        $nssmStage = Join-Path $work "nssm"
        Write-Host "Unpacking archives..."
        Expand-Archive -LiteralPath $mtxZip -DestinationPath $mtxStage -Force
        Expand-Archive -LiteralPath $ffZip -DestinationPath $ffStage -Force
        Expand-Archive -LiteralPath $nssmZip -DestinationPath $nssmStage -Force

        Copy-ExtractedExe -Stage $mtxStage -Name "mediamtx.exe" -Dest (Join-Path $script:Bin "mediamtx.exe") -PreferRegex ""
        Copy-ExtractedExe -Stage $ffStage -Name "ffmpeg.exe" -Dest (Join-Path $script:Bin "ffmpeg.exe") -PreferRegex '\\bin\\ffmpeg\.exe$'
        Copy-ExtractedExe -Stage $nssmStage -Name "nssm.exe" -Dest (Join-Path $script:Bin "nssm.exe") -PreferRegex '\\win64\\nssm\.exe$'

        $versions = Join-Path $script:Bin "VERSIONS.txt"
        @(
            "mediamtx=1.22.1"
            "ffmpeg=9.1-essentials"
            "nssm=2.24-101-g897c7ad"
            "mediamtx_sha256=$($script:MediamtxSha)"
            "ffmpeg_sha256=$($script:FfmpegSha)"
            "nssm_sha256=$($script:NssmSha)"
        ) | Set-Content -LiteralPath $versions -Encoding ascii
    }
    finally {
        if (Test-Path -LiteralPath $work) {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $checks = @(
        @{ Path = (Join-Path $script:Bin "mediamtx.exe"); Min = 1000000 },
        @{ Path = (Join-Path $script:Bin "ffmpeg.exe"); Min = 1000000 },
        @{ Path = (Join-Path $script:Bin "nssm.exe"); Min = 50000 }
    )
    foreach ($pair in $checks) {
        $item = Get-Item -LiteralPath $pair.Path
        if ($item.Length -lt $pair.Min) {
            foreach ($bad in $checks) {
                Remove-Item -LiteralPath $bad.Path -Force -ErrorAction SilentlyContinue
            }
            throw "$($pair.Path) is only $($item.Length) bytes. The extracted programs were removed."
        }
    }
}

function Find-PythonExe {
    $launchers = @()
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) {
        $launchers += @{ Exe = $py.Source; Prefix = @("-3") }
    }
    foreach ($name in @("python.exe", "python3.exe")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -notmatch '\\WindowsApps\\') {
            $launchers += @{ Exe = $cmd.Source; Prefix = @() }
        }
    }
    foreach ($item in $launchers) {
        $prefix = @()
        if ($item.Prefix) {
            $prefix = @($item.Prefix)
        }
        $argList = $prefix + @(
            "-c",
            "import sys; sys.stdout.reconfigure(encoding='utf-8'); print('PYEXE:' + sys.executable); print('PYVER:%d.%d' % sys.version_info[:2])"
        )
        $out = & $item.Exe @argList 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $out) {
            continue
        }
        $exeLine = $null
        $verLine = $null
        foreach ($line in @($out)) {
            $text = "$line".Trim()
            if ($text.StartsWith("PYEXE:")) {
                $exeLine = $text.Substring(6)
            }
            elseif ($text.StartsWith("PYVER:")) {
                $verLine = $text.Substring(6)
            }
        }
        if (-not $exeLine -or -not $verLine) {
            continue
        }
        if ($exeLine -match '\\WindowsApps\\') {
            continue
        }
        if (-not (Test-Path -LiteralPath $exeLine)) {
            continue
        }
        $parts = $verLine.Split(".")
        if ($parts.Count -lt 2) {
            continue
        }
        $major = [int]$parts[0]
        $minor = [int]$parts[1]
        if ($major -lt 3 -or ($major -eq 3 -and $minor -lt 8)) {
            continue
        }
        return $exeLine
    }
    return $null
}

function Get-LegacyAccountPaths {
    @(
        $script:LegacyEmailFile
        $script:LegacyDeviceFile
        $script:LegacyPasswordFile
    )
}

function Test-LegacyAccountSet {
    foreach ($path in (Get-LegacyAccountPaths)) {
        if (-not (Test-Path -LiteralPath $path)) {
            return $false
        }
    }
    return $true
}

function Test-AnyLegacyAccountFile {
    foreach ($path in (Get-LegacyAccountPaths)) {
        if (Test-Path -LiteralPath $path) {
            return $true
        }
    }
    return $false
}

function Convert-AccountBytesToText {
    param(
        [byte[]]$Raw,
        [string]$Label
    )
    if ($null -eq $Raw -or $Raw.Length -eq 0) {
        return ""
    }
    $offset = 0
    $count = $Raw.Length
    if ($Raw.Length -ge 2 -and $Raw[0] -eq 255 -and $Raw[1] -eq 254) {
        $encoding = New-Object System.Text.UnicodeEncoding $false, $false, $true
        $offset = 2
        $count = $Raw.Length - 2
    }
    elseif ($Raw.Length -ge 2 -and $Raw[0] -eq 254 -and $Raw[1] -eq 255) {
        $encoding = New-Object System.Text.UnicodeEncoding $true, $false, $true
        $offset = 2
        $count = $Raw.Length - 2
    }
    else {
        $encoding = New-Object System.Text.UTF8Encoding $false, $true
        if ($Raw.Length -ge 3 -and $Raw[0] -eq 239 -and $Raw[1] -eq 187 -and $Raw[2] -eq 191) {
            $offset = 3
            $count = $Raw.Length - 3
        }
    }
    try {
        return $encoding.GetString($Raw, $offset, $count)
    }
    catch {
        throw "The $Label is not valid text."
    }
}

function Read-AccountIniFields {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "The account file is missing: $Path"
    }
    $raw = [System.IO.File]::ReadAllBytes($Path)
    $text = Convert-AccountBytesToText -Raw $raw -Label "account file"
    $inAccount = $false
    $found = $false
    $email = $null
    $deviceId = $null
    $password = $null
    foreach ($line in ($text -split "\r\n|\n|\r")) {
        $trimmed = $line.Trim()
        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith("#") -or $trimmed.StartsWith(";")) {
            continue
        }
        if ($trimmed.StartsWith("[") -and $trimmed.EndsWith("]")) {
            $section = $trimmed.Substring(1, $trimmed.Length - 2).Trim()
            $inAccount = $section.Equals("account", [System.StringComparison]::OrdinalIgnoreCase)
            if ($inAccount) {
                $found = $true
            }
            continue
        }
        if (-not $inAccount) {
            continue
        }
        $eq = $line.IndexOf("=")
        if ($eq -lt 0) {
            throw "The account file has a line without a value."
        }
        $key = $line.Substring(0, $eq).Trim()
        $value = $line.Substring($eq + 1)
        if ($key.Equals("email", [System.StringComparison]::OrdinalIgnoreCase)) {
            $email = $value.Trim()
        }
        elseif ($key.Equals("device_id", [System.StringComparison]::OrdinalIgnoreCase)) {
            $deviceId = $value.Trim()
        }
        elseif ($key.Equals("password", [System.StringComparison]::OrdinalIgnoreCase)) {
            $password = $value
        }
    }
    # One object. The comma keeps PowerShell from unrolling the hashtable.
    $result = @{
        Found = $found
        Email = $email
        DeviceId = $deviceId
        Password = $password
    }
    return ,$result
}

function Assert-AccountEmail {
    param([string]$Email)
    if ([string]::IsNullOrWhiteSpace($Email) -or $Email -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        throw "The email is empty or not an email address."
    }
}

function Assert-AccountDeviceId {
    param([string]$DeviceId)
    if ($DeviceId -notmatch '^[1-9][0-9]{0,9}$') {
        throw "The device id must be a positive 32-bit integer."
    }
    $number = [uint64]$DeviceId
    if ($number -lt 1 -or $number -gt 4294967295) {
        throw "The device id must be a positive 32-bit integer."
    }
}

function Assert-AccountPassword {
    param([string]$Password)
    if ([string]::IsNullOrEmpty($Password)) {
        throw "The password is empty."
    }
}

function Assert-SingleLineValue {
    param(
        [string]$Value,
        [string]$Label
    )
    if ($null -eq $Value) {
        throw "The $Label was empty."
    }
    if ($Value.IndexOf([char]10) -ge 0 -or $Value.IndexOf([char]13) -ge 0 -or $Value.IndexOf([char]0) -ge 0) {
        throw "The $Label cannot contain a line break."
    }
}

function Read-LegacyAccountValue {
    param(
        [string]$Path,
        [string]$Label
    )
    $raw = [System.IO.File]::ReadAllBytes($Path)
    $text = Convert-AccountBytesToText -Raw $raw -Label $Label
    return ($text -replace "[\r\n]+\z", "")
}

function Read-LegacyAccount {
    $email = (Read-LegacyAccountValue -Path $script:LegacyEmailFile -Label "email file").Trim()
    $deviceId = (Read-LegacyAccountValue -Path $script:LegacyDeviceFile -Label "device id file").Trim()
    $password = Read-LegacyAccountValue -Path $script:LegacyPasswordFile -Label "password file"
    try {
        Assert-AccountEmail $email
    }
    catch {
        throw "The email file is empty or not an email address."
    }
    try {
        Assert-AccountDeviceId $deviceId
    }
    catch {
        throw "The device id file must contain a positive 32-bit integer."
    }
    try {
        Assert-AccountPassword $password
    }
    catch {
        throw "The password file is empty."
    }
    Assert-SingleLineValue -Value $email -Label "email"
    Assert-SingleLineValue -Value $deviceId -Label "device id"
    Assert-SingleLineValue -Value $password -Label "password"
    $result = @{
        Email = $email
        DeviceId = $deviceId
        Password = $password
    }
    return ,$result
}

function Show-LeftoverAccountText {
    $listed = $false
    foreach ($path in (Get-LegacyAccountPaths)) {
        if (Test-Path -LiteralPath $path) {
            if (-not $listed) {
                Write-Host "Older account text files are still present. The service reads windows\ipc360.ini."
                $listed = $true
            }
            Write-Host "  $path"
        }
    }
}

function Remove-LegacyAccountFiles {
    foreach ($path in (Get-LegacyAccountPaths)) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force
        }
    }
}

function Read-IpcEmail {
    Write-Host "Enter the IPC360 account email."
    Write-Host "It is saved only in windows\ipc360.ini for the service."
    $email = Read-Host -Prompt "IPC360 account email"
    if ($null -eq $email) {
        throw "The email was empty."
    }
    $email = $email.Trim()
    if ($email.Length -eq 0 -or $email -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        throw "The email was empty or not an email address."
    }
    return $email
}

function Read-IpcDeviceId {
    Write-Host "Enter the IPC360 device id for this camera."
    Write-Host "It is saved only in windows\ipc360.ini for the service."
    $text = Read-Host -Prompt "IPC360 device id"
    if ($null -eq $text) {
        throw "The device id was empty."
    }
    $text = $text.Trim()
    if ($text -notmatch '^[1-9][0-9]{0,9}$') {
        throw "The device id must be a positive 32-bit integer."
    }
    $value = [uint64]$text
    if ($value -lt 1 -or $value -gt 4294967295) {
        throw "The device id must be a positive 32-bit integer."
    }
    return "$value"
}

function Read-IpcPassword {
    Write-Host "Enter the IPC360 account password. It is not shown."
    Write-Host "It is saved only in windows\ipc360.ini for the service."
    $secure = Read-Host -AsSecureString -Prompt "IPC360 account password"
    if ($null -eq $secure -or $secure.Length -eq 0) {
        throw "The password was empty."
    }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try {
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
    if ([string]::IsNullOrEmpty($plain)) {
        throw "The password was empty."
    }
    return $plain
}

function Protect-AccountFile {
    param(
        [string]$Path,
        [string]$Label
    )
    & $script:Icacls $Path /inheritance:r | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not remove inherited permissions from the $Label (icacls exit $LASTEXITCODE)."
    }
    & $script:Icacls $Path /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not restrict the $Label to SYSTEM and Administrators (icacls exit $LASTEXITCODE)."
    }
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) {
        throw "The $Label still inherits permissions from its folder."
    }
    $allowed = @("S-1-5-18", "S-1-5-32-544")
    $seen = @()
    foreach ($ace in $acl.Access) {
        $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        $seen += $sid
        if ($allowed -notcontains $sid) {
            throw "The $Label has an extra permission for $sid."
        }
    }
    if ($seen -notcontains "S-1-5-18" -or $seen -notcontains "S-1-5-32-544") {
        throw "The $Label is missing SYSTEM or Administrators access."
    }
}

function Write-AccountIni {
    param(
        [string]$Email,
        [string]$DeviceId,
        [string]$Password
    )
    Assert-AccountEmail $Email
    Assert-AccountDeviceId $DeviceId
    Assert-AccountPassword $Password
    Assert-SingleLineValue -Value $Email -Label "email"
    Assert-SingleLineValue -Value $DeviceId -Label "device id"
    Assert-SingleLineValue -Value $Password -Label "password"
    $newline = "`r`n"
    # Concatenate so characters such as $ in the password stay literal.
    $content = "[account]" + $newline + "email=" + $Email + $newline + "device_id=" + $DeviceId + $newline + "password=" + $Password + $newline
    $existed = Test-Path -LiteralPath $script:AccountFile
    $previous = $null
    if ($existed) {
        $previous = [System.IO.File]::ReadAllBytes($script:AccountFile)
    }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    try {
        [System.IO.File]::WriteAllText($script:AccountFile, $content, $utf8)
        Protect-AccountFile -Path $script:AccountFile -Label "account file"
        $check = Read-AccountIniFields -Path $script:AccountFile
        if (
            [string]::CompareOrdinal([string]$check.Email, $Email) -ne 0 -or
            [string]::CompareOrdinal([string]$check.DeviceId, $DeviceId) -ne 0 -or
            [string]::CompareOrdinal([string]$check.Password, $Password) -ne 0
        ) {
            throw "The account file could not be read back."
        }
        $check.Password = $null
    }
    catch {
        $failed = $_
        try {
            if ($null -ne $previous) {
                [System.IO.File]::WriteAllBytes($script:AccountFile, $previous)
            }
            elseif (Test-Path -LiteralPath $script:AccountFile) {
                Remove-Item -LiteralPath $script:AccountFile -Force -ErrorAction SilentlyContinue
            }
        }
        catch {
        }
        throw $failed
    }
    finally {
        $content = $null
        $previous = $null
        $Password = $null
    }
}

function Update-IpcAccount {
    param(
        [switch]$ResetAll,
        [switch]$ResetEmailField,
        [switch]$ResetDeviceField,
        [switch]$ResetPasswordField
    )
    $iniExists = Test-Path -LiteralPath $script:AccountFile
    $email = $null
    $deviceId = $null
    $password = $null
    $fields = $null
    $legacy = $null
    $loadedFromLegacy = $false
    try {
        if ($iniExists -and -not $ResetAll) {
            $fields = Read-AccountIniFields -Path $script:AccountFile
            if (-not $fields.Found) {
                throw "The account file is missing [account]. Run the installer again with -ResetAccount."
            }
            if (-not $ResetEmailField) {
                if ($null -eq $fields.Email) {
                    throw "The account file is missing email. Run the installer again with -ResetAccount."
                }
                try {
                    Assert-AccountEmail $fields.Email
                }
                catch {
                    throw "The account file email is empty or not an email address. Run the installer again with -ResetAccount."
                }
                $email = $fields.Email
            }
            if (-not $ResetDeviceField) {
                if ($null -eq $fields.DeviceId) {
                    throw "The account file is missing device_id. Run the installer again with -ResetAccount."
                }
                try {
                    Assert-AccountDeviceId $fields.DeviceId
                }
                catch {
                    throw "The account file device_id must be a positive 32-bit integer. Run the installer again with -ResetAccount."
                }
                $deviceId = $fields.DeviceId
            }
            if (-not $ResetPasswordField) {
                if ($null -eq $fields.Password) {
                    throw "The account file is missing password. Run the installer again with -ResetAccount."
                }
                try {
                    Assert-AccountPassword $fields.Password
                }
                catch {
                    throw "The account file password is empty. Run the installer again with -ResetAccount."
                }
                $password = $fields.Password
            }
        }
        elseif (-not $iniExists -and -not $ResetAll -and (Test-LegacyAccountSet)) {
            $legacy = Read-LegacyAccount
            $loadedFromLegacy = $true
            if (-not $ResetEmailField) {
                $email = $legacy.Email
            }
            if (-not $ResetDeviceField) {
                $deviceId = $legacy.DeviceId
            }
            if (-not $ResetPasswordField) {
                $password = $legacy.Password
            }
        }

        $promptEmail = $ResetAll -or $ResetEmailField -or ($null -eq $email)
        $promptDevice = $ResetAll -or $ResetDeviceField -or ($null -eq $deviceId)
        $promptPassword = $ResetAll -or $ResetPasswordField -or ($null -eq $password)
        if (-not $promptEmail -and -not $promptDevice -and -not $promptPassword) {
            if ($loadedFromLegacy) {
                Write-AccountIni -Email $email -DeviceId $deviceId -Password $password
                Remove-LegacyAccountFiles
                Write-Host "Copied the existing account into windows\ipc360.ini and removed the old text files."
            }
            else {
                Protect-AccountFile -Path $script:AccountFile -Label "account file"
                Write-Host "Keeping the existing account file."
                Show-LeftoverAccountText
            }
            return
        }

        if ($promptEmail) {
            $email = Read-IpcEmail
        }
        if ($promptDevice) {
            $deviceId = Read-IpcDeviceId
        }
        if ($promptPassword) {
            $password = Read-IpcPassword
        }
        Write-AccountIni -Email $email -DeviceId $deviceId -Password $password
        if (-not $iniExists -and (Test-AnyLegacyAccountFile)) {
            Remove-LegacyAccountFiles
            Write-Host "Saved the account file for the service and removed the old text files."
        }
        else {
            Write-Host "Saved the account file for the service."
            if ($iniExists) {
                Show-LeftoverAccountText
            }
        }
    }
    finally {
        $password = $null
        $email = $null
        $deviceId = $null
        if ($null -ne $fields) {
            $fields.Password = $null
        }
        if ($null -ne $legacy) {
            $legacy.Password = $null
        }
    }
}

function Remove-BridgeService {
    $svc = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) {
        return
    }
    Write-Host "Replacing the existing $script:ServiceName service."
    if ($svc.Status -ne "Stopped") {
        & $script:Sc stop $script:ServiceName | Out-Host
        $deadline = (Get-Date).AddSeconds(25)
        do {
            Start-Sleep -Seconds 1
            $svc = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
        } while ($svc -and $svc.Status -ne "Stopped" -and (Get-Date) -lt $deadline)
    }
    if (Test-Path -LiteralPath $script:Nssm) {
        Invoke-Nssm -AllowFail -Words @("remove", $script:ServiceName, "confirm") | Out-Null
        Start-Sleep -Seconds 1
    }
    $svc = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        & $script:Sc delete $script:ServiceName | Out-Host
        Start-Sleep -Seconds 2
    }
    $svc = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        throw "Service $script:ServiceName is still registered. Reboot, then run this installer again."
    }
}

function Set-RegExpand {
    param([string]$Path, [string]$Name, [string]$Value)
    $existing = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($existing) {
        Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type ExpandString
    }
    else {
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType ExpandString | Out-Null
    }
    $got = (Get-ItemProperty -Path $Path -Name $Name).$Name
    if ($got -ne $Value) {
        throw "Registry value $Name was stored as '$got'."
    }
}

function Get-LanIPv4 {
    $found = New-Object System.Collections.Generic.List[string]
    try {
        $routes = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop | Sort-Object RouteMetric, InterfaceMetric)
        foreach ($route in $routes) {
            $addrs = @(Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
            foreach ($addr in $addrs) {
                $ip = $addr.IPAddress
                if ($ip -like "127.*" -or $ip -like "169.254.*") {
                    continue
                }
                if (-not $found.Contains($ip)) {
                    $found.Add($ip)
                }
            }
        }
    }
    catch {
        # NetTCPIP is not available. Fall through to DNS.
    }
    if ($found.Count -eq 0) {
        try {
            $hostIps = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName())
            foreach ($addr in $hostIps) {
                if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
                    continue
                }
                $ip = $addr.IPAddressToString
                if ($ip -like "127.*" -or $ip -like "169.254.*") {
                    continue
                }
                if (-not $found.Contains($ip)) {
                    $found.Add($ip)
                }
            }
        }
        catch {
        }
    }
    foreach ($ip in $found) {
        $ip
    }
}

function Show-LogTail {
    param([string]$Path)
    Write-Host ""
    Write-Host "---- $Path"
    if (Test-Path -LiteralPath $Path) {
        Get-Content -LiteralPath $Path -Tail 30 -ErrorAction SilentlyContinue
    }
    else {
        Write-Host "(not created yet)"
    }
}

if ($env:OS -ne "Windows_NT") {
    Fail "Run this on the Windows Blue Iris PC, from PowerShell, not from WSL."
}
if (-not [Environment]::Is64BitOperatingSystem) {
    Fail "This installer is for 64-bit Windows."
}
if (-not (Test-Administrator)) {
    Fail @"
This script must be run as Administrator.
Right-click PowerShell, choose Run as administrator, cd to the camera folder, then:

  powershell -ExecutionPolicy Bypass -File .\windows\install.ps1
"@
}
if (-not $script:WinDir) {
    Fail "Could not find the script folder. Run it with -File .\windows\install.ps1."
}
foreach ($name in @("pw_bridge.py", "mediamtx.yml")) {
    $path = Join-Path $script:Root $name
    if (-not (Test-Path -LiteralPath $path)) {
        Fail "Missing $path`nRun the installer from the camera folder that contains pw_bridge.py and windows\install.ps1."
    }
}
if (-not (Test-Path -LiteralPath $script:Runner)) {
    Fail "Missing $($script:Runner)"
}

Write-Host "Looking for Python 3..."
$python = Find-PythonExe
if (-not $python) {
    Fail @"
Python 3 was not found.
Install Python 3 from https://www.python.org/downloads/windows/
Check "Add python.exe to PATH". Install for all users if the installer offers it.
Then run this script again.
"@
}
Write-Host "  $python"
if ($python -match '\\AppData\\') {
    Write-Host "Python is installed for this user only."
    Write-Host "If the service stops at once, reinstall Python for all users and run this script again."
}

New-Item -ItemType Directory -Force -Path $script:Bin | Out-Null
New-Item -ItemType Directory -Force -Path $script:Logs | Out-Null

$mtxExe = Join-Path $script:Bin "mediamtx.exe"
$ffExe = Join-Path $script:Bin "ffmpeg.exe"
$haveAll = (Test-Path -LiteralPath $mtxExe) -and (Test-Path -LiteralPath $ffExe) -and (Test-Path -LiteralPath $script:Nssm)
if ($Redownload -or -not $haveAll) {
    try {
        Receive-Tools
    }
    catch {
        Show-ManualDownloads
        throw
    }
}
else {
    Write-Host "Using mediamtx.exe, ffmpeg.exe, and nssm.exe already in windows\bin."
    Write-Host "Run again with -Redownload to replace them."
}

Update-IpcAccount -ResetAll:$ResetAccount.IsPresent -ResetEmailField:$ResetEmail.IsPresent -ResetDeviceField:$ResetDevice.IsPresent -ResetPasswordField:$ResetPassword.IsPresent
Write-Host "The account file is limited to SYSTEM and Administrators."

Write-Host "Checking service_runner.py..."
$pyc = Join-Path $env:TEMP "ipc360-service_runner.pyc"
& $python -c "import py_compile,sys; py_compile.compile(sys.argv[1], cfile=sys.argv[2], doraise=True)" $script:Runner $pyc
if ($LASTEXITCODE -ne 0) {
    Fail "Python could not compile windows\service_runner.py."
}
Remove-Item -LiteralPath $pyc -Force -ErrorAction SilentlyContinue

Remove-BridgeService

Write-Host "Registering service $script:ServiceName..."
Invoke-Nssm -Words @("install", $script:ServiceName, $python) | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppDirectory", $script:Root) | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "DisplayName", "IPC360 RTSP Bridge") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "Description", "Republishes the IPC360 center, right, and left lenses as RTSP on port 8554 (lens0, lens1, lens2). ONVIF PTZ is profile lens0 only.") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "Start", "SERVICE_DELAYED_AUTO_START") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStdout", (Join-Path $script:Logs "service-stdout.log")) | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStderr", (Join-Path $script:Logs "service-stderr.log")) | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStdoutCreationDisposition", "4") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStderrCreationDisposition", "4") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppRotateFiles", "1") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppRotateOnline", "1") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppRotateBytes", "10485760") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppRotateSeconds", "86400") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppTimestampLog", "1") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppExit", "Default", "Restart") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppExit", "0", "Exit") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppExit", "2", "Exit") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppRestartDelay", "3000") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppThrottle", "10000") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStopMethodSkip", "0") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStopMethodConsole", "5000") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStopMethodWindow", "2000") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppStopMethodThreads", "5000") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppKillProcessTree", "1") | Out-Null
Invoke-Nssm -Words @("set", $script:ServiceName, "AppEnvironmentExtra", "PYTHONDONTWRITEBYTECODE=1") | Out-Null

# NSSM quotes Application itself. AppParameters is appended raw, so the
# quotes have to be part of the stored value when the script path has spaces.
$regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($script:ServiceName)\Parameters"
$storedArgs = '"' + ($script:Runner -replace '%', '%%') + '"'
Set-RegExpand -Path $regPath -Name "AppParameters" -Value $storedArgs
$storedDir = (Get-ItemProperty -Path $regPath -Name "AppDirectory").AppDirectory
$storedApp = (Get-ItemProperty -Path $regPath -Name "Application").Application
if ($storedDir.TrimEnd('\') -ine $script:Root.TrimEnd('\')) {
    throw "AppDirectory was stored as '$storedDir'."
}
if ($storedApp.TrimEnd('\') -ine $python.TrimEnd('\')) {
    throw "Application was stored as '$storedApp'."
}

& $script:Sc config $script:ServiceName "start=" "delayed-auto" | Out-Host
& $script:Sc config $script:ServiceName "depend=" "Tcpip" | Out-Host
& $script:Sc failure $script:ServiceName "reset=" "86400" "actions=" "restart/5000/restart/5000/restart/5000" | Out-Host
& $script:Sc failureflag $script:ServiceName 1 | Out-Host

Write-Host "Opening inbound TCP 8554..."
& $script:Netsh advfirewall firewall delete rule "name=$($script:FirewallRule)" | Out-Null
& $script:Netsh advfirewall firewall add rule "name=$($script:FirewallRule)" dir=in action=allow protocol=TCP localport=8554 profile=any | Out-Host
if ($LASTEXITCODE -ne 0) {
    Write-Host "Could not add the firewall rule. Run this in an Administrator prompt:"
    Write-Host "  $($script:FirewallCommand)"
}
else {
    Write-Host "Firewall rule added. Command:"
    Write-Host "  $($script:FirewallCommand)"
}

Write-Host "Opening inbound TCP 8000..."
& $script:Netsh advfirewall firewall delete rule "name=$($script:OnvifFirewallRule)" | Out-Null
& $script:Netsh advfirewall firewall add rule "name=$($script:OnvifFirewallRule)" dir=in action=allow protocol=TCP localport=8000 profile=any | Out-Host
if ($LASTEXITCODE -ne 0) {
    Write-Host "Could not add the firewall rule. Run this in an Administrator prompt:"
    Write-Host "  $($script:OnvifFirewallCommand)"
}
else {
    Write-Host "Firewall rule added. Command:"
    Write-Host "  $($script:OnvifFirewallCommand)"
}

Write-Host "Starting $script:ServiceName..."
try {
    Start-Service -Name $script:ServiceName
}
catch {
    Write-Host "The service did not start."
    Show-LogTail (Join-Path $script:Logs "service-stderr.log")
    Show-LogTail (Join-Path $script:Logs "supervisor.log")
    exit 1
}
Start-Sleep -Seconds 4
$svc = Get-Service -Name $script:ServiceName
if ($svc.Status -ne "Running") {
    Write-Host "The service is $($svc.Status)."
    Show-LogTail (Join-Path $script:Logs "service-stderr.log")
    Show-LogTail (Join-Path $script:Logs "supervisor.log")
    Show-LogTail (Join-Path $script:Logs "mediamtx.log")
    exit 1
}

$ips = @(Get-LanIPv4 | Where-Object { $_ })
Write-Host ""
Write-Host "IPC360Bridge is running."
Write-Host ""
Write-Host "Blue Iris: add three cameras."
Write-Host "  Make / model:  Generic / RTSP H.264"
Write-Host "  Transport:     TCP"
Write-Host "  Stream:        Main stream only"
Write-Host "  Username:      (leave blank)"
Write-Host "  Password:      (leave blank)"
Write-Host ""
Write-Host "PTZ is only the center camera (the one that tracks). Right and left are fixed."
Write-Host "  PTZ host 127.0.0.1  port 8000  profile lens0"
if ($ips.Count -eq 0) {
    Write-Host ""
    Write-Host "Center (tracking):  rtsp://127.0.0.1:8554/lens0"
    Write-Host "Right:              rtsp://127.0.0.1:8554/lens1"
    Write-Host "Left:               rtsp://127.0.0.1:8554/lens2"
    Write-Host ""
    Write-Host "No LAN IPv4 address was found. On this PC, use 127.0.0.1."
    Write-Host "From another PC, use this machine's LAN address in those URLs."
}
else {
    $ip = $ips[0]
    Write-Host ""
    Write-Host "Center (tracking):  rtsp://${ip}:8554/lens0"
    Write-Host "Right:              rtsp://${ip}:8554/lens1"
    Write-Host "Left:               rtsp://${ip}:8554/lens2"
    if ($ips.Count -gt 1) {
        Write-Host ""
        Write-Host "Other addresses on this PC:"
        foreach ($ip in $ips) {
            Write-Host "  rtsp://${ip}:8554/lens0"
            Write-Host "  rtsp://${ip}:8554/lens1"
            Write-Host "  rtsp://${ip}:8554/lens2"
        }
    }
    Write-Host ""
    Write-Host "On this same PC these are the same streams:"
    Write-Host "  rtsp://127.0.0.1:8554/lens0"
    Write-Host "  rtsp://127.0.0.1:8554/lens1"
    Write-Host "  rtsp://127.0.0.1:8554/lens2"
}
Write-Host ""
Write-Host "lens0 is the center camera (the tracking lens). lens1 is the right camera. lens2 is the left camera."
Write-Host "The first picture can take several seconds. A healthy log says"
Write-Host "video packets arriving in:"
Write-Host "  $(Join-Path $script:Logs 'bridge.log')"
Write-Host ""
Write-Host "Logs: $($script:Logs)"
Write-Host "  supervisor.log   starts, restarts, stops"
Write-Host "  bridge.log       IPC360 login and video"
Write-Host "  ffmpeg.log       publish into MediaMTX"
Write-Host "  mediamtx.log     RTSP server"
Write-Host ""
Write-Host "Account file: $($script:AccountFile)"
Write-Host "Replace it with:"
Write-Host "  powershell -ExecutionPolicy Bypass -File .\windows\install.ps1 -ResetAccount"
Write-Host "To change one field, use -ResetEmail, -ResetDevice, or -ResetPassword."
Write-Host ""
Write-Host "Uninstall:"
Write-Host "  powershell -ExecutionPolicy Bypass -File .\windows\uninstall.ps1"
exit 0
