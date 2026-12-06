#Requires -Version 5.1
<#
.SYNOPSIS
  Remove the IPC360Bridge Windows service.

.DESCRIPTION
  Run from an Administrator PowerShell:

    powershell -ExecutionPolicy Bypass -File .\windows\uninstall.ps1

  Stops and deletes the service and removes the inbound TCP 8554 and
  TCP 8000 firewall rules. Leaves windows\bin, windows\logs, and the account file
  (windows\ipc360.ini) in place. Leftover windows\ipc360-email.txt,
  windows\ipc360-device.txt, and windows\ipc360-password.txt files are
  also left in place.

  -Purge   also delete the binaries, logs, the account file, and any
           leftover account text files
#>
[CmdletBinding()]
param(
    [switch]$Purge
)

$ErrorActionPreference = "Stop"

$ServiceName = "IPC360Bridge"
$FirewallRule = "IPC360Bridge RTSP"
$OnvifFirewallRule = "IPC360Bridge ONVIF"
$WinDir = $PSScriptRoot
$Bin = Join-Path $WinDir "bin"
$Logs = Join-Path $WinDir "logs"
$AccountFile = Join-Path $WinDir "ipc360.ini"
$EmailFile = Join-Path $WinDir "ipc360-email.txt"
$DeviceFile = Join-Path $WinDir "ipc360-device.txt"
$PasswordFile = Join-Path $WinDir "ipc360-password.txt"
$Nssm = Join-Path $Bin "nssm.exe"
$Sc = Join-Path $env:SystemRoot "System32\sc.exe"
$Netsh = Join-Path $env:SystemRoot "System32\netsh.exe"

function Fail {
    param([string]$Message)
    Write-Host ""
    Write-Host $Message
    exit 1
}

if ($env:OS -ne "Windows_NT") {
    Fail "Run this on the Windows Blue Iris PC, from PowerShell, not from WSL."
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail @"
This script must be run as Administrator.
Right-click PowerShell, choose Run as administrator, cd to the camera folder, then:

  powershell -ExecutionPolicy Bypass -File .\windows\uninstall.ps1
"@
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    Write-Host "Stopping $ServiceName..."
    if ($svc.Status -ne "Stopped") {
        & $Sc stop $ServiceName | Out-Host
        $deadline = (Get-Date).AddSeconds(25)
        do {
            Start-Sleep -Seconds 1
            $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        } while ($svc -and $svc.Status -ne "Stopped" -and (Get-Date) -lt $deadline)
    }
    if (Test-Path -LiteralPath $Nssm) {
        & $Nssm remove $ServiceName confirm
        Start-Sleep -Seconds 1
    }
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        & $Sc delete $ServiceName | Out-Host
        Start-Sleep -Seconds 2
    }
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        Fail "Service $ServiceName is still registered. Reboot, then run this script again."
    }
    Write-Host "Removed service $ServiceName."
}
else {
    Write-Host "Service $ServiceName is not installed."
}

& $Netsh advfirewall firewall delete rule "name=$FirewallRule" | Out-Host
if ($LASTEXITCODE -eq 0) {
    Write-Host "Removed firewall rule `"$FirewallRule`"."
}
else {
    Write-Host "Firewall rule `"$FirewallRule`" was not present."
}

& $Netsh advfirewall firewall delete rule "name=$OnvifFirewallRule" | Out-Host
if ($LASTEXITCODE -eq 0) {
    Write-Host "Removed firewall rule `"$OnvifFirewallRule`"."
}
else {
    Write-Host "Firewall rule `"$OnvifFirewallRule`" was not present."
}

$kept = @($Bin, $Logs, $AccountFile, $EmailFile, $DeviceFile, $PasswordFile)
if ($Purge) {
    foreach ($path in $kept) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Recurse -Force
            Write-Host "Removed $path"
        }
    }
}
else {
    Write-Host "Left these in place:"
    foreach ($path in $kept) {
        if (Test-Path -LiteralPath $path) {
            Write-Host "  $path"
        }
    }
    Write-Host "Run again with -Purge to delete the binaries, logs, the account file, and any leftover account text files."
}

exit 0
