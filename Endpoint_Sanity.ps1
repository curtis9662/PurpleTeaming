### Administrator Privileges & System Changes - This script modifies Windows Registry keys, power plans, and network stacks. Run it as an Administrator, and expect a slower-than-normal restart while Windows clears the pagefile.
#Requires -RunAsAdministrator

$ErrorActionPreference = "SilentlyContinue"
$ReportPath = "$env:USERPROFILE\Desktop\BSOD_Analysis_Report.txt"

Write-Host "=== Starting Windows 10 Diagnostics & Optimization ===" -ForegroundColor Cyan

# ---------------------------------------------------------
# 1. Analyze DRIVER_POWER_STATE_FAILURE (BugCheck 0x9F)
# ---------------------------------------------------------
Write-Host "[1/4] Analyzing BSOD logs and problem drivers..." -ForegroundColor Yellow

$Report = @()
$Report += "=== DRIVER_POWER_STATE_FAILURE Analysis Report ($(Get-Date)) ==="

# Check recent BugCheck (1001) and Kernel-Power (41) events
$Report += "`n--- Recent Crash Events (Event ID 1001 & 41) ---"
$CrashEvents = Get-WinEvent -FilterHashtable @{LogName='System'; Id=1001,41} -MaxEvents 10
if ($CrashEvents) {
    $Report += $CrashEvents | Format-Table TimeCreated, Id, Message -Wrap | Out-String
} else {
    $Report += "No recent BugCheck or Kernel-Power events found."
}

# Check for Minidump files
$Report += "`n--- Minidump Files (C:\Windows\Minidump) ---"
$Dumps = Get-ChildItem -Path "C:\Windows\Minidump\*.dmp" | Sort-Object LastWriteTime -Descending
if ($Dumps) {
    $Report += $Dumps | Format-Table Name, LastWriteTime, Length -AutoSize | Out-String
} else {
    $Report += "No minidump files found."
}

# List devices with driver errors
$Report += "`n--- Devices Reporting Errors ---"
$ErrorDevices = Get-PnpDevice | Where-Object { $_.Status -ne 'OK' }
if ($ErrorDevices) {
    $Report += $ErrorDevices | Format-Table Status, Class, FriendlyName, InstanceId -AutoSize | Out-String
} else {
    $Report += "All Plug and Play devices report OK."
}

# Save report to Desktop
$Report | Out-File -FilePath $ReportPath -Encoding UTF8
Write-Host "      Analysis saved to: $ReportPath" -ForegroundColor Green

# ---------------------------------------------------------
# 2. Clear pagefile.sys on Next Shutdown
# ---------------------------------------------------------
Write-Host "[2/4] Configuring Windows to clear pagefile.sys on shutdown..." -ForegroundColor Yellow
# Windows locks pagefile.sys while running; this registry key wipes it on shutdown.
$MemRegPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management"
Set-ItemProperty -Path $MemRegPath -Name "ClearPageFileAtShutdown" -Value 1 -Type DWord
Write-Host "      ClearPageFileAtShutdown enabled (takes effect on reboot)." -ForegroundColor Green

# ---------------------------------------------------------
# 3. Optimize CPU Performance
# ---------------------------------------------------------
Write-Host "[3/4] Optimizing CPU power settings..." -ForegroundColor Yellow
# Activate High Performance power plan
powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c
# Ensure maximum processor state is 100% on AC power
powercfg /setacvalueindex SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 100
powercfg /setactive SCHEME_CURRENT
Write-Host "      High Performance power plan applied." -ForegroundColor Green

# ---------------------------------------------------------
# 4. Clear Network Bottlenecks
# ---------------------------------------------------------
Write-Host "[4/4] Clearing network bottlenecks and resetting stack..." -ForegroundColor Yellow
# Flush DNS cache
Clear-DnsClientCache

# Reset Winsock and TCP/IP stack
netsh winsock reset | Out-Null
netsh int ip reset | Out-Null

# Ensure TCP Auto-Tuning is set to normal
netsh int tcp set global autotuninglevel=normal | Out-Null

# Disable Windows multimedia network throttling
$NetRegPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
Set-ItemProperty -Path $NetRegPath -Name "NetworkThrottlingIndex" -Value 0xffffffff -Type DWord

Write-Host "      Network stack reset and throttling disabled." -ForegroundColor Green

Write-Host "`n=== Complete! Please restart your computer to apply all changes. ===" -ForegroundColor Cyan