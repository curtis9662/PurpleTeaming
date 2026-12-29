# Windows 10 Diagnostics & Endpoint Optimization

A lightweight PowerShell script (NameyourownFile.ps1`) designed to automate `DRIVER_POWER_STATE_FAILURE` (BugCheck `0x9F`) triage, clear system pagefiles, optimize CPU power states, and resolve network bottlenecks on Windows 10 endpoints. See 👁 https://github.com/curtis9662/PurpleTeaming/blob/main/Endpoint_Sanity.ps1

## What the Script Does

| Module | Action | Details |
| :--- | :--- | :--- |
| **1. BSOD Triage** | Analyzes crash causes | Extracts the last 10 System Event Logs (IDs `1001` & `41`), inventories `C:\Windows\Minidump`, and flags Plug and Play devices with errors into `Desktop\BSOD_Analysis_Report.txt`. |
| **2. Pagefile Cleanup** | Wipes `pagefile.sys` | Sets `ClearPageFileAtShutdown` to `1` in the registry so Windows securely clears the pagefile on the next reboot. |
| **3. CPU Optimization** | Maximizes processor output | Activates the **High Performance** power plan and locks the maximum processor state to `100%` on AC power. |
| **4. Network Reset** | Clears bottlenecks | Flushes DNS, resets Winsock and TCP/IP stacks, sets TCP Auto-Tuning to `normal`, and disables Windows multimedia network throttling (`NetworkThrottlingIndex`). |

## Advantages for Endpoint Maintenance

* **Faster Root-Cause Triage:** Consolidates crash logs, dump file inventory, and failing hardware IDs into a single text report, eliminating manual Event Viewer and Device Manager checks.
* **Native & Zero-Bloat:** Relies exclusively on built-in Windows utilities (`powercfg`, `netsh`, `Get-WinEvent`, `Get-PnpDevice`)—no third-party software or external dependencies required.
* **Improved Stability & Hygiene:** Clearing `pagefile.sys` removes stale virtual memory data and residual sensitive information from disk during maintenance cycles.
* **Repeatable & RMM-Ready:** Standardizes common tier-1 troubleshooting steps into a single execution, making it easy to run locally or adapt for remote deployment via Intune, SCCM, or RMM tools.

## Requirements

* Windows 10
* PowerShell 5.1+
* Local Administrator privileges

## Usage

1. Download `Win10_Fix_And_Optimize.ps1` to the target machine.
2. Open **Windows PowerShell** as Administrator.
3. Temporarily allow script execution for the current session:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass


  Example Output:
  
  <img width="786" height="224" alt="image" src="https://github.com/user-attachments/assets/326ca0ac-b004-4ab7-823a-cd51d89c2952" />
