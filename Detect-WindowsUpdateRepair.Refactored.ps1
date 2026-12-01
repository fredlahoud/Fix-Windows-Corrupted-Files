<#
.SYNOPSIS
Reports the current guarded Windows component-store assessment result to Intune.

.DESCRIPTION
Reads the latest completed ScanHealth evidence for the current Windows build and
boot. Fresh clear evidence returns exit code 0; outstanding assessment, repair or
restart verification returns 1; an unknown/error condition returns 2.

This script does not run a long DISM operation inside the Intune script runner.
The matched remediation script dispatches a guarded SYSTEM worker. A missing
baseline means assessment is required, not that corruption has been confirmed.

Detection.log is replaced for each detection invocation. Active concurrent logs,
the separate remediation logs, persistent state and Windows CBS/DISM logs are
preserved. Existing runtime paths, JSON fields and exit codes are unchanged.

.PARAMETER Verbose
Enables standard PowerShell verbose diagnostics. Normal execution keeps the
original compact JSON output and process exit-code contract.

.EXAMPLE
.\Detect-WindowsUpdateRepair.Refactored.ps1

Run through an approved Intune Remediations package in SYSTEM context, using
64-bit PowerShell. Upload the matched refactored remediation script as well.

.EXAMPLE
Get-Help .\Detect-WindowsUpdateRepair.Refactored.ps1 -Full

Displays the prerequisites and output contract without running detection.

.NOTES
Script Name: Detect-WindowsUpdateRepair.Refactored.ps1
Author: Fouad Lahoud
Version: 1.0.0
Last Updated: 2026-12-01
Prerequisites: Supported x64 Windows workstation; Windows PowerShell 5.1 or later;
  supported Intune Remediations enrollment and licensing; available CIM, registry
  and Task Scheduler services; trusted, writable logging/runtime directories.
Required Permissions: Local SYSTEM. Tenant assignment requires an appropriately
  authorised Intune administrator; this script does not connect to Microsoft Graph.
Dependencies: Built-in CimCmdlets, ScheduledTasks and Microsoft.PowerShell modules;
  Windows APIs/.NET. No external module is automatically installed.
Compatibility: Use as a matched pair. Renamed private helper functions are not a
  supported external API. State/settings schemas remain 1; ScriptVersion remains 1.0.0.
  File hashes change after refactoring; re-sign where policy requires it.
Logging: C:\intune\logs\Detection.log. Operational log replacement is intentional.
Safety: No forced restart, image download, DISM repair or tenant policy change
  occurs in this detection entry point. WhatIf/Confirm were not added to this
  unattended Intune interface because doing so would change its execution contract.

This script is provided as sample code for reference and educational purposes only. It is provided as-is, without warranties or guarantees of any kind. The script is not an officially supported Microsoft product or solution. Users are responsible for reviewing, testing, validating, and approving the script before using it in their environments. Use of this script is at the user's own risk.

.INPUTS
None. This script does not accept pipeline input.

.OUTPUTS
System.String. A compact JSON record containing State, Reason and RepairAttempts.
Process exit codes: 0 = fresh clear result; 1 = work/verification pending;
2 = unknown, error, interrupted execution or detection contention.

.LINK
https://learn.microsoft.com/intune/device-management/tools/deploy-remediations
#>

#region PowerShell requirements
#requires -Version 5.1
#endregion

#region Parameters and input validation
[CmdletBinding()]
param()
#endregion

#region Initial configuration
$script:BsWuSettings = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('ew0KICAgICJTY2hlbWFWZXJzaW9uIjogIDEsDQogICAgIlNjcmlwdFZlcnNpb24iOiAgIjEuMC4wIiwNCiAgICAiQ2FtcGFpZ25JZCI6ICAiQmx1ZVNjb3BlLVdVLVBpbG90LXYxIiwNCiAgICAiTG9nRGlyZWN0b3J5IjogICJDOlxcaW50dW5lXFxsb2dzIiwNCiAgICAiTWFpbnRlbmFuY2VTdGFydCI6ICAiMjI6MDAiLA0KICAgICJNYWludGVuYW5jZUVuZCI6ICAiMDU6MDAiLA0KICAgICJNaW5pbXVtTGF1bmNoTWludXRlc1JlbWFpbmluZyI6ICAxODAsDQogICAgIlNjaGVkdWxpbmdKaXR0ZXJNaW51dGVzIjogIDE1LA0KICAgICJBc3Nlc3NtZW50TWF4QWdlSG91cnMiOiAgMjQsDQogICAgIlJlcXVlc3RMaWZldGltZUhvdXJzIjogIDM2LA0KICAgICJNYXhpbXVtUmVwYWlyQXR0ZW1wdHMiOiAgMywNCiAgICAiTWluaW11bUhvdXJzQmV0d2VlblJlcGFpcnMiOiAgMjQsDQogICAgIk1pbmltdW1GcmVlRGlza0dCIjogIDE1LA0KICAgICJNaW5pbXVtQXZhaWxhYmxlTWVtb3J5TUIiOiAgMjA0OCwNCiAgICAiTWluaW11bUJhdHRlcnlQZXJjZW50IjogIDUwLA0KICAgICJNYXhpbXVtQWRtaXNzaW9uQ3B1UGVyY2VudCI6ICAyMCwNCiAgICAiTWF4aW11bUFkbWlzc2lvbkRpc2tQZXJjZW50IjogIDIwLA0KICAgICJSZWFkaW5lc3NTYW1wbGVzIjogIDEwLA0KICAgICJSZWFkaW5lc3NTYW1wbGVTZWNvbmRzIjogIDMwLA0KICAgICJTb2Z0T3BlcmF0aW9uTWludXRlcyI6ICAxNTANCn0=')) | ConvertFrom-Json
#endregion

#region Prerequisite validation
# Execution/context checks remain inside the entry point's protected error handling.
# This preserves the established logging and exit-code behaviour for failures.
#endregion
#region Reusable functions
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-BsWuJson {
    param([Parameter(Mandatory)][string]$Path)
    $jsonContent = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
        return $jsonContent | ConvertFrom-Json -DateKind String
    }
    $jsonContent | ConvertFrom-Json
}

function Assert-BsWuConfiguration {
    param($Settings)
    foreach ($name in @('SchemaVersion', 'ScriptVersion', 'CampaignId', 'LogDirectory',
            'MaintenanceStart', 'MaintenanceEnd', 'MinimumLaunchMinutesRemaining', 'SchedulingJitterMinutes',
            'AssessmentMaxAgeHours', 'RequestLifetimeHours', 'MaximumRepairAttempts',
            'MinimumHoursBetweenRepairs', 'MinimumFreeDiskGB', 'MinimumAvailableMemoryMB',
            'MinimumBatteryPercent', 'MaximumAdmissionCpuPercent', 'MaximumAdmissionDiskPercent',
            'ReadinessSamples', 'ReadinessSampleSeconds', 'SoftOperationMinutes')) {
        if ($null -eq $Settings.PSObject.Properties[$name]) {
            throw "Missing setting: $name"
        }
    }
    if ($Settings.SchemaVersion -ne 1 -or $Settings.ScriptVersion -ne '1.0.0') {
        throw 'Unsupported settings version.'
    }
    if ($Settings.CampaignId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$') {
        throw 'Invalid campaign ID.'
    }
    if ($Settings.LogDirectory -ne 'C:\intune\logs') {
        throw 'This release uses the requested C:\intune\logs location.'
    }
    foreach ($name in 'MaintenanceStart', 'MaintenanceEnd') {
        if ($Settings.$name -notmatch '^(?:[01]\d|2[0-3]):[0-5]\d$') {
            throw "Invalid $name."
        }
    }
    if ($Settings.MaintenanceStart -eq $Settings.MaintenanceEnd) {
        throw 'An all-day repair window is not allowed.'
    }
    if ($Settings.MinimumLaunchMinutesRemaining -lt 180 -or $Settings.SchedulingJitterMinutes -lt 0 -or
        $Settings.SchedulingJitterMinutes -gt 30) {
        throw 'Use at least three hours of launch reserve and at most 30 minutes jitter.'
    }
    $windowStartTime = [timespan]::ParseExact($Settings.MaintenanceStart, 'hh\:mm', [cultureinfo]::InvariantCulture)
    $windowEndTime = [timespan]::ParseExact($Settings.MaintenanceEnd, 'hh\:mm', [cultureinfo]::InvariantCulture)
    $windowMinutes = ($windowEndTime - $windowStartTime).TotalMinutes
    if ($windowMinutes -lt 0) {
        $windowMinutes += 1440
    }
    if ($windowMinutes -le $Settings.MinimumLaunchMinutesRemaining + $Settings.SchedulingJitterMinutes + 2) {
        throw 'Maintenance window is too short for the configured reserve, scheduling jitter and dispatch delay.'
    }
    if ($Settings.MaximumRepairAttempts -lt 1 -or $Settings.MaximumRepairAttempts -gt 3 -or
        $Settings.MinimumHoursBetweenRepairs -lt 24) {
        throw 'Invalid repair attempt limits.'
    }
    if ($Settings.AssessmentMaxAgeHours -lt 1 -or $Settings.AssessmentMaxAgeHours -gt 168 -or
        $Settings.RequestLifetimeHours -lt 24 -or $Settings.RequestLifetimeHours -gt 48) {
        throw 'Invalid freshness/request duration.'
    }
    if ($Settings.ReadinessSamples -lt 2 -or $Settings.ReadinessSampleSeconds -lt 1 -or
        $Settings.ReadinessSamples * $Settings.ReadinessSampleSeconds -lt 300) {
        throw 'Readiness must be measured for at least five minutes.'
    }
    if ($Settings.MaximumAdmissionCpuPercent -lt 1 -or $Settings.MaximumAdmissionCpuPercent -gt 20 -or
        $Settings.MaximumAdmissionDiskPercent -lt 1 -or $Settings.MaximumAdmissionDiskPercent -gt 20 -or
        $Settings.MinimumAvailableMemoryMB -lt 2048 -or $Settings.MinimumFreeDiskGB -lt 15 -or
        $Settings.MinimumBatteryPercent -lt 50 -or $Settings.MinimumBatteryPercent -gt 100 -or
        $Settings.SoftOperationMinutes -lt 120) {
        throw 'Device protection thresholds are outside the pilot limits.'
    }
}

function Get-BsWuPathSet {
    param($Settings)
    $root = Join-Path $env:ProgramData 'BlueScope\IntuneWindowsUpdateRepair'
    [pscustomobject]@{
        Root = $root
        Logs = $Settings.LogDirectory
        State = Join-Path $root 'State.json'
        Request = Join-Path $root 'Request.json'
        Worker = Join-Path $root 'Invoke-WindowsUpdateRepair.ps1'
        OperationLock = Join-Path $root 'Operation.lock'
        Pause = Join-Path $root 'Pause.flag'
        TaskName = 'BlueScope-WindowsUpdate-StoreRepair'
    }
}

function Assert-BsWuExecutionContext {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') {
        throw 'Run this Intune package in SYSTEM context, not with logged-on user credentials.'
    }
    if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
        throw 'This initial pilot supports native x64 Windows PowerShell on x64 Windows.'
    }
}

function Assert-BsWuTrustedPath {
    param([Parameter(Mandatory)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse-point paths are not allowed: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
        throw "An administrator must secure the existing path before use: $Path"
    }
    $writeMask = [Security.AccessControl.FileSystemRights]::Write -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
    [Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and
            ($rule.FileSystemRights -band $writeMask) -ne 0 -and
            $rule.IdentityReference.Value -notin $trusted) {
            throw "An untrusted principal can write to $Path; refusing privileged log/code writes."
        }
    }
}

function Initialize-BsWuDirectory {
    param([Parameter(Mandatory)][string]$Path)
    $parentDirectory = Split-Path -Parent $Path
    if ($parentDirectory -notin @($env:ProgramData, 'C:\') -and $parentDirectory -ne '') {
        Initialize-BsWuDirectory $parentDirectory
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        [void](New-Item -ItemType Directory -Path $Path)
        $directoryAcl = [Security.AccessControl.DirectorySecurity]::new()
        $directoryAcl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $identity = [Security.Principal.SecurityIdentifier]::new($sid)
            $accessRule = [Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl',
                'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $directoryAcl.AddAccessRule($accessRule)
        }
        $directoryAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $Path -AclObject $directoryAcl
    }
    Assert-BsWuTrustedPath $Path
}

function Initialize-BsWuPathSet {
    param($Paths)
    Initialize-BsWuDirectory $Paths.Root
    Initialize-BsWuDirectory 'C:\intune'
    Initialize-BsWuDirectory $Paths.Logs
}

function Open-BsWuLock {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) {
        Assert-BsWuTrustedPath $Path
    }
    try {
        [IO.File]::Open($Path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }
    catch [IO.IOException] {
        if (($_.Exception.HResult -band 0xffff) -in @(32, 33)) {
            return $null
        }
        throw
    }
}

function Test-BsWuOperationBusy {
    param([string]$Path)
    $lock = Open-BsWuLock $Path
    if ($null -eq $lock) {
        return $true
    }
    $lock.Dispose()
    $false
}

function Reset-BsWuLog {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Operational log replacement is mandatory noninteractive bookkeeping inside a guarded Intune invocation; introducing confirmation would change the established log/exit contract.')]
    [CmdletBinding()]

    param([string]$Directory, [ValidateSet('Detection', 'Request', 'Worker')][string]$Phase)
    $logFileNames = switch ($Phase) {
        'Detection' {
            @('Detection.log')
        }
        'Request' {
            @('Remediation-Request.log')
        }
        'Worker' {
            @('Remediation.log', 'Remediation-DISM.log', 'Remediation-DISM.log.bak',
                'Remediation-PreScan.stdout.log', 'Remediation-PreScan.stderr.log',
                'Remediation-RestoreHealth.stdout.log', 'Remediation-RestoreHealth.stderr.log',
                'Remediation-PostScan.stdout.log', 'Remediation-PostScan.stderr.log')
        }
    }
    foreach ($logFileName in $logFileNames) {
        $logFilePath = Join-Path $Directory $logFileName
        if (Test-Path -LiteralPath $logFilePath) {
            Assert-BsWuTrustedPath $logFilePath
        }
        [IO.File]::WriteAllText($logFilePath, '', [Text.UTF8Encoding]::new($false))
    }
}

function Write-BsWuLog {
    param([string]$Path, [string]$Message, [ValidateSet('INFO', 'WARNING', 'WARN', 'ERROR')][string]$Level = 'INFO')
    $logEntry = '{0} [{1}] {2}{3}' -f [datetimeoffset]::UtcNow.ToString('o'), $Level, $Message, [Environment]::NewLine
    [IO.File]::AppendAllText($Path, $logEntry, [Text.UTF8Encoding]::new($false))
}

function Save-BsWuJson {
    param([string]$Path, $Value)
    if (Test-Path -LiteralPath $Path) {
        Assert-BsWuTrustedPath $Path
    }
    $temporaryPath = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    [IO.File]::WriteAllText($temporaryPath, ($Value | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
    if (Test-Path -LiteralPath $Path) {
        [IO.File]::Replace($temporaryPath, $Path, $null)
    }
    else {
        [IO.File]::Move($temporaryPath, $Path)
    }
}

function New-BsWuState {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns an in-memory object only; this function does not modify an external resource.')]
    [CmdletBinding()]

    param([string]$CampaignId)
    [pscustomobject]@{
        SchemaVersion = 1
        CampaignId = $CampaignId
        State = 'NotAssessed'
        Reason = ''
        UpdatedUtc = ''
        LastScanHealth = 'Unknown'
        LastScanUtc = ''
        LastScanBuild = ''
        LastScanBootUtc = ''
        LastScanExitCode = $null
        RepairAttempts = 0
        LastRepairStartedUtc = ''
        LastRepairBootUtc = ''
        LastRepairExitCode = $null
        AwaitingBootUtc = ''
        LastRequestId = ''
        LastWorkerStartedUtc = ''
        LastWorkerCompletedUtc = ''
    }
}

function Get-BsWuState {
    param([string]$Path, [string]$CampaignId)
    if (-not (Test-Path -LiteralPath $Path)) {
        return New-BsWuState $CampaignId
    }
    Assert-BsWuTrustedPath $Path
    $state = Read-BsWuJson $Path
    foreach ($property in (New-BsWuState $CampaignId).PSObject.Properties.Name) {
        if ($null -eq $state.PSObject.Properties[$property]) {
            throw "State property is missing: $property"
        }
    }
    if ($state.SchemaVersion -ne 1 -or $state.CampaignId -ne $CampaignId) {
        throw 'An earlier campaign state exists. Review it before explicitly retiring/resetting the campaign.'
    }
    if (($state.RepairAttempts -isnot [int] -and $state.RepairAttempts -isnot [long]) -or
        $state.RepairAttempts -lt 0 -or $state.RepairAttempts -gt 3) {
        throw 'The persistent repair attempt count is invalid.'
    }
    $state
}

function Set-BsWuState {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Persistent status is required bookkeeping within an already authorised noninteractive workflow; prompting would change Intune execution and output behaviour.')]
    [CmdletBinding()]

    param($State, [string]$Name, [string]$Reason, [datetimeoffset]$Now, [scriptblock]$Save)
    $State.State = $Name
    $State.Reason = $Reason
    $State.UpdatedUtc = $Now.ToUniversalTime().ToString('o')
    & $Save $State | Out-Null
    $State
}

function Get-BsWuDeviceContext {
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem
    $windowsVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $machineIdentity = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid
    if ($operatingSystem.ProductType -ne 1 -or $null -eq $operatingSystem.LastBootUpTime -or
        [string]::IsNullOrWhiteSpace($machineIdentity.MachineGuid)) {
        throw 'Workstation identity/boot information could not be established.'
    }
    [pscustomobject]@{
        Build = ('{0}.{1}' -f $operatingSystem.BuildNumber, $windowsVersion.UBR)
        BootUtc = $operatingSystem.LastBootUpTime.ToUniversalTime().ToString('o')
        MachineGuid = [string]$machineIdentity.MachineGuid
    }
}

function Get-BsWuDetectionDecision {
    param($Settings, $State, $Facts, [datetimeoffset]$Now, [bool]$WorkerBusy)
    if ($WorkerBusy) {
        return [pscustomobject]@{ExitCode = 1
            State = 'InProgress'
            Reason = 'A guarded servicing worker is active; not yet verified.'
        }
    }
    if ($State.State -eq 'Exception') {
        return [pscustomobject]@{ExitCode = 2
            State = 'Exception'
            Reason = $State.Reason
        }
    }
    if ($State.State -in @('Scanning', 'Repairing')) {
        return [pscustomobject]@{ExitCode = 2
            State = 'Unknown'
            Reason = 'Previous worker ended without a final result; investigate before retrying.'
        }
    }
    if ($State.State -in @('Healthy', 'Verified') -and $State.LastScanHealth -eq 'Healthy') {
        $assessmentAgeHours = ($Now.ToUniversalTime() - [datetimeoffset]::Parse($State.LastScanUtc)).TotalHours
        if ($assessmentAgeHours -lt -0.0834) {
            throw 'The recorded scan timestamp is in the future.'
        }
        if ($assessmentAgeHours -le $Settings.AssessmentMaxAgeHours -and $State.LastScanBuild -eq $Facts.Build -and
            $State.LastScanBootUtc -eq $Facts.BootUtc) {
            return [pscustomobject]@{ExitCode = 0
                State = $State.State
                Reason = 'A fresh completed ScanHealth reports no store corruption on this build and boot.'
            }
        }
    }
    if ($State.State -eq 'AwaitingRestart' -and $State.AwaitingBootUtc -eq $Facts.BootUtc) {
        return [pscustomobject]@{ExitCode = 1
            State = 'AwaitingRestart'
            Reason = 'An agreed restart is outstanding; no forced restart will be issued.'
        }
    }
    [pscustomobject]@{
        ExitCode = 1
        State = 'AssessmentOrRepairPending'
        Reason = 'A guarded full ScanHealth assessment/validation is required; corruption is not assumed.'
    }
}

function Test-BsWuWindow {
    param([datetime]$Now, [string]$Start, [string]$End, [int]$ReserveMinutes)
    $windowStartTime = [timespan]::ParseExact($Start, 'hh\:mm', [cultureinfo]::InvariantCulture)
    $windowEndTime = [timespan]::ParseExact($End, 'hh\:mm', [cultureinfo]::InvariantCulture)
    $currentTimeOfDay = $Now.TimeOfDay
    $isInsideWindow = if ($windowStartTime -lt $windowEndTime) {
        $currentTimeOfDay -ge $windowStartTime -and $currentTimeOfDay -lt $windowEndTime
    }
    else {
        $currentTimeOfDay -ge $windowStartTime -or $currentTimeOfDay -lt $windowEndTime
    }
    if (-not $isInsideWindow) {
        return $false
    }
    $windowEndDate = $Now.Date.Add($windowEndTime)
    if ($windowStartTime -gt $windowEndTime -and $currentTimeOfDay -ge $windowStartTime) {
        $windowEndDate = $windowEndDate.AddDays(1)
    }
    ($windowEndDate - $Now).TotalMinutes -ge $ReserveMinutes
}

function Get-BsWuNextLaunch {
    param($Settings, [datetime]$Now)
    $candidateLaunch = $Now.AddMinutes(2)
    if (-not (Test-BsWuWindow $candidateLaunch $Settings.MaintenanceStart $Settings.MaintenanceEnd `
            ($Settings.MinimumLaunchMinutesRemaining + $Settings.SchedulingJitterMinutes))) {
        $candidateLaunch = $Now.Date.Add([timespan]::ParseExact($Settings.MaintenanceStart, 'hh\:mm', [cultureinfo]::InvariantCulture))
        if ($candidateLaunch -le $Now) {
            $candidateLaunch = $candidateLaunch.AddDays(1)
        }
    }
    $jitterMinutes = if ($Settings.SchedulingJitterMinutes -gt 0) {
        Get-Random -Minimum 0 -Maximum ($Settings.SchedulingJitterMinutes + 1)
    }
    else {
        0
    }
    $scheduledLaunch = $candidateLaunch.AddMinutes($jitterMinutes)
    if (-not (Test-BsWuWindow $scheduledLaunch $Settings.MaintenanceStart $Settings.MaintenanceEnd $Settings.MinimumLaunchMinutesRemaining)) {
        throw 'The configured maintenance window is too short for the launch reserve.'
    }
    $scheduledLaunch
}

function Test-BsWuRequest {
    param($Request, $Settings, $Facts, [datetimeoffset]$Now, [string]$ExpectedRequestId)
    if ($Request.SchemaVersion -ne 1 -or $Request.CampaignId -ne $Settings.CampaignId -or
        $Request.RequestId -ne $ExpectedRequestId -or $Request.MachineGuid -ne $Facts.MachineGuid) {
        return 'Request identity, campaign or target does not match.'
    }
    $createdUtc = [datetimeoffset]::Parse($Request.CreatedUtc)
    $expiresUtc = [datetimeoffset]::Parse($Request.ExpiresUtc)
    if ($createdUtc -gt $Now.AddMinutes(5) -or $expiresUtc -le $createdUtc -or
        ($expiresUtc - $createdUtc).TotalHours -gt $Settings.RequestLifetimeHours + 0.01) {
        return 'Invalid request timestamps.'
    }
    if ($Now -ge $expiresUtc) {
        return 'Request authorisation expired.'
    }
    ''
}

function Get-BsWuHealthVerdict {
    param([int]$ExitCode, [string]$Output)
    if ($ExitCode -ne 0) {
        return 'Failed'
    }
    if ($Output -match 'No component store corruption detected\.') {
        return 'Healthy'
    }
    if ($Output -match 'The component store is repairable\.') {
        return 'Repairable'
    }
    if ($Output -match 'component store (?:cannot be repaired|is non-repairable)') {
        return 'NonRepairable'
    }
    'Unknown'
}

function Get-BsWuDismArgument {
    param([ValidateSet('PreScan', 'RestoreHealth', 'PostScan')][string]$Operation, [string]$LogDirectory)
    $dismVerb = if ($Operation -eq 'RestoreHealth') {
        'RestoreHealth'
    }
    else {
        'ScanHealth'
    }
    '/Online /Cleanup-Image /{0} /English /NoRestart /LogLevel:3 /LogPath:"{1}"' -f $dismVerb, (Join-Path $LogDirectory 'Remediation-DISM.log')
}

function ConvertFrom-BsWuNativeOutput {
    param([byte[]]$Bytes)
    if ($Bytes.Length -eq 0) {
        return ''
    }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254) {
        return [Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2)
    }
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191) {
        return [Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3)
    }
    $sampleLength = [math]::Min($Bytes.Length, 400)
    $oddPositionZeroCount = 0
    for ($byteIndex = 1; $byteIndex -lt $sampleLength; $byteIndex += 2) {
        if ($Bytes[$byteIndex] -eq 0) {
            $oddPositionZeroCount++
        }
    }
    if ($oddPositionZeroCount -gt $sampleLength / 8) {
        return [Text.Encoding]::Unicode.GetString($Bytes)
    }
    [Text.Encoding]::Default.GetString($Bytes)
}

function Get-BsWuSessionAndPower {
    if (-not ('BlueScopeWuGuard' -as [type])) {
        Add-Type @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class BlueScopeWuGuard {
    [StructLayout(LayoutKind.Sequential)] private struct Session { public int Id; public IntPtr Name; public int State; }
    [StructLayout(LayoutKind.Sequential)] public struct Power { public byte AC, Flags, Percent, Saver; public uint Life, FullLife; }
    [DllImport("wtsapi32.dll", EntryPoint="WTSEnumerateSessionsW", SetLastError=true)]
    private static extern bool Enumerate(IntPtr server, int reserved, int version, out IntPtr buffer, out int count);
    [DllImport("wtsapi32.dll", EntryPoint="WTSQuerySessionInformationW", SetLastError=true)]
    private static extern bool Query(IntPtr server, int id, int info, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr buffer);
    [DllImport("kernel32.dll", SetLastError=true)] private static extern bool GetSystemPowerStatus(out Power status);
    public static bool SignedOut() {
        IntPtr buffer; int count;
        if (!Enumerate(IntPtr.Zero,0,1,out buffer,out count)) throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            int size=Marshal.SizeOf(typeof(Session));
            for(int i=0;i<count;i++) {
                Session session=(Session)Marshal.PtrToStructure(IntPtr.Add(buffer,i*size),typeof(Session));
                if(session.Id==0) continue;
                IntPtr user; int bytes;
                if(!Query(IntPtr.Zero,session.Id,5,out user,out bytes)) throw new Win32Exception(Marshal.GetLastWin32Error());
                try { if(!String.IsNullOrEmpty(Marshal.PtrToStringUni(user))) return false; }
                finally { WTSFreeMemory(user); }
            }
            return true;
        } finally { WTSFreeMemory(buffer); }
    }
    public static Power ReadPower() {
        Power power;
        if(!GetSystemPowerStatus(out power)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if(power.AC==255 || (power.Percent==255 && (power.Flags&128)==0)) throw new InvalidOperationException("Power status is unknown.");
        return power;
    }
}
'@
    }
    $power = [BlueScopeWuGuard]::ReadPower()
    [pscustomobject]@{
        SignedOut = [BlueScopeWuGuard]::SignedOut()
        OnAC = ($power.AC -eq 1)
        BatterySaver = ($power.Saver -eq 1)
        BatteryPercent = if (($power.Flags -band 128) -ne 0) {
            100
        }
        else {
            [int]$power.Percent
        }
    }
}

function Get-BsWuSnapshot {
    $session = Get-BsWuSessionAndPower
    $operatingSystem = Get-CimInstance Win32_OperatingSystem
    $cpuCounter = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
    $diskCounter = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
    $systemDisk = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $env:SystemDrive)
    if ($null -eq $cpuCounter -or $null -eq $diskCounter -or $null -eq $systemDisk) {
        throw 'Required resource counters are unavailable.'
    }
    $conflicts = @(Get-Process | Where-Object { $_.ProcessName -in @('dism', 'sfc', 'msiexec', 'setup', 'setuphost') })
    $isRestartPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    [pscustomobject]@{
        SignedOut = $session.SignedOut
        OnAC = $session.OnAC
        BatterySaver = $session.BatterySaver
        BatteryPercent = $session.BatteryPercent
        Cpu = [double]$cpuCounter.PercentProcessorTime
        Disk = [math]::Min(100, [double]$diskCounter.PercentDiskTime)
        MemoryMB = [math]::Floor([double]$operatingSystem.FreePhysicalMemory / 1024)
        FreeBytes = [long]$systemDisk.FreeSpace
        ConflictingProcess = ($conflicts.Count -gt 0)
        PendingRestart = $isRestartPending
    }
}

function Get-BsWuSnapshotReason {
    param($Settings, $Snapshot)
    if (-not $Snapshot.SignedOut) {
        return 'A user is signed in; a locked session is not signed out.'
    }
    if (-not $Snapshot.OnAC -or $Snapshot.BatterySaver -or $Snapshot.BatteryPercent -lt $Settings.MinimumBatteryPercent) {
        return 'Power prerequisites are not met.'
    }
    if ($Snapshot.ConflictingProcess) {
        return 'A competing servicing or installation process is active.'
    }
    if ($Snapshot.PendingRestart) {
        return 'PendingRestart'
    }
    if ($Snapshot.MemoryMB -lt $Settings.MinimumAvailableMemoryMB -or
        $Snapshot.FreeBytes -lt $Settings.MinimumFreeDiskGB * 1e9) {
        return 'Available memory or free disk space is below the admission limit.'
    }
    if ($Snapshot.Cpu -gt $Settings.MaximumAdmissionCpuPercent -or $Snapshot.Disk -gt $Settings.MaximumAdmissionDiskPercent) {
        return 'CPU or disk activity is above the admission limit.'
    }
    ''
}

function Get-BsWuReadiness {
    param($Settings, $Paths)
    if (-not (Test-BsWuWindow (Get-Date) $Settings.MaintenanceStart $Settings.MaintenanceEnd $Settings.MinimumLaunchMinutesRemaining)) {
        return [pscustomobject]@{Ready = $false
            Reason = 'Outside the approved launch window or reserve.'
        }
    }
    $tiWorkerCpuSamples = @{}
    for ($sampleIndex = 0; $sampleIndex -lt $Settings.ReadinessSamples; $sampleIndex++) {
        if (Test-Path -LiteralPath $Paths.Pause) {
            return [pscustomobject]@{Ready = $false
                Reason = 'Operator pause flag is present.'
            }
        }
        $readinessReason = Get-BsWuSnapshotReason $Settings (Get-BsWuSnapshot)
        if ($readinessReason -ne '') {
            return [pscustomobject]@{Ready = $false
                Reason = $readinessReason
            }
        }
        foreach ($process in @(Get-Process | Where-Object ProcessName -eq 'TiWorker')) {
            if ($tiWorkerCpuSamples.ContainsKey($process.Id) -and $process.CPU - $tiWorkerCpuSamples[$process.Id] -gt 0.1) {
                return [pscustomobject]@{Ready = $false
                    Reason = 'TiWorker is actively consuming CPU.'
                }
            }
            $tiWorkerCpuSamples[$process.Id] = $process.CPU
        }
        Start-Sleep -Seconds $Settings.ReadinessSampleSeconds
    }
    if (-not (Test-BsWuWindow (Get-Date) $Settings.MaintenanceStart $Settings.MaintenanceEnd $Settings.MinimumLaunchMinutesRemaining)) {
        return [pscustomobject]@{Ready = $false
            Reason = 'Launch reserve elapsed during readiness sampling.'
        }
    }
    [pscustomobject]@{Ready = $true
        Reason = ''
    }
}

function Assert-BsWuSourcePolicy {
    param([string]$LogPath)
    $policyRegistryPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Servicing'
    if (-not (Test-Path -LiteralPath $policyRegistryPath)) {
        Write-BsWuLog $LogPath 'No alternate servicing-source policy key is present. Network/policy access still needs administrator validation.'
        return
    }
    $policy = Get-ItemProperty -LiteralPath $policyRegistryPath
    if ($null -ne $policy.PSObject.Properties['LocalSourcePath'] -and
        -not [string]::IsNullOrWhiteSpace([string]$policy.LocalSourcePath)) {
        throw 'An alternate LocalSourcePath policy is configured. This pilot cannot assume Windows Update is the selected source.'
    }
    foreach ($name in 'UseWindowsUpdate', 'RepairContentServerSource') {
        if ($null -ne $policy.PSObject.Properties[$name]) {
            Write-BsWuLog $LogPath ("Observed servicing policy {0}={1}; no policy was changed." -f $name, $policy.$name)
        }
    }
}

function Invoke-BsWuNative {
    param([ValidateSet('PreScan', 'RestoreHealth', 'PostScan')][string]$Operation, $Settings, $Paths)
    $remediationLogPath = Join-Path $Paths.Logs 'Remediation.log'
    $standardOutputPath = Join-Path $Paths.Logs ("Remediation-{0}.stdout.log" -f $Operation)
    $standardErrorPath = Join-Path $Paths.Logs ("Remediation-{0}.stderr.log" -f $Operation)
    $arguments = Get-BsWuDismArgument $Operation $Paths.Logs
    Write-BsWuLog $remediationLogPath "Starting DISM $arguments"
    $operationStartedUtc = [datetimeoffset]::UtcNow
    $processStartInfo = [Diagnostics.ProcessStartInfo]::new()
    $processStartInfo.FileName = Join-Path $env:WINDIR 'System32\dism.exe'
    $processStartInfo.Arguments = $arguments
    $processStartInfo.UseShellExecute = $false
    $processStartInfo.CreateNoWindow = $true
    $processStartInfo.RedirectStandardOutput = $true
    $processStartInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $processStartInfo
    $outputStream = $null
    $errorStream = $null
    $started = $false
    $pauseNext = $false
    $highResourceSampleCount = 0
    $monitorFailed = $false
    try {
        $outputStream = [IO.File]::Create($standardOutputPath)
        $errorStream = [IO.File]::Create($standardErrorPath)
        $started = $process.Start()
        if (-not $started) {
            throw 'DISM did not start.'
        }
        $outputCopyTask = $process.StandardOutput.BaseStream.CopyToAsync($outputStream)
        $errorCopyTask = $process.StandardError.BaseStream.CopyToAsync($errorStream)
        if (-not $process.HasExited) {
            try {
                $process.PriorityClass = [Diagnostics.ProcessPriorityClass]::BelowNormal
            }
            catch [ComponentModel.Win32Exception] {
                Write-BsWuLog $remediationLogPath "Wrapper priority could not be lowered: $($_.Exception.Message)" 'WARN'
                $pauseNext = $true
            }
        }
        $lastSampleUtc = $operationStartedUtc
        while (-not $process.WaitForExit(1000)) {
            $now = [datetimeoffset]::UtcNow
            if (($now - $operationStartedUtc).TotalMinutes -ge $Settings.SoftOperationMinutes -or (Test-Path -LiteralPath $Paths.Pause)) {
                $pauseNext = $true
            }
            if (($now - $lastSampleUtc).TotalSeconds -lt 60) {
                continue
            }
            $lastSampleUtc = $now
            try {
                $sample = Get-BsWuSnapshot
                Write-BsWuLog $remediationLogPath ("Resource sample: CPU={0}%; disk={1}%; signedOut={2}; AC={3}" -f
                    $sample.Cpu, $sample.Disk, $sample.SignedOut, $sample.OnAC)
                if (-not $sample.SignedOut -or -not $sample.OnAC -or $sample.BatterySaver) {
                    $pauseNext = $true
                }
                if ($sample.Cpu -gt 70 -or $sample.Disk -gt 80) {
                    $highResourceSampleCount++
                }
                else {
                    $highResourceSampleCount = 0
                }
                if ($highResourceSampleCount -ge 5) {
                    $pauseNext = $true
                }
            }
            catch {
                # Monitoring failure must not terminate an in-flight Windows servicing operation.
                Write-BsWuLog $remediationLogPath "Monitoring failed; next operation blocked: $($_.Exception.Message)" 'ERROR'
                $pauseNext = $true
                $monitorFailed = $true
            }
        }
        $process.WaitForExit()
        $outputCopyTask.GetAwaiter().GetResult()
        $errorCopyTask.GetAwaiter().GetResult()
        $exitCode = $process.ExitCode
    }
    finally {
        if ($started -and -not $process.HasExited) {
            $process.WaitForExit()
        }
        if ($null -ne $outputStream) {
            $outputStream.Dispose()
        }
        if ($null -ne $errorStream) {
            $errorStream.Dispose()
        }
        $process.Dispose()
    }
    $output = ConvertFrom-BsWuNativeOutput ([IO.File]::ReadAllBytes($standardOutputPath))
    $errorOutput = ConvertFrom-BsWuNativeOutput ([IO.File]::ReadAllBytes($standardErrorPath))
    Write-BsWuLog $remediationLogPath ("Completed {0}: exit={1}; elapsed={2:N1} minutes; pauseNext={3}; monitoringError={4}" -f
        $Operation, $exitCode, ([datetimeoffset]::UtcNow - $operationStartedUtc).TotalMinutes, $pauseNext, $monitorFailed)
    Write-BsWuLog $remediationLogPath ("STDOUT:`r`n{0}`r`nSTDERR:`r`n{1}" -f $output, $errorOutput)
    [pscustomobject]@{
        ExitCode = $exitCode
        Output = $output
        ErrorOutput = $errorOutput
        PauseNext = $pauseNext
        FinishedUtc = [datetimeoffset]::UtcNow.ToString('o')
    }
}

function Get-BsWuWorkflowReadiness {
    param($Settings, $Request, $Facts, [hashtable]$Services)
    $now = & $Services.Now
    $reason = Test-BsWuRequest $Request $Settings $Facts $now $Request.RequestId
    if ($reason -ne '') {
        return [pscustomobject]@{Ready = $false
            Reason = $reason
        }
    }
    if (& $Services.IsPaused) {
        return [pscustomobject]@{Ready = $false
            Reason = 'Operator pause flag is present.'
        }
    }
    $readinessResult = & $Services.Readiness
    if (-not $readinessResult.Ready) {
        return $readinessResult
    }
    $now = & $Services.Now
    $reason = Test-BsWuRequest $Request $Settings $Facts $now $Request.RequestId
    if ($reason -ne '') {
        return [pscustomobject]@{Ready = $false
            Reason = $reason
        }
    }
    if (& $Services.IsPaused) {
        return [pscustomobject]@{Ready = $false
            Reason = 'Operator pause was raised during readiness sampling.'
        }
    }
    $readinessResult
}

function Set-BsWuDeferredState {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Delegates mandatory status bookkeeping to Set-BsWuState; it is not an independently interactive administrative action.')]
    [CmdletBinding()]

    param($State, [string]$Reason, $Facts, [datetimeoffset]$Now, [scriptblock]$Save)
    if ($Reason -eq 'PendingRestart') {
        $State.AwaitingBootUtc = $Facts.BootUtc
        return Set-BsWuState $State 'AwaitingRestart' 'An existing managed restart must complete first.' $Now $Save
    }
    Set-BsWuState $State 'Deferred' $Reason $Now $Save
}

function Invoke-BsWuRepairWorkflow {
    param($Settings, $State, $Request, [hashtable]$Services)
    Assert-BsWuConfiguration $Settings
    $now = & $Services.Now
    $deviceContext = & $Services.Facts
    $saveState = $Services.Save
    if ($State.CampaignId -ne $Settings.CampaignId) {
        throw 'State belongs to a different campaign.'
    }
    $reason = Test-BsWuRequest $Request $Settings $deviceContext $now $Request.RequestId
    if ($reason -ne '') {
        return Set-BsWuState $State 'Deferred' $reason $now $saveState
    }
    if ($State.State -eq 'Exception' -or $State.State -in @('Scanning', 'Repairing')) {
        return Set-BsWuState $State 'Exception' 'An earlier failed/interrupted operation requires investigation.' $now $saveState
    }
    $State.LastRequestId = $Request.RequestId
    $State.LastWorkerStartedUtc = $now.ToUniversalTime().ToString('o')
    $readinessResult = Get-BsWuWorkflowReadiness $Settings $Request $deviceContext $Services
    if (-not $readinessResult.Ready) {
        return Set-BsWuDeferredState $State $readinessResult.Reason $deviceContext $now $saveState
    }
    [void](Set-BsWuState $State 'Scanning' 'Running the guarded full component-store assessment.' $now $saveState)
    $baselineScan = & $Services.Run 'PreScan'
    $now = & $Services.Now
    $State.LastScanHealth = Get-BsWuHealthVerdict $baselineScan.ExitCode $baselineScan.Output
    $State.LastScanExitCode = $baselineScan.ExitCode
    $State.LastScanUtc = $baselineScan.FinishedUtc
    $State.LastScanBuild = $deviceContext.Build
    $State.LastScanBootUtc = $deviceContext.BootUtc
    if ($State.LastScanHealth -notin @('Healthy', 'Repairable')) {
        return Set-BsWuState $State 'Exception' "Scan verdict is $($State.LastScanHealth); raw output retained. No repair started." $now $saveState
    }
    if ($State.LastScanHealth -eq 'Healthy') {
        if ($State.RepairAttempts -gt 0 -and $State.LastRepairBootUtc -eq '') {
            throw 'The repair boot timestamp is missing.'
        }
        if ($State.RepairAttempts -gt 0 -and
            [datetimeoffset]::Parse($deviceContext.BootUtc) -le [datetimeoffset]::Parse($State.LastRepairBootUtc)) {
            $State.AwaitingBootUtc = $deviceContext.BootUtc
            return Set-BsWuState $State 'AwaitingRestart' 'Store scans clear; a later boot and validation are still required.' $now $saveState
        }
        $State.LastWorkerCompletedUtc = $now.ToUniversalTime().ToString('o')
        $stateName = if ($State.RepairAttempts -gt 0) {
            'Verified'
        }
        else {
            'Healthy'
        }
        return Set-BsWuState $State $stateName 'Completed ScanHealth reports no component-store corruption.' $now $saveState
    }
    if ($baselineScan.PauseNext) {
        return Set-BsWuState $State 'ValidationPending' 'Readiness changed during assessment; repair deferred.' $now $saveState
    }
    if ($State.RepairAttempts -ge $Settings.MaximumRepairAttempts) {
        return Set-BsWuState $State 'Exception' 'Campaign repair attempt budget exhausted; investigate.' $now $saveState
    }
    if ($State.LastRepairStartedUtc -ne '' -and
        ($now - [datetimeoffset]::Parse($State.LastRepairStartedUtc)).TotalHours -lt $Settings.MinimumHoursBetweenRepairs) {
        return Set-BsWuState $State 'Deferred' 'The minimum 24-hour interval between repairs has not elapsed.' $now $saveState
    }
    $readinessResult = Get-BsWuWorkflowReadiness $Settings $Request $deviceContext $Services
    if (-not $readinessResult.Ready) {
        return Set-BsWuDeferredState $State $readinessResult.Reason $deviceContext $now $saveState
    }
    & $Services.ValidateSourcePolicy | Out-Null
    $now = & $Services.Now
    $State.RepairAttempts++
    $State.LastRepairStartedUtc = $now.ToUniversalTime().ToString('o')
    $State.LastRepairBootUtc = $deviceContext.BootUtc
    [void](Set-BsWuState $State 'Repairing' 'RestoreHealth using the effective default source; no explicit WIM and no LimitAccess.' $now $saveState)
    $repairResult = & $Services.Run 'RestoreHealth'
    $now = & $Services.Now
    $State.LastRepairExitCode = $repairResult.ExitCode
    if ($repairResult.ExitCode -eq 3010) {
        $State.AwaitingBootUtc = $deviceContext.BootUtc
        return Set-BsWuState $State 'AwaitingRestart' 'RestoreHealth requested an agreed restart.' $now $saveState
    }
    if ($repairResult.ExitCode -ne 0) {
        return Set-BsWuState $State 'Exception' "RestoreHealth failed with exit code $($repairResult.ExitCode); preserve the current logs." $now $saveState
    }
    if ($repairResult.PauseNext) {
        return Set-BsWuState $State 'ValidationPending' 'Repair finished; readiness/soft budget blocks the next operation.' $now $saveState
    }
    $readinessResult = Get-BsWuWorkflowReadiness $Settings $Request $deviceContext $Services
    if (-not $readinessResult.Ready) {
        return Set-BsWuDeferredState $State $readinessResult.Reason $deviceContext $now $saveState
    }
    [void](Set-BsWuState $State 'Scanning' 'Validating this completed repair, not an earlier result.' $now $saveState)
    $validationScan = & $Services.Run 'PostScan'
    $now = & $Services.Now
    $State.LastScanHealth = Get-BsWuHealthVerdict $validationScan.ExitCode $validationScan.Output
    $State.LastScanExitCode = $validationScan.ExitCode
    $State.LastScanUtc = $validationScan.FinishedUtc
    $State.LastScanBuild = $deviceContext.Build
    $State.LastScanBootUtc = $deviceContext.BootUtc
    $State.LastWorkerCompletedUtc = $now.ToUniversalTime().ToString('o')
    if ($State.LastScanHealth -eq 'Healthy') {
        $State.AwaitingBootUtc = $deviceContext.BootUtc
        return Set-BsWuState $State 'AwaitingRestart' 'Immediate scan is clear; await an agreed restart and a later verification scan.' $now $saveState
    }
    if ($State.LastScanHealth -eq 'Repairable') {
        return Set-BsWuState $State 'RepairPending' 'Still repairable after one pass. Review logs before authorising another run; retries are bounded.' $now $saveState
    }
    Set-BsWuState $State 'Exception' 'Post-repair validation failed or did not return a recognised health verdict.' $now $saveState
}

function Write-BsWuStatus {
    param([string]$State, [string]$Reason, [int]$Attempts = 0)
    $briefReason = if ($Reason.Length -gt 700) {
        $Reason.Substring(0, 700)
    }
    else {
        $Reason
    }
    $statusJson = [pscustomobject]@{State = $State
        Reason = $briefReason
        RepairAttempts = $Attempts
    } | ConvertTo-Json -Compress
    if ($statusJson.Length -gt 1900) {
        throw 'Status output exceeds the Intune reporting budget.'
    }
    Write-Output $statusJson
}

#endregion

#region Main execution with protected prerequisite validation
function Invoke-BsWuDetection {
    $logLock = $null
    $logPath = ''
    # Main execution
    try {
        Write-Verbose -Message 'Validating execution context and reading the current guarded health evidence.'
        Assert-BsWuExecutionContext
        Assert-BsWuConfiguration $script:BsWuSettings
        $runtimePaths = Get-BsWuPathSet $script:BsWuSettings
        Initialize-BsWuPathSet $runtimePaths
        $logLock = Open-BsWuLock (Join-Path $runtimePaths.Root 'Detection.lock')
        if ($null -eq $logLock) {
            Write-BsWuStatus 'DetectionBusy' 'Another detection is writing its current log; that log was preserved.'
            return 2
        }
        Reset-BsWuLog $runtimePaths.Logs 'Detection'
        $logPath = Join-Path $runtimePaths.Logs 'Detection.log'
        Write-BsWuLog $logPath 'Detection started. Reads guarded ScanHealth evidence; it does not run a long DISM command inside Intune.'
        $deviceContext = Get-BsWuDeviceContext
        $state = Get-BsWuState $runtimePaths.State $script:BsWuSettings.CampaignId
        $workerTasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -eq $runtimePaths.TaskName -and $_.TaskPath -eq '\' })
        $isWorkerBusy = (Test-BsWuOperationBusy $runtimePaths.OperationLock) -or @($workerTasks | Where-Object State -eq 'Running').Count -gt 0
        $decision = Get-BsWuDetectionDecision $script:BsWuSettings $state $deviceContext ([datetimeoffset]::UtcNow) $isWorkerBusy
        Write-BsWuLog $logPath ("Result: {0}; exit={1}; {2}; lastScan={3}; lastScanUtc={4}; attempts={5}" -f
            $decision.State, $decision.ExitCode, $decision.Reason, $state.LastScanHealth, $state.LastScanUtc, $state.RepairAttempts)
        if ($decision.ExitCode -eq 2) {
            Write-Error ("Detection is not a clean result: {0}" -f $decision.Reason) -ErrorAction Continue
        }
        Write-BsWuStatus $decision.State $decision.Reason $state.RepairAttempts
        return [int]$decision.ExitCode
        # Error handling
    }
    catch {
        if ($logPath -ne '') {
            Write-BsWuLog $logPath $_.Exception.Message 'ERROR'
        }
        Write-Error "Detection failed; status is unknown: $($_.Exception.Message)" -ErrorAction Continue
        return 2
        # Cleanup and resource management
    }
    finally {
        if ($null -ne $logLock) {
            $logLock.Dispose()
        }
    }
}

#endregion

#region Exit codes and execution results
# Entry point: retain status output separately from the native script exit code.
$entryResults = @(Invoke-BsWuDetection)
if ($entryResults.Count -eq 0 -or $entryResults[-1] -isnot [int]) {
    throw 'The entry point did not return an explicit integer exit code.'
}
$entryExitCode = [int]$entryResults[-1]
for ($entryIndex = 0; $entryIndex -lt $entryResults.Count - 1; $entryIndex++) {
    Write-Output $entryResults[$entryIndex]
}
exit $entryExitCode
#endregion