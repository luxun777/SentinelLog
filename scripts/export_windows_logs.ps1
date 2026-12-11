<#
.SYNOPSIS
    Safely export Windows Security Event Log entries for SentinelLog ingestion or live monitoring.

.DESCRIPTION
    Reads local Windows Security events using Get-WinEvent without modifying Windows Security
    settings, installing services, or altering audit policy. Outputs JSON or CSV into an
    explicitly chosen output path (defaulting to ./sample_logs/windows_security_export.json).
    Note: Reading the Windows Security log typically requires running PowerShell as Administrator.
#>
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("json", "csv")]
    [string]$Format = "json",

    [Parameter(Mandatory = $false)]
    [int]$MaxEvents = 500,

    [Parameter(Mandatory = $false)]
    [int]$HoursBack = 24,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = ""
)

$ErrorActionPreference = "Stop"

$SupportedIds = @(4624, 4625, 4672, 4688, 4720, 4728, 4732, 4740, 7045)
$ProjectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $Ext = if ($Format -eq "csv") { "csv" } else { "json" }
    $OutputPath = Join-Path $ProjectRoot "sample_logs\windows_security_export.$Ext"
}

$OutputDir = Split-Path -Parent $OutputPath
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$StartTime = (Get-Date).AddHours(-$HoursBack)

Write-Host "Querying Windows Security Event Log (Event IDs: $($SupportedIds -join ', '))..." -ForegroundColor Cyan

try {
    $Events = Get-WinEvent -FilterHashtable @{
        LogName   = 'Security'
        ID        = $SupportedIds
        StartTime = $StartTime
    } -MaxEvents $MaxEvents -ErrorAction Stop
}
catch {
    Write-Warning "Failed to query Security log. Ensure PowerShell has sufficient privileges (Run as Administrator) or check if events exist in the time range. Details: $($_.Exception.Message)"
    exit 1
}

$Normalized = foreach ($Evt in $Events) {
    $Xml = [xml]$Evt.ToXml()
    $DataMap = @{}
    foreach ($Node in $Xml.Event.EventData.Data) {
        if ($Node.Name) {
            $DataMap[$Node.Name] = $Node.'#text'
        }
    }

    [PSCustomObject]@{
        TimeCreated       = $Evt.TimeCreated.ToUniversalTime().ToString("o")
        EventID           = $Evt.Id
        Computer          = $Evt.MachineName
        LogName           = $Evt.LogName
        LevelDisplayName  = $Evt.LevelDisplayName
        TargetUserName    = $DataMap["TargetUserName"]
        SubjectUserName   = $DataMap["SubjectUserName"]
        IpAddress         = $DataMap["IpAddress"]
        WorkstationName   = $DataMap["WorkstationName"]
        ProcessName       = $DataMap["NewProcessName"]
        ServiceName       = $DataMap["ServiceName"]
        MemberName        = $DataMap["MemberName"]
        Message           = $Evt.Message
    }
}

if ($Format -eq "csv") {
    $Normalized | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
}
else {
    $Normalized | ConvertTo-Json -Depth 4 | Out-File -FilePath $OutputPath -Encoding UTF8
}

Write-Host "Exported $($Normalized.Count) events to $OutputPath" -ForegroundColor Green
