param(
    [int]$Days = 7
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$OutputFolder = Join-Path $ProjectRoot "data"
$OutputFile = Join-Path $OutputFolder "real_sysmon_events.csv"

$StartTime = (Get-Date).AddDays(-$Days)

# Initial Sysmon events for investigation
$EventIDs = @(1, 3, 5, 11, 12, 13, 14)

Write-Host "`n===== SYSMON EVENT COLLECTION =====" -ForegroundColor Cyan

if (!(Test-Path $OutputFolder)) {
    New-Item -ItemType Directory -Path $OutputFolder | Out-Null
}

try {

    $Events = Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        ID = $EventIDs
        StartTime = $StartTime
    } -ErrorAction Stop

    $Results = foreach($Event in $Events){

        [xml]$XMl = $Event.ToXml()

        $Data = @{}

        foreach($Item in $XML.Event.EventData.Data){
            
            if($Item.Name){
                $Data[[string]$Item.Name] = $Item.InnerText
            }
        }

        [PSCustomObject]@{
            TimeCreated     = $Event.TimeCreated
            EventID         = $Event.Id
            EventType       = $Event.TaskDisplayName
            Computer        = $Event.MachineName
            User            = $Data["User"]
            ProcessGuid     = $Data["ProcessGuid"]
            ProcessId       = $Data["ProcessId"]
            Image           = $Data["Image"]
            CommandLine     = $Data["CommandLine"]
            ParentImage     = $Data["ParentImage"]
            ParentCommandLine = $Data["ParentCommandLine"]
            SourceIP        = $Data["SourceIp"]
            DestinationIP   = $Data["DestinationIp"]
            DestinationPort = $Data["DestinationPort"]
            Protocol        = $Data["Protocol"]
            TargetFilename  = $Data["TargetFilename"]
        }
    }

    if($Results){

        $Results | Export-Csv -Path $OutputFile -NoTypeInformation -Encoding UTF8

        Write-Host "Collection completed!" -ForegroundColor Green
        Write-Host "Total events: $($Results.Count)"
        Write-Host "Output: $OutputFile"
    }

    else {
        Write-Host "No matching Sysmon events found." -ForegroundColor Yellow
    }
}
catch {
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}