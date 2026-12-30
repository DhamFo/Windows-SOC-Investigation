param(
    [int]$Days = 7
)

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$OutputFolder = Join-Path $ProjectRoot "data"
$OutputFile = Join-Path $OutputFolder "real_security_event.csv"

# Event selected for investigation

$EventIDs = @(4624, 4625, 4634, 4672, 4628, 4720, 4732, 4740)

$StartTime = (Get-Date).AddDays(-$Days)

Write-Host "Windows SOC investigation" -ForegroundColor Cyan
Write-Host "Collecting security events from last " $Days "days"

# Create data folder if necessary
if(!(Test-Path $OutputFolder)){
    New-Item -ItemType Directory -Path $OutputFolder | Out-Null
}

try{
    $Filter = @{
    LogName = 'Security'
    ID = $EventIDs
    StartTime = $StartTime
    }

    $Events = Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop

    $Results = foreach($Event in $Events){

        [xml]$XML = $Event.ToXml()

        # Extract event data
        $Data = @{}

        foreach($Item in $XML.Event.EventData.Data){
            if($Item.Name){
                $Data[[string]$Item.Name] = $Item.innerText
            }
        }

        # Identify account
        $AccountName = $Data["TargetUserName"]

        if(!$AccountName){
            $AccountName = $Data["SubjectUserName"]
        }

        # Identify event type

        $EventType = switch ($Event.Id) {

            4624 { "Successful Login" }
            4625 { "Failed Login" }
            4634 { "Logout" }
            4672 { "Special Privileges Assigned" }
            4740 { "Account Locked Out" }

            default { "Other" }
        }

        [PSCustomObject]@{
            TimeStamp = $Event.TimeCreated
            EventId = $Event.Id
            EventType = $EventType
            Account = $AccountName
            SourceIP = $Data["ipAddress"]
            WorkStation = $Data["workstationName"]
            LogonType = $Data["LogonType"]
            SubjectName = $Data["SubjectUserName"]
            ProcessName = $Data["NewProcessName"]
            CommandLine = $Data["CommandLine"]
        }
    }

    if($Results){
        $Results | Export-Csv -Path $OutputFile -NoTypeInformation -Encoding UTF8

        Write-Host "Collection completed!" -ForegroundColor Green
        Write-Host "Total events: $($Results.Count)"
        Write-Host "Output: $OutputFile"
    }else{
        Write-Host "No matching events found." -ForegroundColor Yellow
    }

}
catch {
    Write-Host "Error collecting events: $($_.Exception.Message)" -ForegroundColor Red
}