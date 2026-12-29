$logs = Import-Csv "data/security_events.csv"

Write-Host "`n === Failed Logins(4625) ===" -ForegroundColor Yellow
$logs | Where-Object { $_.EventID -eq "4625"} | Format-Table TimeCreated, AccountName, SourceIP, Message -AutoSize

Write-Host "`n === Account Creation & Privilege Changes (4720, 4732) ===" -ForegroundColor Red
$logs | Where-Object { $_.EventID -in "4720", "4732"} | Format-Table TimeCreated, EventID, AccountName, Message -AutoSize

Write-Host "`n=== Suspicious Process Creation (4688) ===" -ForegroundColor Magenta 
$logs | Where-Object { $_.EventID -eq "4688" } | Format-Table TimeCreated, AccountName, ProcessName -AutoSize
