# Finds sessions opened by domain administrators on the given machines. Read only.
# Example: .\check.ps1 -ComputerName PC001, SRV001 -Days 30
param(
    [Parameter(Mandatory)][string[]]$ComputerName,
    [int]$Days = 30
)
Import-Module ActiveDirectory -ErrorAction Stop

# The group is found by its SID because its name changes with the language.
$domainAdmins = "$((Get-ADDomain).DomainSID.Value)-512"
$admins = (Get-ADGroupMember -Identity $domainAdmins -Recursive).SID.Value
# 2 local, 4 batch, 5 service, 7 unlock, 10 remote desktop, 11 cached
$types = 2, 4, 5, 7, 10, 11

foreach ($computer in $ComputerName) {
    $filter = @{ LogName = 'Security'; Id = 4624; StartTime = (Get-Date).AddDays(-$Days) }
    try {
        Get-WinEvent -ComputerName $computer -FilterHashtable $filter -ErrorAction Stop | ForEach-Object {
            # Fields of event 4624: 4 is the SID, 5 the account, 8 the logon type.
            if ($_.Properties[4].Value.Value -in $admins -and $_.Properties[8].Value -in $types) {
                [pscustomobject]@{
                    Computer  = $computer
                    Account   = $_.Properties[5].Value
                    LogonType = $_.Properties[8].Value
                    Time      = $_.TimeCreated
                }
            }
        }
    }
    catch { Write-Warning "$computer : $($_.Exception.Message)" }
}
