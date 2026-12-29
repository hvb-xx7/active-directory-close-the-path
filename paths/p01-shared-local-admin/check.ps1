# Lists enabled computers without a LAPS managed password. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

$schema = (Get-ADRootDSE).schemaNamingContext
$attribute = Get-ADObject -SearchBase $schema -LDAPFilter '(lDAPDisplayName=msLAPS-PasswordExpirationTime)'
if (-not $attribute) {
    Write-Warning 'Windows LAPS is not prepared in this forest. No computer is protected by it.'
    return
}

# 516 and 521 are domain controllers. They are handled separately.
Get-ADComputer -Filter 'Enabled -eq $true' -Properties @('msLAPS-PasswordExpirationTime', 'OperatingSystem', 'LastLogonDate', 'PrimaryGroupID') |
    Where-Object { $_.PrimaryGroupID -notin 516, 521 -and -not $_.'msLAPS-PasswordExpirationTime' } |
    Sort-Object LastLogonDate -Descending |
    Select-Object @('Name', 'OperatingSystem', 'LastLogonDate')
