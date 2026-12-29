# Shows when the most sensitive secrets were changed. Read only.
Import-Module ActiveDirectory -ErrorAction Stop
$builtin = "$((Get-ADDomain).DomainSID.Value)-500"

$accounts = @(Get-ADUser -Filter 'SamAccountName -like "krbtgt*"' -Properties @('PasswordLastSet'))
$accounts += Get-ADUser -Identity $builtin -Properties @('PasswordLastSet')

foreach ($account in $accounts) {
    [pscustomobject]@{
        Account    = $account.SamAccountName
        LastChange = $account.PasswordLastSet
        AgeInDays  = if ($account.PasswordLastSet) { ((Get-Date) - $account.PasswordLastSet).Days }
    }
}
