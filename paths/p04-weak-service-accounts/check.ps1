# Lists user accounts that run services, then who can read each gMSA password. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

'--- User accounts that run services ---'
Get-ADUser -Filter 'ServicePrincipalName -like "*" -and Enabled -eq $true' -Properties @('ServicePrincipalName', 'PasswordLastSet', 'AdminCount', 'MemberOf', 'msDS-SupportedEncryptionTypes') |
    Where-Object { $_.SamAccountName -ne 'krbtgt' } |
    Select-Object @(
        'SamAccountName'
        @{ n = 'PasswordAgeDays'; e = { if ($_.PasswordLastSet) { ((Get-Date) - $_.PasswordLastSet).Days } } }
        # AdminCount = 1 means that the account is, or was, in a protected administration group.
        @{ n = 'WasOrIsAdmin'; e = { $_.AdminCount -eq 1 } }
        @{ n = 'Encryption'; e = { $_.'msDS-SupportedEncryptionTypes' } }
        @{ n = 'Services'; e = { $_.ServicePrincipalName -join '; ' } }
    ) |
    Sort-Object @('WasOrIsAdmin', 'PasswordAgeDays') -Descending |
    Format-Table -AutoSize

'--- Who can read the password of each gMSA ---'
Get-ADServiceAccount -Filter * -Properties @('PrincipalsAllowedToRetrieveManagedPassword') |
    Format-Table @('Name', 'PrincipalsAllowedToRetrieveManagedPassword') -AutoSize -Wrap
