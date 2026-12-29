# Shows the password policies and the accounts that escape them. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

'--- Policy for everyone ---'
Get-ADDefaultDomainPasswordPolicy | Format-List @('MinPasswordLength', 'ComplexityEnabled', 'LockoutThreshold', 'LockoutDuration', 'LockoutObservationWindow')

'--- Special policies ---'
Get-ADFineGrainedPasswordPolicy -Filter * | Format-Table @('Name', 'Precedence', 'MinPasswordLength', 'LockoutThreshold')

'--- Accounts to review ---'
Get-ADUser -Filter 'Enabled -eq $true -and (PasswordNotRequired -eq $true -or PasswordNeverExpires -eq $true)' -Properties @('PasswordNotRequired', 'PasswordNeverExpires', 'PasswordLastSet') |
    Sort-Object PasswordLastSet |
    Format-Table @('SamAccountName', 'PasswordNotRequired', 'PasswordNeverExpires', 'PasswordLastSet')
