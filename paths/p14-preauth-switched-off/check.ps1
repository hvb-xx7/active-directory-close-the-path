# Lists enabled accounts without Kerberos pre-authentication. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true -and Enabled -eq $true' -Properties @('DoesNotRequirePreAuth', 'PasswordLastSet', 'LastLogonDate', 'Description') |
    Select-Object @('SamAccountName', 'PasswordLastSet', 'LastLogonDate', 'Description')
