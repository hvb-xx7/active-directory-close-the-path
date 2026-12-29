# Shows the accounts used by the link with Microsoft Entra. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

'--- Synchronisation accounts. The description shows the name of the server. ---'
Get-ADUser -Filter 'SamAccountName -like "MSOL_*"' -Properties @('Description', 'PasswordLastSet', 'Enabled') |
    Format-List @('SamAccountName', 'Enabled', 'PasswordLastSet', 'Description')

'--- Seamless single sign-on. The key should be less than 30 days old. ---'
$sso = Get-ADComputer -Filter 'Name -eq "AZUREADSSOACC"' -Properties @('PasswordLastSet')
if ($sso) {
    "Last change: $($sso.PasswordLastSet)"
}
else {
    'Not used in this domain.'
}
