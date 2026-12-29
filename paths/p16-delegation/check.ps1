# Lists the accounts that can act in the name of other users. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

'--- 1. Unconstrained delegation. Domain controllers are not shown. ---'
$filter = '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(primaryGroupID=521)))'
Get-ADObject -LDAPFilter $filter -Properties @('sAMAccountName') |
    Format-Table @('sAMAccountName', 'ObjectClass') -AutoSize

'--- 2. Constrained delegation: to which services ---'
Get-ADObject -LDAPFilter '(msDS-AllowedToDelegateTo=*)' -Properties @('sAMAccountName', 'msDS-AllowedToDelegateTo') |
    Format-Table @('sAMAccountName', 'msDS-AllowedToDelegateTo') -AutoSize -Wrap

'--- 3. Resource-based delegation: who can act on this machine ---'
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' -Properties @('PrincipalsAllowedToDelegateToAccount') |
    Format-Table @('Name', 'PrincipalsAllowedToDelegateToAccount') -AutoSize -Wrap
