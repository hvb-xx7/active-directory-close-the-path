# Shows when Active Directory was last backed up, and who can do it. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

'--- Last backup of each partition ---'
repadmin /showbackup *

'--- Members of Backup Operators ---'
Get-ADGroupMember -Identity 'S-1-5-32-551' -Recursive |
    Format-Table @('SamAccountName', 'objectClass', 'distinguishedName') -AutoSize

'--- Questions that no script can answer ---'
'1. Can a domain administrator delete all copies?'
'2. When was the domain restored for the last time, and how long did it take?'
