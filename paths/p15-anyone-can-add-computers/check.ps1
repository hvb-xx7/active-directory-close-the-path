# Shows the machine account limit and the computers created with it. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

$root = (Get-ADDomain).DistinguishedName
$limit = (Get-ADObject $root -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
"Computers that each user can create: $limit (target: 0)"

# This attribute exists only on computers created with the default user right.
Get-ADComputer -LDAPFilter '(ms-DS-CreatorSID=*)' -Properties @('ms-DS-CreatorSID', 'whenCreated') | ForEach-Object {
    $sid = $_.'ms-DS-CreatorSID'
    try { $creator = $sid.Translate([System.Security.Principal.NTAccount]).Value } catch { $creator = $sid.Value }
    [pscustomobject]@{ Computer = $_.Name; Created = $_.whenCreated; CreatedBy = $creator }
}
