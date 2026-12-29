# Lists who can copy the passwords of the domain. Read only.
Import-Module ActiveDirectory -ErrorAction Stop
$root = (Get-ADDomain).DistinguishedName
$rights = @{
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'Read changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'Read changes, with passwords'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'Read filtered changes'
    '00000000-0000-0000-0000-000000000000' = 'All extended rights'
}
foreach ($rule in (Get-Acl -Path "AD:\$root").Access) {
    $id = "$($rule.ObjectType)"
    $kind = "$($rule.ActiveDirectoryRights)"
    if ($rule.AccessControlType -eq 'Allow' -and (($kind -match 'ExtendedRight' -and $rights.ContainsKey($id)) -or $kind -match 'GenericAll')) {
        $meaning = if ($kind -match 'GenericAll') { 'Full control' } else { $rights[$id] }
        [pscustomobject]@{ Who = $rule.IdentityReference.Value; Right = $meaning }
    }
}
