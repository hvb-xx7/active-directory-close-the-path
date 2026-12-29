# Lists who can modify the most sensitive objects of the domain. Read only.
Import-Module ActiveDirectory -ErrorAction Stop
$domain = Get-ADDomain
$targets = @($domain.DistinguishedName, "CN=AdminSDHolder,$($domain.SystemsContainer)", $domain.DomainControllersContainer)
$targets += (Get-ADObject -SearchBase "CN=Policies,$($domain.SystemsContainer)" -LDAPFilter '(objectClass=groupPolicyContainer)').DistinguishedName

$rights = 'GenericAll|GenericWrite|WriteDacl|WriteOwner|WriteProperty|ExtendedRight'
# System, Administrators, domain controllers, Creator Owner, and the three administration groups
$expected = '^(S-1-5-18|S-1-5-32-544|S-1-5-9|S-1-3-0|S-1-5-21-.+-(512|518|519))$'

foreach ($target in $targets) {
    foreach ($rule in (Get-Acl -Path "AD:\$target").Access) {
        if ($rule.AccessControlType -ne 'Allow' -or "$($rule.ActiveDirectoryRights)" -notmatch $rights) { continue }
        try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = 'unknown' }
        if ($sid -match $expected) { continue }
        [pscustomobject]@{
            Who       = $rule.IdentityReference.Value
            Rights    = $rule.ActiveDirectoryRights
            RightId   = $rule.ObjectType
            Inherited = $rule.IsInherited
            Object    = $target
        }
    }
}
