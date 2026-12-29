# Lists all members of the powerful groups, including nested members. Read only.
Import-Module ActiveDirectory -ErrorAction Stop
$domain = (Get-ADDomain).DomainSID.Value
$rootName = (Get-ADForest).RootDomain
$root = (Get-ADDomain -Identity $rootName).DomainSID.Value

# Groups are found by SID because their names change with the language of Windows.
$groups = @(
    @{ Sid = "$domain-512"; Server = (Get-ADDomain).DNSRoot }
    @{ Sid = "$root-518"; Server = $rootName }
    @{ Sid = "$root-519"; Server = $rootName }
    @{ Sid = 'S-1-5-32-544'; Server = (Get-ADDomain).DNSRoot }
    @{ Sid = 'S-1-5-32-548'; Server = (Get-ADDomain).DNSRoot }
    @{ Sid = 'S-1-5-32-549'; Server = (Get-ADDomain).DNSRoot }
    @{ Sid = 'S-1-5-32-550'; Server = (Get-ADDomain).DNSRoot }
    @{ Sid = 'S-1-5-32-551'; Server = (Get-ADDomain).DNSRoot }
)
foreach ($item in $groups) {
    $group = Get-ADGroup -Identity $item.Sid -Server $item.Server
    Get-ADGroupMember -Identity $group -Server $item.Server -Recursive | ForEach-Object {
        [pscustomobject]@{ Group = $group.Name; Member = $_.SamAccountName; Type = $_.objectClass }
    }
}
# These groups exist only if DNS or Exchange is installed.
foreach ($name in @('DnsAdmins', 'Exchange Windows Permissions', 'Exchange Trusted Subsystem')) {
    $group = Get-ADGroup -Filter "Name -eq '$name'"
    if ($group) {
        Get-ADGroupMember -Identity $group -Recursive | ForEach-Object {
            [pscustomobject]@{ Group = $name; Member = $_.SamAccountName; Type = $_.objectClass }
        }
    }
}
