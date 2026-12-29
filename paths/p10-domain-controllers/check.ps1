# Shows the state of each domain controller. Read only.
Import-Module ActiveDirectory -ErrorAction Stop
$names = (Get-ADDomainController -Filter *).HostName

Invoke-Command -ComputerName $names -ErrorAction Continue -ScriptBlock {
    $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $update = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn | Select-Object -Last 1
    $roles = Get-WindowsFeature | Where-Object { $_.Installed -and $_.FeatureType -eq 'Role' }
    [pscustomobject]@{
        Server       = $env:COMPUTERNAME
        LastUpdate   = $update.InstalledOn
        PrintService = (Get-Service -Name Spooler).Status
        # 1 or 2 means that LSA protection is on.
        LsaProtected = $lsa.RunAsPPL
        # Must be 0 or empty.
        DsrmLogon    = $lsa.DsrmAdminLogonBehavior
        Roles        = $roles.Name -join ', '
    }
} | Select-Object @('Server', 'LastUpdate', 'PrintService', 'LsaProtected', 'DsrmLogon', 'Roles')
