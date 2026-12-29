# Lists members of the local Administrators group on remote machines. Read only.
# Example: .\check.ps1 -ComputerName PC001, PC002
param([Parameter(Mandatory)][string[]]$ComputerName)

Invoke-Command -ComputerName $ComputerName -ErrorAction Continue -ScriptBlock {
    # The group is found by its SID because its name changes with the language of Windows.
    $sid = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $name = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    $group = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
    foreach ($member in $group.Invoke('Members')) {
        $path = $member.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $member, $null)
        [pscustomobject]@{ Computer = $env:COMPUTERNAME; Member = $path -replace '^WinNT://', '' }
    }
} | Select-Object @('Computer', 'Member') | Sort-Object @('Computer', 'Member')
