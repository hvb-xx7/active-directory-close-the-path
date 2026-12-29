# Shows the audit policy and the size of the Security log on each domain controller. Read only.
Import-Module ActiveDirectory -ErrorAction Stop

foreach ($name in (Get-ADDomainController -Filter *).HostName) {
    "=== $name ==="
    Invoke-Command -ComputerName $name -ErrorAction Continue -ScriptBlock {
        $log = Get-WinEvent -ListLog Security
        $oldest = Get-WinEvent -LogName Security -MaxEvents 1 -Oldest
        "Security log: $([math]::Round($log.MaximumSizeInBytes / 1048576)) MB, oldest event: $($oldest.TimeCreated)"
        auditpol /get /category:*
    }
}
