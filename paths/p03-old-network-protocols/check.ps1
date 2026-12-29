# Shows the state of old protocols on this machine. Read only. Run as administrator.
$dns = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue
$lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$cards = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE'

[pscustomobject]@{
    Computer              = $env:COMPUTERNAME
    LlmnrDisabled         = ($dns.EnableMulticast -eq 0)
    # 2 means that NetBIOS is disabled on the network card.
    NetbiosDisabled       = -not ($cards | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
    SmbServerSigning      = (Get-SmbServerConfiguration).RequireSecuritySignature
    SmbClientSigning      = (Get-SmbClientConfiguration).RequireSecuritySignature
    # 5 is the target. Empty means that the Windows default is used.
    LmCompatibilityLevel  = $lsa.LmCompatibilityLevel
}
