# Lists published certificate templates where a user can choose the name on the certificate. Read only.
Import-Module ActiveDirectory -ErrorAction Stop
$pki = "CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
$published = Get-ADObject -SearchBase $pki -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties @('certificateTemplates') |
    ForEach-Object { $_.certificateTemplates } | Sort-Object -Unique

# Client authentication, smart card logon, PKINIT, any purpose
$logon = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.4.1.311.20.2.2', '1.3.6.1.5.2.3.4', '2.5.29.37.0')
$properties = @('msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'pKIExtendedKeyUsage', 'msPKI-RA-Signature')

Get-ADObject -SearchBase $pki -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties $properties | ForEach-Object {
    $usage = @($_.pKIExtendedKeyUsage)
    $canLogOn = ($usage.Count -eq 0) -or [bool]($usage | Where-Object { $_ -in $logon })
    $userChoosesName = ($_.'msPKI-Certificate-Name-Flag' -band 1) -ne 0
    $needsApproval = (($_.'msPKI-Enrollment-Flag' -band 2) -ne 0) -or ($_.'msPKI-RA-Signature' -gt 0)
    if ($_.Name -in $published -and $canLogOn -and $userChoosesName -and -not $needsApproval) {
        [pscustomobject]@{ Template = $_.Name; Problem = 'The requester chooses the name, without approval. Check who can request it.' }
    }
}
