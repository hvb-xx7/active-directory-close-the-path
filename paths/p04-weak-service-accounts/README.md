# Path 4. Service accounts have weak passwords that never change

**Start here.** This is one of the six paths to close first.

## 1. The attack

> In the threat model, this path protects service-account credentials.

**What the threat actor wants.** Any domain user can ask for a ticket to a service. Part of this ticket is protected by the password of the account that runs the service. The attacker takes it away and guesses the password on his own machine, without any failed logon. Service accounts are perfect for this: old passwords, and often too many rights. If the account is a domain admin, protections such as Credential Guard or Protected Users do not help, because the password is stored on the machine that runs the service.

ATT&CK: [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/), [T1558.002 Silver Ticket](https://attack.mitre.org/techniques/T1558/002/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List user accounts that run services, the age of their password and their rights.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Never run a service with a domain admin account. Take service accounts out of administration groups first, and remove the service name from accounts that no longer run anything.
2. Move the service to a group managed service account (gMSA). Windows creates a long password and changes it alone. The key must exist for 10 hours before the first account.

   ```powershell
   Add-KdsRootKey -EffectiveImmediately
   New-ADServiceAccount -Name gmsa-app1 -DNSHostName gmsa-app1.example.local `
     -PrincipalsAllowedToRetrieveManagedPassword "APP1-Servers"
   # On the server that runs the service:
   Install-ADServiceAccount -Identity gmsa-app1
   Test-ADServiceAccount -Identity gmsa-app1
   ```

3. Control who can read this password. Only the servers that run the service should be in the group. Anyone who can add a member to this group can also get the password.

   ```powershell
   Get-ADServiceAccount -Filter * `
     -Properties PrincipalsAllowedToRetrieveManagedPassword |
     Select-Object Name, PrincipalsAllowedToRetrieveManagedPassword
   ```

4. If the application does not support it, use a random password of 30 characters or more, and allow only AES. Change the password after the setting.

   ```powershell
   Set-ADUser svc-app1 -Replace @{'msDS-SupportedEncryptionTypes' = 24}
   ```


**What can break** The service stops if the password is not changed everywhere at the same time, so find every server that uses the account first. Since the Windows updates of April 2026, domain controllers use AES by default, and the July 2026 updates removed the setting that allowed going back for the whole domain. An old application that only knows RC4 will fail. In this case Microsoft describes an exception for that one account, which you should treat as a signed exception with an end date.

**How to prove it is closed**

- Run the check again. Look at the password age, the rights, and who can read each gMSA password.
- Check that events 4769 for this service show encryption type 0x12 (AES256) and no longer 0x17 (RC4).
- On domain controllers, look at events 201 to 209 from Kdcsvc in the System log. They show what still depends on RC4.

**Who decides** Application owners. The owner of each service account, and what happens to an application that cannot follow.

## 4. The detection

Logs needed: Audit "Kerberos Service Ticket Operations" and "Directory Service Changes" on domain controllers. Event 5136 also needs an audit entry on the user objects.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Kerberos Service Ticket Issued With RC4](rules/service-ticket-with-rc4.yml) | high | 2 |
| [Service Principal Name Added To A User Account](rules/spn-added-to-user-account.yml) | medium | 2 |

**What you need to see it**

- **Already there:** Kerberos Service Ticket Operations (4769) is on by default on domain controllers.
- **Turn on:** Directory Service Changes (5136) to catch an SPN being added, plus an audit entry on the user objects.

**What you will not see:** Requests made with AES, which look like normal traffic. AES makes guessing slower but does not save a weak password. A decoy service account that nobody uses covers this gap well: any ticket for it is an alert.

## References

- [Get started with group managed service accounts, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/getting-started-with-group-managed-service-accounts)
- [Detect and remediate RC4 usage in Kerberos, Microsoft](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [RC4 changes for CVE-2026-20833, Microsoft](https://support.microsoft.com/en-us/servicing/os/windows/2025/11/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2)
