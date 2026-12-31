# Path 5. Domain admins log on to ordinary PCs

**Start here.** This is one of the six paths to close first.

## 1. The attack

> In the threat model, this path protects privileged (admin) credentials.

**What the threat actor wants.** He waits on a PC he controls. When a domain administrator logs on to help the user, his credentials pass through this machine and can be stolen. The attacker does not need to attack the domain controller. The administrator brings him the key. This is one of the first questions in my notes on discovery: where are the admins logged in? In an audit, I found a support team with domain administrator rights, and this weakness was used in a real attack. Each time a technician helped a user, he could leave the key to the domain on that PC.

ATT&CK: [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/), [T1078.002 Domain Accounts](https://attack.mitre.org/techniques/T1078/002/), [T1550.003 Pass the Ticket](https://attack.mitre.org/techniques/T1550/003/), [T1021.001 Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Find where domain administrators opened a session during the last 30 days.

```powershell
.\check.ps1 -ComputerName PC001, PC002
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Take the support team out of Domain Admins. Resetting passwords and unlocking accounts can be delegated on an organizational unit with the Delegation of Control wizard.
2. Reduce the number of domain administrators. Then separate the accounts. One account to work and read email, another for servers, another for the domain. None of them is used in two levels.
3. Prepare a dedicated workstation for domain administration, without email or web browsing. Everything that controls the domain is in the same level: domain controllers, certificate service, cloud synchronisation, their backup and their virtualisation.
4. Create a policy linked to workstations and servers, and never to the Domain Controllers OU. Add Domain Admins, Enterprise Admins and Schema Admins to the five "Deny" rights in User Rights Assignment: from the network, as a batch job, as a service, locally, and through Remote Desktop Services.
5. Add the domain administrators to Protected Users, one by one. Never add service or computer accounts.

   ```powershell
   Add-ADGroupMember -Identity "Protected Users" -Members adm0-example1
   ```

6. For an administrator who cannot join this group, at least forbid delegation of his account.

   ```powershell
   Set-ADAccountControl -Identity adm0-example1 -AccountNotDelegated $true
   ```

7. Give the domain right only for the time of the work. This needs the Privileged Access Management feature and a forest level of 2016. Once enabled, the feature cannot be turned off.

   ```powershell
   Add-ADGroupMember -Identity "Domain Admins" -Members adm0-example1 `
     -MemberTimeToLive (New-TimeSpan -Minutes 60)
   ```

8. Keep Credential Guard active on workstations and servers, but not on domain controllers. It protects domain credentials in memory. It does not protect local accounts, or the passwords stored for services.
9. When this is stable, enforce it on the domain controllers with authentication policy silos. Start them in audit mode.

**What can break** This path changes how people work, so it is the hardest one. Before linking the policy, look for services and scheduled tasks that run with a domain admin account, because they will stop. Members of Protected Users cannot log on offline or use NTLM, and their ticket lasts four hours. Keep one emergency account outside Protected Users, with its password in a safe, and test it. To go back, unlink the policy and remove the account from the group.

**How to prove it is closed**

- Try to open a session on a normal PC with a domain admin account. Windows must refuse, and event 4625 appears on the PC.
- Run the check again after 30 days. The only machines left should be domain controllers and the administration workstations.

**Who decides** IT manager, with the support of management. Management supports the rule for everyone, including the most senior administrators. Any exception has a name and an end date.

## 4. The detection

Logs needed: Audit "Logon" on workstations and servers. Event 4672 on the same machine confirms that the session has administration rights. Fill in your accounts and machines in pipelines/my-domain.yml.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Domain Administrator Logged On Outside Tier 0](rules/tier0-admin-logon-outside-tier0.yml) | high | 1 |
| [WDigest Password Storage Enabled In The Registry](rules/wdigest-password-storage-enabled.yml) | high | 1 |

**What you need to see it**

- **Already there:** Logon (4624) and 4672 are on by default.
- **Turn on:** Forward the workstation and server logs, so a domain admin logging on to an ordinary PC reaches your SIEM.

**What you will not see:** Remote administration that uses only a network logon (type 3), which is too common to alert on by itself. The deny policy covers it.

## References

- [Active Directory tier model, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model)
- [Implement delegated privileges, Microsoft](https://learn.microsoft.com/training/modules/perform-windows-server-secure-administration/3-implement-delegated-privileges)
- [Protected Users security group, Microsoft](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [Credential Guard, Microsoft](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/)
- [Authentication policy silos operations guide, Microsoft](https://microsoft.github.io/ActiveDirectoryTierModel/auth-silos-operations-guide/)
- [Secure administration of Active Directory (in French), ANSSI](https://cyber.gouv.fr/publications/recommandations-pour-ladministration-securisee-des-si-reposant-sur-ad)
