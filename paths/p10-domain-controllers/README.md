# Path 10. Domain controllers are not patched, or do other jobs

## 1. The attack

> In the threat model, this path protects the domain controllers.

**What the threat actor wants.** A domain controller keeps every password of the company. If it is also a print server or a file server, each extra service is one more door. A missing update can be enough to take it from a normal account, as PrintNightmare and noPAC showed.

ATT&CK: [T1068 Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/), [T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/), [T1556.001 Domain Controller Authentication](https://attack.mitre.org/techniques/T1556/001/), [T1547.005 Security Support Provider](https://attack.mitre.org/techniques/T1547/005/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

For each domain controller, read the last update, the installed roles, the print service and the memory protection.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Install security updates on domain controllers first, not last. Have at least two, so that one can restart during the day.
2. Move the other roles and tools to member servers. Keep only Active Directory and DNS.
3. Turn off the print service on all domain controllers by Group Policy.

   ```powershell
   Set-Service -Name Spooler -StartupType Disabled
   Stop-Service -Name Spooler
   ```

4. Protect the memory of the security process (LSA protection), after testing your agents and smart card software. A restart is needed.
5. Make sure that the DSRM recovery account cannot open a normal session. The value DsrmAdminLogonBehavior must be 0 or absent. Change its password and keep it in the safe.
6. Apply the same rules to the virtualisation platform. Whoever controls it can copy a domain controller.

**What can break** Old agents may not load with LSA protection. If printers are published in the directory, the print service on domain controllers also cleans old ones, so check this before. To go back, start the service again or remove the value.

**How to prove it is closed**

- Run the check again after each monthly update.
- From a normal PC, try to open a file share or a web page on a domain controller, other than SYSVOL and NETLOGON. There should be none.

**Who decides** IT manager. Domain controllers are updated within a fixed number of days, even if it needs an interruption.

## 4. The detection

Logs needed: Audit "User Account Management" on domain controllers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Recovery Password Of A Domain Controller Changed](rules/dsrm-password-changed.yml) | high | 2 |

**What you need to see it**

- **Already there:** User Account Management (4722, 4738) is on by default on domain controllers.
- Nothing else to turn on or install.

**What you will not see:** The use of a new vulnerability, by definition. This is why fewer services and fast updates count more than a rule here.

## References

- [Print spooler on domain controllers, Microsoft](https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-print-spooler)
- [Configure added LSA protection, Microsoft](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)
