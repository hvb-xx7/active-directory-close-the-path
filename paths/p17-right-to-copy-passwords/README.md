# Path 17. Some accounts can copy all the passwords

## 1. The attack

> In the threat model, this path protects the directory database, which holds every password.

**What the threat actor wants.** Domain controllers copy the passwords to each other. This is a permission, and it can be given to any account. An attacker who has it asks for the passwords like a domain controller would do. He does not touch the server and does not need to log on to it.

ATT&CK: [T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/), [T1207 Rogue Domain Controller](https://attack.mitre.org/techniques/T1207/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List who has the replication rights on the domain.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Keep this right only for domain controllers and for the synchronisation account of Entra Connect, if you synchronise password hashes.
2. Remove it from old migration accounts, test tools and administrators who received it directly.
3. Review the Exchange groups. Old versions received strong permissions on the domain.
4. If you find an account that should not have it, treat it as a possible incident. Look for event 4662 before removing it.

**What can break** Identity and synchronisation tools may stop if you remove their account. Check the documentation of the product: many need only the right to read changes, and not the right to read passwords.

**How to prove it is closed**

- Run the check again. You must be able to explain each name.
- Compare the list every quarter. A new name is a reason to investigate.

**Who decides** IT manager. Every account outside the domain controllers has a written approval.

## 4. The detection

Logs needed: Audit "Directory Service Access" on domain controllers. Add your synchronisation account to pipelines/my-domain.yml.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Domain Passwords Requested By An Account That Is Not A Domain Controller](rules/passwords-copied-by-non-dc.yml) | high | 5 |

**What you need to see it**

- **Already there:** The Directory Service Access subcategory is on by default on domain controllers.
- **Turn on:** An audit entry on the domain object for the replication rights, so a password copy (event 4662) is recorded. A network sensor helps tell a stolen sync account from a real domain controller.

**What you will not see:** The same request made from a real domain controller account that was stolen. Only the source address betrays it, and it needs a network sensor or a dedicated product.

## References

- [Remove non-admin accounts with DCSync permissions, Microsoft](https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-non-admin-accounts-dcsync)
