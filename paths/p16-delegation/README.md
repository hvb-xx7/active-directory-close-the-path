# Path 16. Some servers can act in the name of other users

## 1. The attack

> In the threat model, this path protects delegated identity on servers.

**What the threat actor wants.** He looks for a server that was allowed to use the identity of its visitors. With the oldest form, called unconstrained delegation, the server keeps the ticket of everyone who connects. If a domain administrator, or a domain controller, connects to it, the attacker takes his place.

ATT&CK: [T1550.003 Pass the Ticket](https://attack.mitre.org/techniques/T1550/003/), [T1187 Forced Authentication](https://attack.mitre.org/techniques/T1187/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List the accounts that have one of the three forms of delegation.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Remove unconstrained delegation. Ask the application owner which services the server really needs.

   ```powershell
   Set-ADAccountControl -Identity 'SRV-WEB1$' -TrustedForDelegation $false
   ```

2. If delegation is needed, limit it to one service, with constrained or resource-based delegation. Never allow a domain controller as the target.
3. Forbid the delegation of administrators, with Protected Users or the "sensitive" option (path 5).
4. Limit who can modify computer accounts, because this right is enough to create a delegation (paths 8 and 15).

**What can break** A web application that reads files or a database in the name of the user may stop. Test with the owner. To go back, use the same command with $true, for this server only and with an end date.

**How to prove it is closed**

- Run the check again. Only domain controllers can keep the old form.
- Open the application with a normal user, then with an administrator account. The second one must fail.

**Who decides** Application owners. Whether an application that needs the old form is worth the risk it brings to the whole domain.

## 4. The detection

Logs needed: Audit "Computer Account Management", "User Account Management" and "Directory Service Changes" on domain controllers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Delegation Added To An Account](rules/delegation-settings-changed.yml) | medium | 15 |
| [Unconstrained Delegation Enabled On A Computer](rules/unconstrained-delegation-enabled.yml) | high | 1 |

**What you need to see it**

- **Already there:** Computer and User Account Management are on by default on domain controllers.
- **Turn on:** Directory Service Changes (5136), plus an audit entry on the computer objects, to catch the delegation attribute being written.

**What you will not see:** The abuse of a delegation that already exists. It looks like normal Kerberos traffic, so remove the ones you do not need instead of watching them.

## References

- [Unsecure Kerberos delegation, Microsoft](https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-unconstrained-kerberos)
- [Delegation across trusts, Microsoft](https://support.microsoft.com/help/4490425)
