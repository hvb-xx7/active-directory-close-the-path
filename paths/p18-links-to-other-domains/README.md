# Path 18. Links to other domains and SQL servers are not controlled

## 1. The attack

> In the threat model, this path protects trust with other domains.

**What the threat actor wants.** He looks at what is connected. A trust with a partner or with an old company that was bought can bring him in through a weaker domain. A link between two SQL servers can do the same, because one server runs commands on the other with a stored account.

ATT&CK: [T1482 Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/), [T1134.005 SID-History Injection](https://attack.mitre.org/techniques/T1134/005/), [T1484.002 Trust Modification](https://attack.mitre.org/techniques/T1484/002/), [T1505.001 SQL Stored Procedures](https://attack.mitre.org/techniques/T1505/001/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List the trusts and their protections, the accounts that carry an old identity, and the links between SQL servers.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Remove the trusts that nobody uses. Each one must have an owner on both sides.
2. On external trusts, keep SID filtering on. It stops an account of the other domain from claiming to be one of your administrators.

   ```powershell
   netdom trust example.local /domain:partner.local /quarantine:yes
   ```

3. Use selective authentication, so that the partner can reach only the servers you choose.
4. Remove SID History at the end of a migration.
5. Remove unused SQL links. The others use an account with few rights, and never an administrator. Keep xp_cmdshell off.

   ```powershell
   EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
   EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;
   ```


**What can break** SID filtering stops access that depends on SID History, so finish the migration first. A report or a nightly job may use a SQL link. To go back, use the same command with /quarantine:no, for a limited time.

**How to prove it is closed**

- Run the check again and compare with the signed list of trusts.
- With an account of the partner domain, try to reach a server that is not allowed. It must be refused.

**Who decides** IT manager and database owners. Which partners can connect, for what and until when.

## 4. The detection

Logs needed: Audit "Authentication Policy Change" and "User Account Management" on domain controllers. SQL Server writes event 15457 in the Application log.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [New Trust Created With Another Domain](rules/new-trust-created.yml) | high | 1 |
| [SID History Added To An Account](rules/old-identity-added-to-account.yml) | high | 1 |
| [SQL Server Command Shell Setting Changed](rules/sql-command-shell-changed.yml) | medium | 3 |

**What you need to see it**

- **Already there:** SQL Server writes event 15457 in the Application log, when SQL logging is on.
- **Turn on:** Authentication Policy Change and User Account Management on domain controllers.

**What you will not see:** The use of an existing link by an attacker who already controls the other side. The two domains of the same forest have no real border between them: the forest is the border.

## References

- [Security considerations for trusts, Microsoft](https://technet.microsoft.com/library/cc755321.aspx)
- [SID filtering on external trusts, Microsoft](https://technet.microsoft.com/library/cc794757.aspx)
