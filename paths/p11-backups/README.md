# Path 11. Backups can be reached from the domain

**Start here.** This is one of the six paths to close first.

## 1. The attack

> In the threat model, this path protects your ability to recover (the backups).

**What the threat actor wants.** He has two reasons to look for them. A backup of a domain controller contains all the passwords, so it is as good as the server. And before ransomware, he deletes the backups, because a company that can restore has less reason to pay.

ATT&CK: [T1003.003 NTDS](https://attack.mitre.org/techniques/T1003/003/), [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Read the date of the last backup of Active Directory, and who can make or restore one.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Back up at least two domain controllers, with the system state, every day.
2. Keep one copy that the domain cannot reach: offline, or on a storage where nobody can delete before a date.
3. Give the backup platform its own accounts, not joined to the domain, with a second factor.
4. Encrypt the backups of domain controllers and limit who can restore them. Whoever can restore one can read all the passwords.
5. Restore the domain in an isolated network once a year, with a clock. Microsoft publishes the complete procedure.

**What can break** Separate accounts for backup make daily work slower. The offline copy needs someone to check it. The first restoration test often fails, and this is exactly why you do it.

**How to prove it is closed**

- With a domain admin account, try to delete a backup. It must fail.
- Write down how long the last full restoration took. If nobody knows, this path is open.

**Who decides** Management and the backup owner. How many hours the company can live without its directory. This number decides the budget for backup.

## 4. The detection

Logs needed: Audit "Process Creation" with the command line, on domain controllers and backup servers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Backups Or Shadow Copies Deleted](rules/backups-deleted.yml) | high | 7 |
| [Copy Of The Domain Database Created](rules/domain-database-copied.yml) | high | 3 |

**What you need to see it**

- **Already there:** Nothing. The command line is not logged by default.
- **Turn on:** Process Creation (4688) with the command line, on domain controllers and backup servers.
- **Install:** Or install Sysmon (event 1).

**What you will not see:** A copy made from the virtualisation platform or directly from the storage. Protect these consoles as domain level systems and send their logs to your platform.

## References

- [Active Directory forest recovery guide, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide)
- [Determine how to recover the forest, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-determine-how-to-recover)
