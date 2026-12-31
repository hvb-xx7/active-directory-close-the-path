# Path 6. Passwords are written in scripts and shared folders

## 1. The attack

> In the threat model, this path protects passwords left in files.

**What the threat actor wants.** He reads what everyone can read. The SYSVOL and NETLOGON folders are open to all domain users, and they often contain old scripts. Before 2014, Group Policy could also store a password in a file, with a key that is public. The update stopped new ones, but the old files are still there.

ATT&CK: [T1552.006 Group Policy Preferences](https://attack.mitre.org/techniques/T1552/006/), [T1552.001 Credentials In Files](https://attack.mitre.org/techniques/T1552/001/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Search SYSVOL for old policy passwords, and for scripts that seem to contain one. The script shows only the file and the line number, never the password.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Change the password first. Consider it known, because every user could read it.
2. Delete the Group Policy setting that contains it, in the policy editor, then check that the file is gone.
3. Replace the need. LAPS for local administrators (path 1), a gMSA for services (path 4), a password vault for the rest.
4. Do the same search on the shared folders of IT, then on the others.

**What can break** A scheduled task or a mapped drive may still use the old password. Search for the account in event 4625 after the change to find what was forgotten.

**How to prove it is closed**

- Run the check again. It should return nothing.
- Check that the old password no longer works.

**Who decides** System administrators. Where passwords can be stored from now on, and who gives access to the vault.

## 4. The detection

Logs needed: Audit "Process Creation" with the command line, or Sysmon event 1.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Command Line Search For Passwords In Group Policy Files](rules/search-for-policy-passwords.yml) | high | 1 |

**What you need to see it**

- **Already there:** Nothing. The command line of a process is not logged by default.
- **Turn on:** Process Creation (4688) with the command line included, in Group Policy.
- **Install:** Or install Sysmon (event 1), which records the same thing.

**What you will not see:** Someone opening the file directly, or searching from a machine you do not control. A better trap is to leave a fake password of a decoy account in a script, and to alert when this account tries to log on.

## References

- [MS14-025, Group Policy Preferences passwords, Microsoft](https://support.microsoft.com/kb/2962486)
- [Required actions for MS14-025, CISA](https://www.cisa.gov/news-events/alerts/2015/08/07/required-group-policy-preference-actions-microsoft-security-bulletin)
