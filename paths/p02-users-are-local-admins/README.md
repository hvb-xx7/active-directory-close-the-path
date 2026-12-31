# Path 2. Normal users are administrators of their PC

## 1. The attack

> In the threat model, this path protects the local credentials on every PC.

**What the threat actor wants.** A user opens a bad file. If this user is an administrator, the attacker is an administrator too. He can stop protections, read the credentials left in memory and prepare the next step, without needing any other weakness.

ATT&CK: [T1078.002 Domain Accounts](https://attack.mitre.org/techniques/T1078/002/), [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List the members of the local Administrators group on a set of machines.

```powershell
.\check.ps1 -ComputerName PC001, PC002
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Write the list of who needs these rights, and why. Most of the time it is one application.
2. Give these people a second account for the installation tasks, or use a tool that raises rights for one program only. For support teams, PowerShell JEA can allow a few commands without giving the full administrator right.
3. Control the group by Group Policy: Computer Configuration, Preferences, Control Panel Settings, Local Users and Groups. Update "Administrators (built-in)", delete all member users and groups, then add only the approved ones.
4. Apply it department by department, and check the result on one machine with gpresult /h report.html.

**What can break** Old business applications may refuse to start. Often the application only needs to write in one folder, and a permission on this folder is enough. To go back, unlink the policy and put the user back for that machine only, with an end date.

**How to prove it is closed**

- Run the check again on the same machines.
- Log on as a normal user and try to install a program. Windows must ask for another account.

**Who decides** IT manager and department heads. Which people keep these rights, for which application and until when.

## 4. The detection

Logs needed: Audit "Security Group Management" on workstations and servers. Without event collection from workstations, you will not see it.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Member Added To The Local Administrators Group](rules/member-added-to-local-administrators.yml) | medium | 5 |

**What you need to see it**

- **Already there:** Security Group Management (4732) is on by default; a change to a local group is written on the machine itself.
- **Turn on:** Forward the workstation logs, or a local-group change never reaches your SIEM.

**What you will not see:** A user added and removed between two collections if the machine never sends its logs.

## References

- [Event 4732, Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732)
- [Least-privilege administrative models, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models)
