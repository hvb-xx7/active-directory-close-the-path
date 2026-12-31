# Path 8. Old permissions were given and nobody removed them

## 1. The attack

> In the threat model, this path protects the permissions inside the directory.

**What the threat actor wants.** He looks for permissions, not groups. A user who can change the password of an administrator, or modify a Group Policy linked to the domain controllers, is an administrator without the title. These rights were often given during a project ten years ago.

ATT&CK: [T1222.001 Windows Permissions](https://attack.mitre.org/techniques/T1222/001/), [T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/), [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List who can modify the domain, the template of protected accounts (AdminSDHolder), the domain controllers OU and every Group Policy.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Export the result and keep it as your reference. The next review will only look at the differences.
2. For each unknown name, find the project or the person. Remove the permission in the Security tab, one at a time.
3. In the Group Policy console, open the Delegation tab of each policy linked to the domain or to the domain controllers. Only domain administrators should be able to edit it.
4. Treat AdminSDHolder as critical. Windows copies its permissions to all protected accounts, so one bad line there comes back even after you clean the accounts.

**What can break** Identity tools, Exchange and support teams use delegated permissions. Check with their owners before removing anything. To go back, use the export to put the same line back.

**How to prove it is closed**

- Run the check again. The result must match the approved list.
- With an old project account, try to change the password of a test administrator. It must be refused.

**Who decides** IT manager. Who can approve a new delegation, and who reviews them every six months.

## 4. The detection

Logs needed: Audit "Directory Service Changes" on domain controllers. Event 5136 also needs an audit entry on these objects.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Permissions Changed On A Sensitive Active Directory Object](rules/sensitive-permissions-changed.yml) | high | 13 |

**What you need to see it**

- **Already there:** Nothing specific by default.
- **Turn on:** Directory Service Changes (5136), plus an audit entry on AdminSDHolder and the objects you care about.

**What you will not see:** A permission given on a single user or computer. The volume is too high to alert on all of them. A tool such as BloodHound, used by the defender, shows these paths well.

## References

- [Protected accounts, AdminSDHolder and SDProp, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
- [Event 5136, Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
