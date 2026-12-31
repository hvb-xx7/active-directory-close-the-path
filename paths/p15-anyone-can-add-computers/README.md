# Path 15. Any user can add computers to the domain

## 1. The attack

> In the threat model, this path protects who is allowed to join the domain.

**What the threat actor wants.** By default, every domain user can create up to ten computer accounts. The attacker does not need a real computer. He creates an account that he controls, with a password that he knows, and uses it as a tool in other attacks.

ATT&CK: [T1136.002 Domain Account](https://attack.mitre.org/techniques/T1136/002/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Read the limit, and list the computers that were created this way.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Create a group for the people who really join computers, and delegate to it the creation of computer objects in the right OU only.
2. Set the limit to zero.

   ```powershell
   Set-ADDomain -Identity example.local -Replace @{'ms-DS-MachineAccountQuota' = '0'}
   ```

3. In the Default Domain Controllers Policy, replace "Authenticated Users" by your group in "Add workstations to domain".
4. Review the computers found by the check. Delete the ones that nobody recognises after investigation.

**What can break** The deployment tool or the support team may use this right without knowing it. Give them the delegation before setting the limit to zero. To go back, set the value to 10.

**How to prove it is closed**

- With a normal user account, try to join a test machine. It must be refused.
- Run the check again. The limit is 0 and no new computer appears.

**Who decides** IT manager. Which team can add a machine to the domain.

## 4. The detection

Logs needed: Audit "Computer Account Management" on domain controllers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Computer Account Created With The Default User Quota](rules/computer-created-with-user-quota.yml) | medium | 1 |

**What you need to see it**

- **Already there:** Computer Account Management (4741) is on by default on domain controllers.
- Nothing else to turn on or install.

**What you will not see:** A computer created by an account that has a delegated permission. Review the members of this group every quarter.

## References

- [Default limit to the number of workstations a user can join, Microsoft](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain)
