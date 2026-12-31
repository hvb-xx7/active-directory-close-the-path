# Path 7. Too many people control the domain

## 1. The attack

> In the threat model, this path protects the membership of powerful groups.

**What the threat actor wants.** He only needs one of them. Domain Admins is the group everybody looks at, but others can reach the same power: Backup Operators can copy the database of passwords, and old Exchange groups or DnsAdmins can open the way to a domain controller. These groups are rarely reviewed.

ATT&CK: [T1078.002 Domain Accounts](https://attack.mitre.org/techniques/T1078/002/), [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List every member of the powerful groups, including members of members.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. For each member, write the reason. If nobody knows, disable the account and wait before deleting it.
2. Keep fewer than five people with domain rights, and no service account. This is the number Microsoft gives in its tier model.
3. Empty Schema Admins and Enterprise Admins. Add someone only for the time of a change.

   ```powershell
   Remove-ADGroupMember -Identity 'Schema Admins' -Members adm0-example1
   ```

4. Empty Account Operators, Server Operators, Print Operators and Backup Operators, unless a written reason exists. Delegate the exact task instead.
5. Keep the built-in Administrator account for emergencies, with its password in a safe.

**What can break** An old application may depend on a domain admin account. Find it with the logons of this account (event 4624) before removing the right. To go back, add the member again, with an end date.

**How to prove it is closed**

- Run the check again and compare with the signed list.
- Ask one removed person to try an operation on a domain controller. It must be refused.

**Who decides** Management and the IT manager. The list of people is signed by management every quarter. Seniority is not a reason to be on it.

## 4. The detection

Logs needed: Audit "Security Group Management" on domain controllers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Member Added To A Powerful Group](rules/member-added-to-powerful-group.yml) | high | 7 |

**What you need to see it**

- **Already there:** Security Group Management (4728, 4732) is on by default on domain controllers.
- Nothing else to turn on or install.

**What you will not see:** A person who has the same power without being in any group. This is the subject of paths 8, 9, 16 and 17. The recordings used for the test contain Backup Operators, DnsAdmins and Exchange groups, but no change of Domain Admins. The rule treats them in the same way.

## References

- [Active Directory tier model, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/tier-model)
- [Protected accounts and groups, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)
