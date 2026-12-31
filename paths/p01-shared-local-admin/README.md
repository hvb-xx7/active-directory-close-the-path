# Path 1. All computers have the same local admin password

**Start here.** This is one of the six paths to close first.

## 1. The attack

> In the threat model, this path protects the local credentials on every PC.

**What the threat actor wants.** He has administrator rights on one PC and wants the next one. If every machine was installed from the same image, the local Administrator password is the same everywhere. One stolen password, or even its hash, opens all of them.

ATT&CK: [T1078.003 Local Accounts](https://attack.mitre.org/techniques/T1078/003/), [T1550.002 Pass the Hash](https://attack.mitre.org/techniques/T1550/002/), [T1021.002 SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List the computers that have no password managed by LAPS.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Prepare the domain. The first command runs once for the forest and cannot be undone, so plan it as a schema change.

   ```powershell
   Update-LapsADSchema
   Set-LapsADComputerSelfPermission -Identity "OU=Workstations,DC=example,DC=local"
   ```

2. Check who can already read the passwords. Only SYSTEM and Domain Admins should appear.

   ```powershell
   Find-LapsADExtendedRights -Identity "OU=Workstations,DC=example,DC=local"
   ```

3. Give read access to one support group, and nobody else.

   ```powershell
   Set-LapsADReadPasswordPermission -Identity "OU=Workstations,DC=example,DC=local" `
     -AllowedPrincipals @("EXAMPLE\LAPS-Readers")
   ```

4. Turn it on by Group Policy: Computer Configuration, Administrative Templates, System, LAPS. Set the backup directory to Active Directory.
5. Stop local administrators from connecting over the network. In User Rights Assignment, add "Local account and member of Administrators group" to "Deny access to this computer from the network".

**What can break** Scripts, backup or support tools that use the shared password will stop. Look for them before, and start with ten machines. Do not deny all local accounts, because Windows clusters use a local account that is not an administrator. To go back, unlink the policy. The password already stored in Active Directory stays readable.

**How to prove it is closed**

- Run the check again. The list should be empty, or contain only the exceptions you signed.
- On one machine, look for event 10018 in the LAPS log. It confirms that the password was updated in Active Directory.
- From another PC, try to connect with the local administrator account. It must be refused.

**Who decides** IT manager. Who can read these passwords, and what the support team does when a PC is offline.

## 4. The detection

Logs needed: Audit "Logon" on workstations and servers. The second rule needs Sysmon.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Built-in Administrator Account Used Over The Network With NTLM](rules/builtin-admin-used-over-network.yml) | medium | 6 |
| [Remote Restriction Of Local Administrators Removed](rules/local-admins-allowed-remotely.yml) | high | 1 |

**What you need to see it**

- **Already there:** Logon events (4624) are on by default on workstations and servers.
- **Turn on:** Forward the workstation and server logs to your SIEM, or these events stay only on the machine.
- **Install:** The second rule (a local account used over the network, seen with Sysmon) needs Sysmon on the endpoints.

**What you will not see:** A local account with another name, used over the network. LAPS makes this much less useful for the attacker, but the rule only looks at the built-in account.

## References

- [Get started with Windows LAPS and Active Directory, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-scenarios-windows-server-active-directory)
- [Blocking remote use of local accounts, Microsoft](https://learn.microsoft.com/en-us/archive/blogs/secguide/blocking-remote-use-of-local-accounts)
