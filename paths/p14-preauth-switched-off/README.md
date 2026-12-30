# Path 14. A Kerberos protection was switched off on some accounts

## 1. The attack

> In the threat model, this path protects the front door (authentication).

**What the threat actor wants.** Normally, a user must prove that he knows the password before the domain controller answers. This proof is called pre-authentication. On some accounts it was switched off years ago for an old application. For these accounts, anyone can ask, and the answer contains something he can use to guess the password offline.

ATT&CK: [T1558.004 AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/)

## 2. The defence by design

**Am I exposed?** List the accounts where pre-authentication is off. The script only reads. It changes nothing.

```powershell
.\check.ps1
```

**How do I close it?**

1. For each account, find the application and test it with the protection on. Most of the time nobody remembers why it was changed.
2. Turn the protection on again, then change the password.

   ```powershell
   Set-ADAccountControl -Identity svc-old1 -DoesNotRequirePreAuth $false
   ```


**What can break?** A very old application or a non-Windows system may fail to authenticate. To go back, use the same command with $true, give the account a random password of 30 characters or more, and remove its rights.

**How do I prove it?**

- Run the check again. The list should be empty.
- Event 4768 for this account should show a pre-authentication type other than 0.

**Who decides?** Application owners. The owner of any exception, and its end date. This path is often closed in one afternoon.

## 3. The detection

Logs needed: Audit "Kerberos Authentication Service" and "User Account Management" on domain controllers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Kerberos Pre-Authentication Disabled On An Account](rules/preauthentication-disabled-on-account.yml) | high | 1 |
| [Kerberos Ticket Issued Without Pre-Authentication](rules/ticket-without-preauthentication.yml) | high | 5 |

**What you will not see:** Nothing important if both events are collected from all domain controllers. A missing domain controller is the usual gap.

## References

- [Set-ADAccountControl, Microsoft](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-adaccountcontrol)
- [Event 4768, Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
