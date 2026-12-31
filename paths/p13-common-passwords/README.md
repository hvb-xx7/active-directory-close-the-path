# Path 13. Common passwords, and remote access without a second factor

**Start here.** This is one of the six paths to close first.

## 1. The attack

> In the threat model, this path protects the front door (authentication).

**What the threat actor wants.** He tries one common password on every account, then waits, then tries another. Each account sees only one failure, so nothing is locked. With one hundred users, a password like the company name and the year has a good chance to work. If the VPN or the email asks for nothing else, he is inside. In an audit, the password of a senior executive was set to never expire and the VPN asked for no second factor. The account was used in a real attack to enter by the VPN and execute code.

ATT&CK: [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/), [T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Read the password policy and list the accounts that escape it.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Ask for a second factor on everything open to the internet: VPN, email, remote desktop and cloud. Start with the administrators.
2. Refuse common passwords and the name of the company. Microsoft Entra Password Protection does this on domain controllers. Check the licence it needs.
3. Give administrators a stronger policy than users.

   ```powershell
   New-ADFineGrainedPasswordPolicy -Name "Admins" -Precedence 10 `
     -MinPasswordLength 16 -ComplexityEnabled $true -PasswordHistoryCount 24 `
     -LockoutThreshold 10 -LockoutDuration 00:15:00 `
     -LockoutObservationWindow 00:15:00 -ReversibleEncryptionEnabled $false
   Add-ADFineGrainedPasswordPolicySubject -Identity "Admins" -Subjects "ADM-Accounts"
   ```

4. Review the passwords that never expire, starting with executives and administrators. NIST no longer asks for periodic changes, so the date alone is not the problem. Change the ones that are old, short or known, and add the second factor.
5. Correct the accounts that do not need a password at all.

   ```powershell
   Set-ADUser example1 -PasswordNotRequired $false
   ```


**What can break** A lockout limit that is too low lets an attacker block the whole company on purpose. Change the values step by step and warn the support team. Without a second factor, a longer password helps but does not solve the problem.

**How to prove it is closed**

- Try to connect to the VPN and email from outside with only a password. It must fail.
- Try to set a password with the name of the company. It must be refused.

**Who decides** Management and the security team. Remote access without a second factor is closed for everyone, including directors and suppliers.

## 4. The detection

Logs needed: Audit "Kerberos Authentication Service" on domain controllers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Password Spraying Against Many Accounts With Kerberos](rules/kerberos-password-spraying.yml) | high | 70 |

**What you need to see it**

- **Already there:** Kerberos Authentication Service (4768) is on by default on domain controllers.
- Nothing else to turn on or install.

**What you will not see:** Attempts by NTLM (events 4625 and 4776), attempts on your cloud accounts, and an attacker who tries one account per hour. The first two need their own rules. The last one is the reason why the second factor comes first.

## References

- [Microsoft Entra Password Protection for AD DS, Microsoft](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-password-ban-bad-on-premises)
- [SP 800-63B-4, passwords, NIST](https://pages.nist.gov/800-63-4/sp800-63b/authenticators)
- [Event 4771, Microsoft](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771)
