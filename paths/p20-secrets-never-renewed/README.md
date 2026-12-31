# Path 20. The most sensitive secret of the domain is never renewed

## 1. The attack

> In the threat model, this path protects the key behind every Kerberos ticket (krbtgt).

**What the threat actor wants.** Every Kerberos ticket in the domain is secured with the key of the account krbtgt. If its secret was copied once, the attacker can create tickets for any user, for as long as the secret stays the same. In many domains, it has not changed since the installation.

ATT&CK: [T1558.001 Golden Ticket](https://attack.mitre.org/techniques/T1558/001/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Read the date of the last change.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Check that all domain controllers replicate without error.

   ```powershell
   repadmin /replsummary
   ```

2. Change the password of krbtgt in Active Directory Users and Computers. The value you type is not important, because Windows generates a strong one.
3. Wait at least 10 hours, or longer if your tickets live longer. Check the replication, then change it a second time. The domain remembers two passwords, so one change is not enough.
4. Put it in the calendar. Twice a year is a reasonable rhythm, and also when a domain administrator leaves in bad conditions.
5. Do the same with the passwords of the built-in Administrator and of the recovery account (DSRM).

**What can break** Two changes too close together disconnect users and services, because their tickets are no longer accepted. After a confirmed compromise you may accept this effect, but do it inside a complete recovery plan. There is no way back.

**How to prove it is closed**

- The date must be recent and the replication without error.
- Some non-Windows systems keep old tickets. Check them on the day after.

**Who decides** IT manager. The date of the change is announced to the application owners, like any other maintenance.

## 4. The detection

**What you need to see it**

- **Already there:** Nothing you can trust. A forged ticket looks like a real one.
- **Install:** A dedicated product such as Defender for Identity looks for it; the regular key change limits how long a stolen copy can be used.

**What you will not see:** A forged ticket looks like a real one, and I have no simple rule that I trust, so I publish none. Products such as Defender for Identity look for it. The regular change of the secret limits how long a stolen copy can be used.

## References

- [Reset the krbtgt password, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)
- [Reset the krbtgt password twice, CISA](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0050)
