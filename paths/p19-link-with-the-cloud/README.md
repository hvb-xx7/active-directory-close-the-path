# Path 19. The link with the cloud is badly protected

## 1. The attack

> In the threat model, this path protects the link with the cloud.

**What the threat actor wants.** The server that synchronises your directory with Microsoft Entra holds an account that can often copy all the passwords. And if you use AD FS, whoever steals its signing certificate can create a valid session for any user, without a password and without a second factor.

ATT&CK: [T1556.007 Hybrid Identity](https://attack.mitre.org/techniques/T1556/007/), [T1606.002 SAML Tokens](https://attack.mitre.org/techniques/T1606/002/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Find the synchronisation accounts, the age of the single sign-on key, and the servers that hold these roles.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Move the Entra Connect server to the domain level: same administrators, same workstations and same backup rules as a domain controller.
2. Do not synchronise domain administrators to the cloud. Create cloud administrators that exist only there, with a strong second factor.
3. If you use seamless single sign-on, change its key every 30 days, as Microsoft advises. If nobody needs it, remove it.
4. If you use AD FS, protect its signing certificate with a hardware module, or plan to move the authentication to Entra.
5. Keep Entra Connect updated, and check the end of support of your version.

**What can break** If synchronisation stops, password changes no longer reach the cloud. Keep two cloud emergency accounts that do not depend on your domain, and test them every quarter.

**How to prove it is closed**

- With a server administrator account, try to log on to the synchronisation server. It must be refused.
- Check in Entra that no administrator role belongs to a synchronised account.

**Who decides** IT manager and the cloud owner. Who owns the link between the two worlds. In many companies, each team believes that it is the other one.

## 4. The detection

**What you need to see it**

- **Already there:** On the cloud side the Entra sign-in and audit logs record this; on the domain side the rules from paths 5 and 17 help.
- Nothing else to turn on or install.

**What you will not see:** I found no public recording to test a rule for this path, so I publish none. Two rules from other paths help: a domain administrator outside his level (path 5), and a copy of passwords from an unexpected account (path 17). For the cloud side, use the sign-in and audit logs of Entra.

## References

- [Seamless single sign-on, frequently asked questions, Microsoft](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-sso-faq)
- [Microsoft Entra Connect, frequently asked questions, Microsoft](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-faq)
- [Reset the seamless sign-on account, CISA](https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0092)
