# Path 9. The certificate service is badly configured

**Start here.** This is one of the six paths to close first.

## 1. The attack

> In the threat model, this path protects identity itself, through certificates.

**What the threat actor wants.** A certificate can replace a password. If a template lets the user choose the name written on the certificate, he asks for one in the name of an administrator and connects as him. A certificate also stays valid when the password of the account is changed.

ATT&CK: [T1649 Steal or Forge Authentication Certificates](https://attack.mitre.org/techniques/T1649/), [T1557.001 Name Resolution Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

List published templates where the requester chooses the name, without approval, for a certificate that can be used to log on.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Stop publishing the templates that nobody uses. This alone removes a large part of the problem.
2. On the others, in the Subject Name tab, choose "Build from this Active Directory information". If the requester must supply the name, ask for the approval of a certificate manager.
3. Limit who can request each template. "Domain Users" and "Authenticated Users" should not be able to request a sensitive one.
4. If web enrollment is installed, remove it, or allow only HTTPS with Extended Protection and refuse NTLM.
5. Treat the certificate server as a domain level machine, with the same administrators and the same backup rules as a domain controller.

**What can break** Wi-Fi, VPN, web servers and phones may depend on a template. Look at the certificates issued during the last months before changing one. Duplicate the template, correct the copy and move the users, so that you can go back.

**How to prove it is closed**

- Run the check again. It should return nothing, or only templates with approval.
- With a normal user, request a certificate in the name of a test account. It must be refused or wait for approval.

**Who decides** IT manager and the owner of the certificate service. Which certificates can be requested without a human approval.

## 4. The detection

Logs needed: Audit "Certification Services" on the certificate server, and turn on the audit options of the authority itself. Event 39 is in the System log of domain controllers.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Certificate Refused Or Weakly Linked To An Account](rules/certificate-not-linked-to-account.yml) | medium | 1 |
| [Certificate Requested With A Name Chosen By The Requester](rules/certificate-requested-with-chosen-name.yml) | high | 2 |

**What you need to see it**

- **Already there:** Event 39 in the System log of domain controllers is written without any setting.
- **Turn on:** Certification Services auditing, and the certificate authority's own audit options in its properties.

**What you will not see:** A certificate stolen from a machine and used later. In the investigation, list the certificates issued to the account and revoke them, because changing the password is not enough.

## References

- [Certificate posture assessments, Microsoft](https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/certificates)
- [How two real intrusions used the certificate service, Microsoft, October 2026](https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/)
- [Certificate-based authentication changes, KB5014754, Microsoft](https://support.microsoft.com/help/5014754)
