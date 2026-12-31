# Path 12. Nobody watches the logs, and there is no recovery plan

## 1. The attack

> In the threat model, this path protects your visibility and your recovery plan.

**What the threat actor wants.** Time. If nobody looks, he can try again tomorrow. He may also turn off the audit or clear the logs, and a company that keeps them only on the server will never know what happened.

ATT&CK: [T1685.001 Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001/), [T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Read the audit settings and the size of the Security log on each domain controller.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Turn on the audit settings listed at the beginning of this guide, by a policy on the Domain Controllers OU.
2. Increase the Security log, so that it keeps several days if the collection stops.

   ```powershell
   wevtutil sl Security /ms:4294967296
   ```

3. Send the logs to a platform whose administrators are not the domain administrators.
4. Give each alert an owner, a first action and a time. An alert without an owner is only storage.
5. Create decoys: a service account that nobody uses, a fake administrator, a password left in a script. Any use of them is suspicious.
6. Write the recovery plan on paper: who decides, who to call, where the offline backup is, and how people talk when email is down.

**What can break** More audit means more storage. Start with domain controllers and the events of this guide.

**How to prove it is closed**

- Clear the log of a test server and count the minutes until someone calls you.
- Do a one-hour exercise with management: the domain is lost on a Friday evening, who does what?

**Who decides** Management and the security team. Who answers at night. If the answer is nobody, management should know it and accept it in writing.

## 4. The detection

Logs needed: Audit "Audit Policy Change" on all servers. Events 1102 and 4719 are in the Security log.

| Rule | Level | Events found in the test |
| --- | --- | :-: |
| [Audit Policy Reduced](rules/audit-policy-reduced.yml) | high | 30 |
| [Security Log Cleared](rules/security-log-cleared.yml) | high | 69 |

**What you need to see it**

- **Already there:** Event 1102 (log cleared) and 4719 (audit policy changed) are in the Security log without any setting.
- **Turn on:** Forward these from all servers.

**What you will not see:** An agent that stops sending without any other sign. Add an alert when a domain controller has been silent for 15 minutes.

## References

- [Events to monitor, Microsoft](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor)
- [Logging in an Active Directory environment (in French), ANSSI](https://cyber.gouv.fr/sites/default/files/2022/01/anssi-guide-recommandations_securite_journalisation_systemes_microsoft_windows_environnement_active_directory.pdf)
