# The threat model

Threat modeling is four plain questions:

1. What are we protecting?
2. Who would attack it, and what do they want?
3. How could they reach it?
4. What do we do, so that we would notice them and still recover?

This repo is one threat model for Active Directory. Each path is one entry in it.

![What you protect and the boundaries around it](../images/threat-model.png)

## What you protect (the crown jewels)

The domain controllers, the directory and its signing key (krbtgt), the privileged accounts, the backups, and the link with the cloud. Everything else is there to keep these safe.

## The model as a table

| What you protect | What the attacker wants | Paths | Designed out by | Seen by |
| --- | --- | --- | --- | --- |
| Credentials on a PC | Reuse one password on many PCs | [1](../paths/p01-shared-local-admin/), [2](../paths/p02-users-are-local-admins/), [3](../paths/p03-old-network-protocols/), [6](../paths/p06-passwords-in-files/) | LAPS, no admin for users, old protocols off | 4624, 4688, Sysmon 13 |
| The front door | Enter with a stolen or guessed password | [13](../paths/p13-common-passwords/), [14](../paths/p14-preauth-switched-off/) | Second factor, strong policy, pre-auth on | 4768, 4771 |
| Privileged credentials | Find an admin on a weak machine | [5](../paths/p05-admins-on-ordinary-pcs/), [7](../paths/p07-too-many-domain-admins/) | Separate tiers, fewer admins | 4624 off-tier, 4728, 4732 |
| Service accounts | Crack a service password offline | [4](../paths/p04-weak-service-accounts/) | gMSA, remove rights, AES only | 4769 with RC4 |
| Directory rights and identity | Hidden control, or a forged identity | [8](../paths/p08-forgotten-permissions/), [9](../paths/p09-certificate-service/), [16](../paths/p16-delegation/), [17](../paths/p17-right-to-copy-passwords/) | Clean permissions, safe templates, guarded replication | 5136, 4662, 4886, 4742 |
| Domain controllers | Take or bypass a controller | [10](../paths/p10-domain-controllers/), [15](../paths/p15-anyone-can-add-computers/) | Patch and isolate controllers, quota zero | 4741, DSRM change |
| Trust and cloud | Come in from a partner or the cloud | [18](../paths/p18-links-to-other-domains/), [19](../paths/p19-link-with-the-cloud/) | SID filtering, protect the sync server | 4706, sync misuse |
| Recovery and visibility | Blind you, then stop recovery | [11](../paths/p11-backups/), [12](../paths/p12-logs-and-recovery-plan/), [20](../paths/p20-secrets-never-renewed/) | Logs and backups outside the domain, rotate krbtgt | 1102, 4719 |

## The method, in short

This is the light version, enough for a real domain. The established methods are Microsoft STRIDE, the OWASP Threat Modeling guide, and MITRE ATT&CK for the techniques. Start from the asset, list the threats, choose the mitigation, and confirm you can detect it.

- STRIDE: https://learn.microsoft.com/azure/security/develop/threat-modeling-tool-threats
- OWASP Threat Modeling: https://owasp.org/www-community/Threat_Modeling
- MITRE ATT&CK: https://attack.mitre.org/
