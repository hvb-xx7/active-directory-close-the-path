# Close the Path

A practical guide to protect Active Directory, one weakness at a time.

An attacker rarely reaches the domain in one step. He starts with one ordinary computer, finds a stronger account, and continues. Each weakness that helps him is a **path**. This repo shows how to close them.

I built it from my notes for CRTP and CRTE, read again from the side of the defender.

![The road from one computer to the domain](images/road.png)

## Start here

1. Read the [PDF guide](guide/Close-the-Path-v1.pdf). It explains everything in order, with a small glossary.
2. Open a path below and run its check. The checks only read, they change nothing.
3. Close the paths that are open in your domain, starting with the ones marked "first".

Work only on a domain you are responsible for, and test in a lab before.

Each path has two phases: an **audit** that only reads, and a **remediation** that changes the domain. The suggested way to work is to run all the audits first and collect the findings, then do the remediation as a planned change for the domain owner, in a lab first.

## How to run the checks

The checks are PowerShell. Run them on a Windows machine joined to the domain, from a PowerShell window opened as administrator. A normal domain account can read most of what they need, and a few need an account that can read the whole directory.

They use the ActiveDirectory module, which comes with the Remote Server Administration Tools (RSAT). On Windows 10 and 11, add "RSAT: Active Directory Domain Services and Lightweight Directory Services Tools" under Settings, Apps, Optional features. On a server, run `Install-WindowsFeature RSAT-AD-PowerShell`.

To run one check, open the path folder and run its script. The first line of the script says what it does.

```powershell
cd paths/p01-shared-local-admin
.\check.ps1
```

Some checks look at other machines and take a list of names, for example `.\check.ps1 -ComputerName PC001, PC002`.

**How to read the result.** Each check prints what is wrong, not what is right. If it prints a list, those are the things to look at. If it prints nothing, or an empty list, that path looks clean. A few checks print every member of a group, such as the local administrators, and there you read the list and decide what should not be there.

The checks only read. They change nothing, so they are safe on a live domain. The commands that change the domain are in the remediation part of each path, for the domain owner to run in a lab first.

## It is mostly configuration

Nineteen of the 20 paths are a setting, a right or a habit. Only one depends on a missing update. So the repo starts with the [design](design/): which architecture to choose (levels, red forest, access planes) and how to build it, so that the misconfiguration does not come back.

![The target design](images/target.png)

## How each path is organised

Each path is shown in four parts, with the audit before the changes on purpose:

1. **The attack** - what a threat actor wants here, and the technique they use (with the MITRE ATT&CK link). No attack commands.
2. **The audit (read-only)** - a check that tells you if you are exposed. It changes nothing and is safe on a live domain.
3. **The remediation (changes)** - the steps that close it, for the domain owner to make, in a lab first.
4. **The detection** - the logs and a tested Sigma rule, so your SOC sees an attempt.

## The threat model

![What you protect and the boundaries around it](images/threat-model.png)

Start from what you protect (the domain controllers, the directory and its signing key, the privileged accounts), then the boundaries an attacker must cross, and for each weakness: how it is designed out and how it is detected. The full model is in [threat-model/](threat-model/).

## Who this helps

- **Management and risk:** a plain threat model of your Active Directory, and a short list of decisions.
- **IT and architects:** a target design and the steps to build it.
- **The SOC:** detections that were tested on real attack recordings.
- **Auditors:** a read-only check for every weakness.

## The paths

| Path | Weakness | First | Sigma rules |
| :-: | --- | :-: | :-: |
| 1 | [All computers have the same local admin password](paths/p01-shared-local-admin/) | yes | 2 |
| 2 | [Normal users are administrators of their PC](paths/p02-users-are-local-admins/) |  | 1 |
| 3 | [Old network protocols are still active](paths/p03-old-network-protocols/) |  | 0 |
| 4 | [Service accounts have weak passwords that never change](paths/p04-weak-service-accounts/) | yes | 2 |
| 5 | [Domain admins log on to ordinary PCs](paths/p05-admins-on-ordinary-pcs/) | yes | 2 |
| 6 | [Passwords are written in scripts and shared folders](paths/p06-passwords-in-files/) |  | 1 |
| 7 | [Too many people control the domain](paths/p07-too-many-domain-admins/) |  | 1 |
| 8 | [Old permissions were given and nobody removed them](paths/p08-forgotten-permissions/) |  | 1 |
| 9 | [The certificate service is badly configured](paths/p09-certificate-service/) | yes | 2 |
| 10 | [Domain controllers are not patched, or do other jobs](paths/p10-domain-controllers/) |  | 1 |
| 11 | [Backups can be reached from the domain](paths/p11-backups/) | yes | 2 |
| 12 | [Nobody watches the logs, and there is no recovery plan](paths/p12-logs-and-recovery-plan/) |  | 2 |
| 13 | [Common passwords, and remote access without a second factor](paths/p13-common-passwords/) | yes | 1 |
| 14 | [A Kerberos protection was switched off on some accounts](paths/p14-preauth-switched-off/) |  | 2 |
| 15 | [Any user can add computers to the domain](paths/p15-anyone-can-add-computers/) |  | 1 |
| 16 | [Some servers can act in the name of other users](paths/p16-delegation/) |  | 2 |
| 17 | [Some accounts can copy all the passwords](paths/p17-right-to-copy-passwords/) |  | 1 |
| 18 | [Links to other domains and SQL servers are not controlled](paths/p18-links-to-other-domains/) |  | 3 |
| 19 | [The link with the cloud is badly protected](paths/p19-link-with-the-cloud/) |  | 0 |
| 20 | [The most sensitive secret of the domain is never renewed](paths/p20-secrets-never-renewed/) |  | 0 |

Each folder is in four parts: the attack, the audit (read-only), the remediation (changes), and the detection.

![Map of the 20 paths](images/map.png)

## The rules

There are 27 Sigma rules. Each one was run against more than 1,600 public recordings of real attacks (EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, Hayabusa, and the SigmaHQ test logs), and kept only if it fired on a recording of the technique it targets. [tools/results.txt](tools/results.txt) shows which recording each rule matched; [tools/](tools/) repeats the test, and [pipelines/my-domain.yml](pipelines/my-domain.yml) adds your own account and machine names.

A test like this does not measure false alerts. Try each rule on your own logs first.

## Where the content comes from

- **The detections** were checked on more than 1,600 public recordings of real attacks. All 27 rules fired on the technique they target, and you can repeat the test yourself.
- **The attacks, the checks and the fixes** come from Microsoft, MITRE and CISA documentation, and from my CRTP and CRTE notes.
- **Next:** results from my own lab, added path by path.

## Related work

Active Directory hardening is well-covered ground, and this repo stands beside good existing work rather than replacing it:

- [HardenAD](https://github.com/LoicVeirman/HardenAD): CIS-benchmark hardening with remediation scripts and reporting.
- [AD-Hardening-Playbook](https://github.com/pslorenz/AD-Hardening-Playbook): a misconfiguration catalogue with a per-finding template close to the one used here.
- [Detecting and mitigating Active Directory compromises](https://www.cyber.gov.au/resources-business-and-government/maintaining-devices-and-systems/system-hardening-and-administration/system-hardening/detecting-and-mitigating-active-directory-compromises): the joint agency guidance this guide builds on.

What Close the Path adds on top: a target architecture and a threat model, Sigma rules tested on public attack recordings, and a named owner (who decides) for each change.

## Related

For the detection side in more depth, starting with discovery: [AD-Detection-Engineering](https://github.com/hvb-xx7/AD-Detection-Engineering).

## Not in this repo

No attack commands and no attack tools. Each page links to MITRE ATT&CK for the details of a technique.
