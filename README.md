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

## It is mostly configuration

Nineteen of the 20 paths are a setting, a right or a habit. Only one depends on a missing update. So the repo starts with the [design](design/): which architecture to choose (levels, red forest, access planes) and how to build it, so that the misconfiguration does not come back.

![The target design](images/target.png)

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

Each folder answers the same questions: what the attacker wants, how to check, how to close, what can break, how to prove it, how to detect it, and who decides.

![Map of the 20 paths](images/map.png)

## The rules

There are 27 Sigma rules. Each one was run on public recordings of real attacks, and kept only if it found something. See [tools/](tools/) to repeat the test, and [pipelines/my-domain.yml](pipelines/my-domain.yml) to add your own account and machine names.

A test like this does not measure false alerts. Try each rule on your own logs first.

## Related

For the detection side in more depth, starting with discovery: [AD-Detection-Engineering](https://github.com/hvb-xx7/AD-Detection-Engineering).

## Not in this repo

No attack commands and no attack tools. Each page links to MITRE ATT&CK for the details of a technique.
