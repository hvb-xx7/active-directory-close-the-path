# The design

Most of the 20 paths are configuration problems and not unknown vulnerabilities. If you correct only the setting, it often comes back. This page shows the design that removes the cause.

## Which architecture?

![Four designs: flat, levels, red forest and access planes](../images/designs.png)

| Design | What it is | When to use it |
| --- | --- | --- |
| Flat | One account for everything | Never. It is what you have when nobody decided. |
| Levels (tier model) | Three levels in one domain, separate accounts and workstations | The start for most companies |
| Red forest (ESAE) | A second forest for the administrators | Isolated networks. [Microsoft no longer recommends it by default](https://learn.microsoft.com/security/compass/esae-retirement). |
| Access planes | The levels, extended to the cloud | With Microsoft 365 or Azure, after the levels. [Microsoft model](https://learn.microsoft.com/en-us/security/compass/privileged-access-access-model). |

## The target

![The target design with the place where each path is closed](../images/target.png)

The numbers are the paths of this repo. The logs, the offline backup and the cloud administrators are outside the domain on purpose.

## Build it

These commands create the structure without blocking anybody. The policies are created but not linked, and the silo is in audit mode. Run them in a lab first, then with someone who knows your domain.

1. **Create a place for each level.** Block the inheritance of policies on the Admin OU, so that a policy made for users cannot change it. Then link to it the security policies that these machines need.

   ```powershell
   $d = (Get-ADDomain).DistinguishedName
   New-ADOrganizationalUnit -Name 'Admin' -Path $d
   foreach ($level in 'Domain', 'Server', 'Workstation') {
       New-ADOrganizationalUnit -Name $level -Path "OU=Admin,$d"
       New-ADOrganizationalUnit -Name 'Accounts' -Path "OU=$level,OU=Admin,$d"
       New-ADOrganizationalUnit -Name 'Machines' -Path "OU=$level,OU=Admin,$d"
   }
   Set-GPInheritance -Target "OU=Admin,$d" -IsBlocked Yes
   ```

2. **Create one group for each level, and the named accounts.** No shared account. The groups Level1-Admins and Level2-Admins become local administrators of the servers and of the PCs, by Group Policy.

   ```powershell
   New-ADGroup -Name 'Level1-Admins' -GroupScope Global -Path "OU=Accounts,OU=Server,OU=Admin,$d"
   New-ADGroup -Name 'Level2-Admins' -GroupScope Global -Path "OU=Accounts,OU=Workstation,OU=Admin,$d"
   ```

3. **Prepare the policies that refuse the higher level.** On PCs, refuse the domain administrators and Level1-Admins. On servers, refuse the domain administrators and Level2-Admins. Set the five "Deny" rights in User Rights Assignment, as in path 5.

   ```powershell
   New-GPO -Name 'Servers - refuse other levels'
   New-GPO -Name 'Workstations - refuse other levels'
   ```

4. **Prepare the domain workstation.** A new installation, encrypted, without email or web browsing, and updated first. Put it in the Machines OU of the domain level. Only the adm0 accounts can open a session on it.

5. **Link the policies to a test OU, then extend.** Before each step, look for services and tasks that use a domain administrator account. To go back, remove the link.

   ```powershell
   New-GPLink -Name 'Workstations - refuse other levels' -Target "OU=Test,$d"
   ```

6. **Add the domain administrators to a silo, in audit mode.** The silo says from which machines these accounts can log on. Without the option Enforce, it only writes events. The policy that supports claims and Kerberos armoring must be active on domain controllers and machines.

   ```powershell
   New-ADAuthenticationPolicy -Name 'Domain-Level' -UserTGTLifetimeMins 240
   New-ADAuthenticationPolicySilo -Name 'Domain-Level-Silo' `
     -UserAuthenticationPolicy 'Domain-Level' `
     -ComputerAuthenticationPolicy 'Domain-Level' `
     -ServiceAuthenticationPolicy 'Domain-Level'
   Set-ADAuthenticationPolicy -Identity 'Domain-Level' -UserAllowedToAuthenticateFrom `
     'O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == "Domain-Level-Silo"))'
   # Repeat for each adm0 account, each domain controller and each domain workstation
   Grant-ADAuthenticationPolicySiloAccess -Identity 'Domain-Level-Silo' -Account adm0-example1
   Set-ADAccountAuthenticationPolicySilo -Identity adm0-example1 `
     -AuthenticationPolicySilo 'Domain-Level-Silo'
   ```

7. **Enforce only when the audit is clean.** Read the log "Authentication Policy Failures" on the domain controllers for several weeks. Keep the emergency account outside the silo, and test it before you enforce.
