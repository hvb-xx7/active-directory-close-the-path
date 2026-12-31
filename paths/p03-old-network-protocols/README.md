# Path 3. Old network protocols are still active

## 1. The attack

> In the threat model, this path protects credentials travelling on the network.

**What the threat actor wants.** He is on the network without a password. When a PC looks for a name that DNS does not know, old protocols (LLMNR and NetBIOS) ask all the neighbours. The attacker answers "it is me", and the PC sends him an authentication. He tries to guess the password from it, or passes it directly to another machine.

ATT&CK: [T1557.001 Name Resolution Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001/)

## 2. The audit (read-only)

This step only reads. It changes nothing, and is safe to run on a live domain.

Read the state of LLMNR, NetBIOS, SMB signing and NTLM on a machine.

```powershell
.\check.ps1
```

## 3. The remediation (changes)

These steps change the domain. They are for the domain owner to make, in a lab first, with the way back written down.

**How to close it**

1. Turn off LLMNR by Group Policy: Computer Configuration, Administrative Templates, Network, DNS Client. Enable "Turn off multicast name resolution".
2. Turn off NetBIOS over TCP/IP, with DHCP option 001 for Microsoft clients or in the network card settings.
3. Require SMB signing. Test with your storage and printers first.

   ```powershell
   Set-SmbServerConfiguration -RequireSecuritySignature $true
   Set-SmbClientConfiguration -RequireSecuritySignature $true
   ```

4. Refuse old NTLM: in Security Options, set "LAN Manager authentication level" to "Send NTLMv2 response only. Refuse LM & NTLM".

**What can break** Old printers, scanners and storage devices are the first to complain. Short names that were never in DNS will stop working, so correct DNS first. Each command above can be reversed with $false, and each policy can be unlinked.

**How to prove it is closed**

- Run the check on a sample of machines from every site.
- Ping a name that does not exist while capturing traffic on the same PC. No request should leave on UDP 5355 or UDP 137.

**Who decides** IT manager. The date after which a device that needs these protocols is replaced or isolated.

## 4. The detection

**What you need to see it**

- **Already there:** Nothing. Windows does not log the fake answer.
- **Install:** A network sensor such as Zeek or Suricata, to see the LLMNR and NetBIOS traffic on UDP 5355 and 137.

**What you will not see:** The fake answer itself. Windows does not log it, so I publish no rule for this path. A network sensor can see it. This is a good example of a path where the design has to do the work, because the detection will not.

## References

- [Control SMB signing behavior, Microsoft](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing)
- [NTLMv1 removal in Windows 11 24H2 and Server 2025, Microsoft](https://support.microsoft.com/help/5066470)
- [Ramping down NetBIOS and LLMNR, Microsoft](https://techcommunity.microsoft.com/blog/networkingblog/aligning-on-mdns-ramping-down-netbios-name-resolution-and-llmnr/3290816)
