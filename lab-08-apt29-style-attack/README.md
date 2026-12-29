# From a fake document to a second computer in 19 minutes

**Haris Ali** · 29 December 2026 · [PDF version](APT29-style-attack-investigation.pdf)

One double-click on a fake document gave an attacker a foothold in a Windows network. I used Windows event logs to follow them from that click to administrator rights, a second computer, a locked archive and an attempt to erase their tools.

## Case at a glance

**The question:** a user opened something that looked like a document. What did it really do, how far did the attacker get, and what needs fixing first?

| Question | Finding |
| --- | --- |
| User who opened it | `pbeesly` |
| First computer | SCRANTON |
| Second computer | NASHUA, reached with PsExec |
| Attacker addresses | 192.168.0.5 and 192.168.0.4 |
| Back doors | A fake Java service and a Startup shortcut |
| Files taken together | One password-protected archive on NASHUA |
| When | 1 May 2020, 22:55 to 23:21 log time (UTC-4) |

This was a guided training lab, not an incident at an employer. The evidence is a public set of Windows logs from the Security Datasets project. It records a simulation of the methods of APT29, a group linked to Russian intelligence. It is not a real APT29 attack.

Most of the evidence comes from Sysmon, a free Microsoft tool that records what programs do on a Windows computer. I searched it with SQL. I hid two passwords in the screenshots, because reports get shared.

## Attack timeline

| Log time (1 May 2020) | Computer | What happened |
| --- | --- | --- |
| 22:55:56 | SCRANTON | User opens the fake document |
| 22:56:00 | SCRANTON | First call to the attacker |
| 22:58:44 | SCRANTON | Administrator rights gained |
| 23:02:04 | SCRANTON | Fake document erased |
| 23:04:15 | SCRANTON | First of two back doors set |
| 23:05:16 | SCRANTON | Password store opened |
| 23:11:18 | SCRANTON | First PsExec try at NASHUA |
| 23:15:06 | NASHUA | NASHUA calls the attacker |
| 23:16:19 | NASHUA | Files locked in an archive |
| 23:17:41 | NASHUA | Last archive erased |

## Investigation, step by step

Steps 1 and 2 find the first program and map the attack. Steps 3 to 5 show what the attacker did on SCRANTON. Steps 6 and 7 follow them to NASHUA.

### Step 1: Find the first program

Sysmon event 1 records every program that starts. I searched for programs started from the `victim` folder.

```bash
python3 lab.py sql "SELECT EventTime, User, ParentImage, Image
  FROM apt29_day1 WHERE EventID='1'
  AND Image LIKE '%victim%'"
```

![One row: pbeesly started a file ending in cod.3aka3.scr from explorer.exe at 22:55:56](images/step1-fake-document.png)

- **A person opened it.** The parent is `explorer.exe`, the Windows desktop, which fits a double-click.
- **The name is a trick.** The odd symbols are a hidden character that makes Windows show the text after it backwards. The real name ends in `cod.3aka3.scr`, but the user saw `rcs.3aka3.doc`.
- **It is a program.** A `.scr` file is a screensaver, which Windows runs like any other program.

### Step 2: Map who it talked to

Sysmon event 3 records network connections. I grouped them by computer, program and address, for two suspicious addresses.

```bash
python3 lab.py sql "SELECT min(EventTime) first,
  substr(Hostname,1,8) host, Image, DestinationIp,
  DestinationPort, count(*) n FROM apt29_day1
  WHERE EventID='3'
  AND DestinationIp IN ('192.168.0.4','192.168.0.5')
  GROUP BY 2,3,4,5 ORDER BY 1"
```

![Six rows of connections, from SCRANTON at 22:56:00 to NASHUA at 23:15:06 and SCRANTON again at 23:21:31](images/step2-connections.png)

**What it showed:**

- **The fake document called out in four seconds.** It reached 192.168.0.5 on port 1234 at 22:56:00.
- **A second computer joined at 23:15:06.** On NASHUA, `python.exe` made 348 connections to 192.168.0.4. That is 19 minutes after the first click.
- **The location is a warning sign.** Python is not normally installed in `C:\Windows\Temp`.

### Step 3: Find the jump to administrator

The user started the program with normal rights. I looked for a registry change that controls what Windows runs when a folder is opened, then for the programs that followed.

```bash
python3 lab.py sql "SELECT EventTime, Image, TargetObject,
  substr(Details,1,60) d FROM apt29_day1
  WHERE EventID='13'
  AND TargetObject LIKE '%Folder%shell%open%command%'"
```

![Two registry changes by PowerShell at 22:58:18 and 22:58:30](images/step3-registry-change.png)

```bash
python3 lab.py sql "SELECT EventTime, ParentImage, Image
  FROM apt29_day1 WHERE EventID='1'
  AND (ParentImage LIKE '%sdclt.exe'
  OR ParentImage LIKE '%control.exe') ORDER BY 1"
```

![Two rows: sdclt.exe starts control.exe, then control.exe starts PowerShell one second later](images/step3-program-chain.png)

| Time | What happened |
| --- | --- |
| 22:58:18 | PowerShell set the folder command to run a hidden PowerShell |
| 22:58:30 | It added an empty `DelegateExecute` value, which makes Windows use that command |
| 22:58:43 | `sdclt.exe`, the Windows backup tool, started `control.exe` |
| 22:58:44 | `control.exe` started the attacker’s PowerShell |

**This is a UAC bypass.** UAC is the box that asks “Do you want to allow this app to make changes?” Windows lets `sdclt.exe` gain administrator rights without asking, so the attacker used it to start their own command.

### Step 4: Find the ways back in

An attacker wants to keep access after a restart. I checked for new services (event 7045) and new files in the Startup folder (event 11).

```bash
python3 lab.py sql "SELECT EventTime, ServiceName, ImagePath
  FROM apt29_day1 WHERE EventID='7045' ORDER BY 1"
```

![Five new services: one named Java Virtual Machine Support Service, then PSEXESVC four times](images/step4-services.png)

```bash
python3 lab.py sql "SELECT EventTime, Image, TargetFilename
  FROM apt29_day1 WHERE EventID='11'
  AND TargetFilename LIKE '%Programs%StartUp%'"
```

![One row: PowerShell created hostui.lnk in the shared Startup folder at 23:04:23](images/step4-startup-shortcut.png)

**What it showed:**

- **A fake Java service.** `javamtsup.exe` has a trusted-sounding name, but real Java does not normally run from `System32`.
- **A Startup shortcut.** `hostui.lnk` is in the shared Startup folder, so it runs when any user signs in.
- **Four `PSEXESVC` services.** These are not back doors. PsExec, a tool for running commands on another computer, leaves them behind. They led me to Step 6.

### Step 5: Check the password store

LSASS is the Windows program that holds sign-in secrets in memory. Sysmon event 10 records one program opening another, and how much access it was given.

```bash
python3 lab.py sql "SELECT EventTime, SourceImage, GrantedAccess
  FROM apt29_day1 WHERE EventID='10'
  AND TargetImage LIKE '%lsass.exe'
  AND SourceImage LIKE '%powershell%'"
```

![Four rows: PowerShell opened LSASS with access 0x1000 twice, then 0x1f3fff and 0x1fffff](images/step5-lsass.png)

| Access | Meaning | Concern |
| --- | --- | --- |
| `0x1000` | Ask basic questions about the program | Low |
| `0x1f3fff` | Almost full access, including reading memory | High |
| `0x1fffff` | Full access, including reading memory | High |

**The number matters more than the name.** All four rows show PowerShell opening LSASS, but only the two at 23:05:16 could read passwords from it.

### Step 6: Follow the move to NASHUA

The `PSEXESVC` services in Step 4 pointed to PsExec, so I searched for the commands that created them.

```bash
python3 lab.py sql "SELECT EventTime, substr(Hostname,1,8) host,
  CommandLine FROM apt29_day1 WHERE EventID='1'
  AND Image LIKE '%PsExec64%' ORDER BY 1"
```

![Four PsExec commands from SCRANTON to NASHUA using the pbeesly account, with the password hidden](images/step6-psexec.png)

| Command on SCRANTON | `PSEXESVC` service appears | Gap |
| --- | --- | --- |
| 23:11:18 | 23:11:39 | 21 seconds |
| 23:12:25 | 23:12:46 | 21 seconds |
| 23:13:28 | 23:13:49 | 21 seconds |
| 23:14:42 | 23:15:03 | 21 seconds |

**What it showed:**

- **The attacker had a working password.** They signed in to NASHUA as `pbeesly`. The password is readable in the log.
- **The fourth try worked.** Python on NASHUA called the attacker three seconds after the last service appeared. It made no connections after the first three, which suggests they failed.

### Step 7: Find the theft and the clean-up

I searched for `Rar.exe`, which packs files, and `sdelete`, a Microsoft tool that erases files so they are hard to recover.

```bash
python3 lab.py sql "SELECT EventTime, substr(Hostname,1,8) host,
  substr(CommandLine,1,130) cmd FROM apt29_day1
  WHERE EventID='1' AND (Image LIKE '%Rar.exe'
  OR Image LIKE '%sdelete%') ORDER BY 1"
```

![Seven rows: three files erased on SCRANTON, an archive made on NASHUA, then three more files erased](images/step7-archive-and-erase.png)

**What it showed:**

- **Files were locked in an archive at 23:16:19.** The `-hp` option sets a password and hides the file names inside.
- **The log kept that password.** If the archive were found, investigators could open it.
- **The attacker cleaned up on both computers.** They erased the fake document, their packing tool and four archives.

**Erasing the files did not erase the story.** The logs had already recorded each command.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| 192.168.0.5, ports 1234 and 443 | First attacker address | Block and hunt |
| 192.168.0.4, ports 80, 443 and 8443 | Second attacker address | Block and hunt |
| File name ending in `cod.3aka3.scr` | Fake document | Hunt |
| `C:\Windows\System32\javamtsup.exe` | Fake Java service | Remove |
| `hostui.lnk` in the Startup folder | Back door at sign-in | Remove |
| `C:\Windows\Temp\python.exe` | Program on NASHUA | Hunt |
| `C:\Windows\Temp\Rar.exe` | Packing tool | Hunt |

The 192.168 addresses are private, so they only help inside this lab.

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Malicious file | T1204.002 | `pbeesly` opened the fake document |
| Right-to-left override | T1036.002 | Hidden character in the file name |
| Bypass User Account Control | T1548.002 | `sdclt.exe` led to the attacker’s PowerShell |
| Windows service | T1543.003 | Fake Java service |
| Startup folder | T1547.001 | `hostui.lnk` |
| LSASS memory | T1003.001 | PowerShell opened LSASS with full access |
| Domain accounts | T1078.002 | `pbeesly` used to reach NASHUA |
| Service execution | T1569.002 | Four `PSEXESVC` services |
| Archive via utility | T1560.001 | `Rar.exe` with a password |
| File deletion | T1070.004 | `sdelete` run six times |

## How I would respond

1. **Isolate SCRANTON and NASHUA, but keep them on.** Save their memory and logs first.
2. **Disable `pbeesly` and end its active sessions.** Reset the password from a clean computer.
3. **Reset every account that was signed in to either computer.** LSASS may have held their secrets too.
4. **Block both attacker addresses** and search all computers for the indicators.
5. **Rebuild both computers from a clean source.** Two back doors were found, and there may be more.
6. **Turn on Microsoft Defender rules** that block LSASS theft and programs started by PsExec. Test them first, because some IT teams use PsExec.
7. **Add alerts** for `sdclt.exe` starting `control.exe`, PowerShell opening LSASS with high access, and PsExec between workstations.

**Resetting one password is not enough.** The attacker also had administrator rights and two ways back in.

## What the evidence could not prove

- **How the attacker got the password.** LSASS was opened before the password was used, but that does not prove it came from there.
- **What was inside the archives.** The log shows their names, not their contents.
- **Whether the archives left the network.** The connections alone do not show what was sent.
- **Whether the back doors were used.** I found them being created. Checking if they ran is the next step.

## Skills practised

- Investigating Windows and Sysmon logs with SQL
- Spotting a disguised program and a UAC bypass
- Reading LSASS access rights to separate normal from dangerous
- Linking events on two computers to show lateral movement
- Hiding passwords before sharing a report
- Mapping evidence to MITRE ATT&CK

## Sources

- Evidence: [Security Datasets](https://github.com/OTRF/Security-Datasets), APT29 day 1
- Prevention: [Microsoft Defender attack surface reduction rules](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- Techniques: [MITRE ATT&CK](https://attack.mitre.org/)
