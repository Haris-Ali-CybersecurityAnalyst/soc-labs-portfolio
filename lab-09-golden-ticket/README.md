# One click to a golden ticket in 22 minutes

**Haris Ali** · 29 December 2026 · [PDF version](Golden-ticket-attack-investigation.pdf)

A user opened what looked like a saved web page. In 22 minutes, the attacker reached the main server and used a forged pass that Windows accepted as real. I used Windows event logs to follow each step and to show how the forgery can be spotted.

## Case at a glance

**The question:** an account with no recorded sign-in was given access to two computers. How did that happen, and what does it take to recover?

| Question | Finding |
| --- | --- |
| User who opened the file | `dschrute` |
| First computer | UTICA (10.0.1.5) |
| Main server reached | NEWYORK, the domain controller |
| Key targeted | `krbtgt`, which protects every Kerberos pass |
| Name on the forged pass | `kmalone` |
| Ways back in | A Run key, a WMI trigger and a new user, `toby` |
| When | 2 May 2020, 03:55 to 04:18 log time (UTC-4) |

This was a guided training lab, not an incident at an employer. The evidence is a public set of Windows logs from the Security Datasets project. It records a simulation of the methods of APT29, a group linked to Russian intelligence. It is not a real APT29 attack.

I searched three kinds of log with SQL: Sysmon, a free Microsoft tool that records what programs do, the Windows Security log and the PowerShell log. One command contained a password, so I cut that line short before it reached my screen. I also wrapped the long lines in three screenshots so they are easier to read.

## What is a golden ticket?

Kerberos is how computers in a Windows domain check who you are. It works like a theme park.

| Theme park | Kerberos | Windows event |
| --- | --- | --- |
| Day pass from the main gate | Ticket-granting ticket | 4768 |
| Ticket for one ride | Service ticket | 4769 |
| Official stamp on every day pass | The `krbtgt` key | None |

A **golden ticket** is a forged day pass. An attacker who steals the stamp can print a pass for any user, without that user’s password. The main gate never issues it, so there may be no 4768 event.

## Attack timeline

| Log time (2 May 2020) | Computer | What happened |
| --- | --- | --- |
| 03:55:06 | UTICA | User starts the hidden code |
| 03:55:27 | UTICA | Run key set to start at sign-in |
| 03:59:10 | UTICA | Password theft tool run |
| 04:00:07 | UTICA | Hidden WMI trigger created |
| 04:04:25 | NEWYORK | `krbtgt` key targeted |
| 04:09:58 | UTICA | Cloud drive connection |
| 04:16:41 | UTICA | Forging command first typed |
| 04:17:35 | NEWYORK | Forged pass gets a NEWYORK ticket |
| 04:18:14 | NEWYORK | Forged pass gets a SCRANTON ticket |
| 04:18:37 | SCRANTON | New user `toby` created |

## Investigation, step by step

Steps 1 to 3 show how the attacker got in and stayed. Step 4 covers the password theft. Steps 5 and 6 prove the forged pass. Step 7 looks at a cloud connection.

### Step 1: Find the hidden code

Windows can attach hidden data to a normal file, called an alternate data stream. I searched for programs started with the stream name `schemas`.

```bash
python3 lab.py sql "SELECT EventTime, User, ParentImage,
  substr(CommandLine,1,230) cmd FROM apt29_day2
  WHERE EventID='1' AND CommandLine LIKE '%schemas%'"
```

![One row: dschrute ran PowerShell from explorer.exe at 03:55:06, reading the stream named schemas](images/step1-hidden-code.png)

- **A person probably opened it.** The parent is `explorer.exe`, the Windows desktop, which fits a double-click by `dschrute`.
- **The web page was a hiding place.** PowerShell ignored the visible page and read the hidden stream.
- **The hidden text was code.** `IEX` tells PowerShell to run whatever text it is given.

### Step 2: Find the first way back in

Next I looked for files being decoded, and for registry values that start a program through `rundll32`.

```bash
python3 lab.py sql "SELECT EventTime,
  substr(CommandLine,1,150) cmd FROM apt29_day2
  WHERE EventID='1' AND CommandLine LIKE '%-decode%'"
```

![One row: certutil decoded blob into kxwn.lock at 03:55:26](images/step2-decoded-file.png)

```bash
python3 lab.py sql "SELECT EventTime, TargetObject, Details
  FROM apt29_day2 WHERE EventID='13'
  AND Details LIKE '%rundll32%'"
```

![One row: the WebCache Run key was set at 03:55:27 to start kxwn.lock with rundll32](images/step2-run-key.png)

- **A Windows tool unpacked the file.** `certutil` is meant for certificates. Here it decoded `blob` into `kxwn.lock`.
- **The file is not a lock file.** `rundll32.exe` runs code from DLL files, and `VoidFunc` is the part it was told to run.
- **It comes back at sign-in.** A Run key named `WebCache` starts the file each time `dschrute` signs in.

Both tools are part of Windows, so they attract less attention. This is called living off the land.

### Step 3: Find the second way back in

WMI is a Windows management tool that can start a program when something happens. Sysmon event 19 records a new WMI filter, which is the condition it waits for.

```bash
python3 lab.py sql "SELECT EventTime, Name, Query
  FROM apt29_day2 WHERE EventID='19'"
```

![One row: a WMI filter named WindowsParentalControlMigration created at 04:00:07, waiting for dschrute](images/step3-wmi-trigger.png)

- **It waits for one person.** The filter checks every 10 seconds for a new sign-in by `dschrute`.
- **The name is a disguise.** `WindowsParentalControlMigration` sounds like part of Windows.
- **It is easy to miss.** It is not in the Run keys or the Startup folder, so a clean-up that checks only those would leave it behind.

### Step 4: Follow the password theft

Mimikatz is a well-known password theft tool. Attackers often rename it, so I searched for its commands instead of its file name.

```bash
python3 lab.py sql "SELECT EventTime,
  substr(Hostname,1,8) host, User,
  substr(CommandLine,1,150) cmd FROM apt29_day2
  WHERE EventID='1' AND (CommandLine LIKE '%sekurlsa%'
  OR CommandLine LIKE '%lsadump%') ORDER BY 1"
```

![Two rows: m.exe run on UTICA by dschrute, then on NEWYORK by mscott against krbtgt](images/step4-password-theft.png)

| Time | Computer | User | What the command does |
| --- | --- | --- | --- |
| 03:59:10 | UTICA | `dschrute` | Reads sign-in secrets from memory |
| 04:04:25 | NEWYORK | `mscott` | Asks for the `krbtgt` key |

**This is the turning point.** The attacker went from one workstation to the domain controller in five minutes, using a different account. Whoever holds the `krbtgt` key can forge a pass for any user in the domain.

### Step 5: Look for a missing day pass

I counted both ticket events for each user. A user with ride tickets but no day pass needs an explanation.

```bash
python3 lab.py sql "SELECT EventID,
  lower(TargetUserName) user, count(*) n,
  min(EventTime) first FROM apt29_day2
  WHERE EventID IN ('4768','4769')
  AND TargetUserName NOT LIKE '%$%'
  GROUP BY 1,2 ORDER BY 2"
```

![Five rows: dschrute and mscott have events 4768 and 4769, kmalone has only 4769](images/step5-missing-day-pass.png)

| User | Day pass (4768) | Ride tickets (4769) | Result |
| --- | --- | --- | --- |
| `dschrute` | 2 | 3 | Expected pattern |
| `mscott` | 1 | 2 | Expected pattern |
| `kmalone` | None | 2 | Suspicious |

**This is a warning sign, not proof.** If `kmalone` had signed in before the log began, the result would look the same. I needed a second piece of evidence.

### Step 6: Prove the forgery

I checked where the tickets were requested from, which new users were created (event 4720) and what was typed into PowerShell (event 4104).

```bash
python3 lab.py sql "SELECT EventTime, TargetUserName,
  ServiceName, IpAddress FROM apt29_day2
  WHERE EventID='4769'
  AND TargetUserName LIKE 'kmalone%'"
```

![Two rows: kmalone tickets for NEWYORK and SCRANTON, both requested from 10.0.1.5](images/step6-kmalone-tickets.png)

```bash
python3 lab.py sql "SELECT EventTime,
  substr(Hostname,1,8) host, SubjectUserName,
  TargetUserName FROM apt29_day2 WHERE EventID='4720'"
```

![One row: kmalone created the user toby on SCRANTON at 04:18:37](images/step6-new-user.png)

```bash
python3 lab.py sql "SELECT EventTime,
  substr(ScriptBlockText,1,72) text FROM apt29_day2
  WHERE EventID='4104'
  AND ScriptBlockText LIKE '%kerberos::golden%'
  AND length(ScriptBlockText)<400"
```

![Two rows: the kerberos::golden command typed at 04:16:41 and 04:17:24](images/step6-golden-command.png)

| Time | What happened |
| --- | --- |
| 04:16:41 and 04:17:24 | The attacker typed `kerberos::golden`, which forges a pass |
| 04:17:35 | 11 seconds later, `kmalone` got a ticket for NEWYORK |
| 04:18:14 | `kmalone` got a ticket for SCRANTON, a third computer |
| 04:18:37 | `kmalone` created the user `toby` on SCRANTON |

**Together, these make the case.** The forging command, the missing day pass and the timing all agree. Both tickets were also requested from 10.0.1.5, which is UTICA, where the attack started.

### Step 7: Check the cloud connection

Last, I searched for a connection to Microsoft’s cloud storage.

```bash
python3 lab.py sql "SELECT EventTime,
  substr(CommandLine,1,80) cmd FROM apt29_day2
  WHERE EventID='1' AND CommandLine LIKE '%docs.live.net%'
  AND Image LIKE '%net.exe'"
```

![One row: net.exe connected drive Y to d.docs.live.net at 04:09:58](images/step7-cloud-drive.png)

- **The command turns a cloud folder into a drive.** At 04:09:58, `net.exe` was told to connect drive `Y:` to Microsoft OneDrive.
- **The address looks normal.** Many companies allow OneDrive, so blocking it could stop real work.
- **This is a connection, not proof of theft.** It does not show whether any files were copied.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| Stream named `schemas` on a saved web page | Hidden code | Hunt |
| `kxwn.lock` in `AppData\Roaming\Microsoft` | Disguised DLL file | Remove |
| Run key named `WebCache` | First way back in | Remove |
| WMI filter `WindowsParentalControlMigration` | Second way back in | Remove |
| `C:\Windows\System32\m.exe` on NEWYORK | Renamed Mimikatz | Hunt |
| User `toby` on SCRANTON | Attacker’s account | Disable |

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Malicious file | T1204.002 | `dschrute` opened the file |
| PowerShell | T1059.001 | Hidden code run with `IEX` |
| NTFS file attributes | T1564.004 | Code stored in the `schemas` stream |
| Decode files | T1140 | `certutil` created `kxwn.lock` |
| Registry Run keys | T1547.001 | `WebCache` |
| WMI event subscription | T1546.003 | `WindowsParentalControlMigration` |
| LSASS memory | T1003.001 | `m.exe` run on UTICA and NEWYORK |
| Domain accounts | T1078.002 | `mscott` used on NEWYORK |
| Golden ticket | T1558.001 | `kerberos::golden`, then `kmalone` tickets |
| Create local account | T1136.001 | `toby` created on SCRANTON |

## How I would respond

1. **Isolate UTICA and SCRANTON, but keep them on.** Save their memory and logs first.
2. **Treat the whole domain as compromised.** Get senior approval and plan the recovery of NEWYORK, because every user depends on it.
3. **Disable `dschrute`, `mscott`, `kmalone` and `toby`,** and end their sessions.
4. **Remove the attacker from NEWYORK, then reset the `krbtgt` password twice.** Let the first reset reach every domain controller. Wait at least the maximum ticket lifetime, 10 hours by default, before the second.
5. **Reset the passwords of administrators and affected users** from a clean computer.
6. **Rebuild UTICA and SCRANTON.** Restore or rebuild NEWYORK from a trusted source.
7. **Turn on Microsoft Defender rules** that block LSASS theft and WMI persistence. Test them first.
8. **Add alerts** for 4769 without an earlier 4768, new WMI filters, and PowerShell reading hidden streams.

**Why twice?** Windows remembers the current and the previous `krbtgt` password. After one reset, the forged pass can still work. After two, it cannot.

## What the evidence could not prove

- **How the attacker got the `mscott` password.** The theft on UTICA came first, but that does not prove it came from there.
- **Whether files were copied to the cloud.** I saw the connection command, not the contents.
- **What the WMI trigger starts.** I saw the condition it waits for. Checking the program it runs is the next step.

## Skills practised

- Investigating Sysmon, Windows Security and PowerShell logs with SQL
- Finding code hidden in an alternate data stream
- Finding two kinds of persistence: a Run key and a WMI trigger
- Reading Kerberos events 4768 and 4769 to spot a golden ticket
- Confirming a warning sign with a second source of evidence
- Planning recovery of a compromised Windows domain
- Mapping evidence to MITRE ATT&CK

## Sources

- Evidence: [Security Datasets](https://github.com/OTRF/Security-Datasets), APT29 day 2
- Recovery: [Microsoft guide to resetting the krbtgt password](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password)
- Prevention: [Microsoft Defender attack surface reduction rules](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- Techniques: [MITRE ATT&CK](https://attack.mitre.org/)
