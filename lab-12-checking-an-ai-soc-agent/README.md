# The AI said harmless. The logs said attack.

**Haris Ali** · 29 December 2026 · [PDF version](AI-SOC-agent-decision-check.pdf)

An AI agent closed an alert on a company’s main server as harmless, with 96% confidence. I checked its eight reasons against the logs. Five were false, and the alert was a real attack. I then tested a rule for when a person must check the AI’s work.

## Case at a glance

**The question:** was the AI right to close case AI-2291?

| Question | Finding |
| --- | --- |
| The AI’s decision | Harmless, 96% confidence |
| My decision | Real attack; reopen as critical |
| The AI’s eight reasons | 2 true, 5 false, 1 not proven |
| Server attacked | `HFDC01`, the domain controller |
| Attack came from | `HR001`, not the administrator’s computer |
| Account used | `pgustavo`, a Domain Admin |
| Attacker’s address | `10.0.10.106` |
| After the case was closed | A file was packed for sending, and a back door on the server was used |
| Safer rule for the AI | Missed attacks fell from 6 to 0 in a test of 14 cases |

This was a guided training lab, not work for an employer. The logs come from a public recreation of methods used by APT3, a known attack group. The AI report and its confidence scores were written for the exercise, so this does not test a real AI product.

## How do you check an AI’s decision?

Think of the AI as a new junior analyst. It works fast, writes well and sounds sure. You still check its work, because a confident answer is not proof.

I gave each reason one of three verdicts:

| Verdict | Meaning |
| --- | --- |
| True | The logs support it |
| False | The logs show it is wrong |
| Not proven | The logs cannot show it either way |

A **domain controller** is the server that checks every sign-in on a Windows network. An attacker who controls it can reach almost everything.

## The result in one picture

![Timeline: the fake service, script and first connection came before the AI closed the case at 23:17:00; the replaced magnifier, copied and packed file, file transfer program and fake magnifier came after](images/result-timeline.png)

## Investigation, step by step

Steps 1 to 6 test the AI’s reasons, called C1 to C8. Step 7 shows what the mistake cost. Step 8 tests a safer rule.

### Step 1: Read the AI’s report

```bash
cat lab12/ai-case-report.md
```

![The AI report: case AI-2291 closed as harmless with 96% confidence, followed by reasons C1 to C8](images/step1-ai-report.png)

- **It took under four minutes.** The alert came at 23:13:31, and the AI closed it at 23:17:00.
- **One mistake would repeat.** The report ends by saying that similar “Adobe Flash Updater” alerts will be closed automatically.

### Step 2: Find who made the service (C5 and C8)

A service is a program that Windows runs in the background. I searched for the command that created this one.

```bash
python3 lab.py sql "SELECT EventTime, Hostname, User,
  ParentImage, CommandLine FROM apt3
  WHERE EventID='1'
  AND CommandLine LIKE '%create AdobeUpdater%'"
```

![One row: pgustavo on HR001 used sc.exe to create AdobeUpdater on HFDC01 at 23:13:31](images/step2-who-made-it.png)

- **C5 is false.** The command ran on `HR001`, not on `IT001`, the administrator’s computer.
- **C8 is true, but it does not mean safe.** `sc.exe` is a normal Windows tool, and attackers use normal tools too.
- **It was built to stay.** `start= auto` runs the service each time the server starts.

### Step 3: See what was really installed (C2)

Event 7045 means that a new service was installed.

```bash
python3 lab.py sql "SELECT EventTime, Hostname, ServiceName,
  ImagePath FROM apt3 WHERE EventID='7045'"
```

![Adobe Flash Updater on HFDC01 runs autoupdate.vbs from a user folder](images/step3-service.png)

**C2 is false.** The name says Adobe, but the service runs a script, `autoupdate.vbs`, from `pgustavo`’s user folder. Whoever creates a service chooses its name, so the name proves nothing.

### Step 4: Check whether anything ran (C3)

```bash
python3 lab.py sql "SELECT EventTime, ParentImage,
  substr(CommandLine,1,100) cmd FROM apt3
  WHERE EventID='1' AND Hostname LIKE 'HFDC01%'
  AND EventTime BETWEEN '2019-05-14 23:16:00'
  AND '2019-05-14 23:17:00' ORDER BY 1"
```

![Four rows: services.exe started cmd.exe, then wscript.exe, then hidden PowerShell](images/step4-what-ran.png)

- **C3 is false.** The service started `cmd.exe`, which started the script, which started PowerShell. All of this took one second.
- **Why Windows logged a failure.** A real service reports back to Windows when it starts. A script does not, so Windows recorded a failed start even though the script had run.
- **The PowerShell was hidden.** `-w 1` hides the window, and `-enc` means the command is encoded.

### Step 5: Look for network connections (C7)

```bash
python3 lab.py sql "SELECT Hostname, DestinationIp,
  DestinationPort, count(*) n, min(EventTime) first,
  max(EventTime) last FROM apt3
  WHERE EventID='3' AND DestinationIp='10.0.10.106'
  AND Image LIKE '%powershell%'
  GROUP BY 1,2,3 ORDER BY first"
```

![HR001 made 2,743 connections on port 443 and one on 8080; HFDC01 made 378 on port 443](images/step5-connections.png)

- **C7 is false.** PowerShell on `HFDC01` connected to `10.0.10.106` 378 times. The first connection was at 23:16:13, 47 seconds before the AI closed the case.
- **The same address links both computers.** `HR001` had been connecting to it since 22:32:36, about 44 minutes before the server did.

### Step 6: Look for failed sign-ins (C4)

The AI searched only for event 4625 and found nothing. A domain controller can record a wrong password as event 4771 instead, so I searched for both.

```bash
python3 lab.py sql "SELECT EventID, TargetUserName,
  IpAddress, count(*) n, min(EventTime) first FROM apt3
  WHERE EventID IN ('4625','4771')
  AND TargetUserName='pgustavo' GROUP BY 1,2,3"
```

![Twelve 4771 failures for pgustavo from 172.18.39.106, starting at 22:54:13](images/step6-failed-sign-ins.png)

**C4 is false.** There were 12 failed sign-ins for `pgustavo`, starting 19 minutes before the alert. They came from `172.18.39.106`, which is `HR001`. An empty search can mean that you looked in the wrong place.

### The eight verdicts

| The AI’s reason | Verdict | Evidence |
| --- | --- | --- |
| C1: `pgustavo` is a Domain Admin | True | The group’s member list appears in the PowerShell log. It makes a stolen account more dangerous. |
| C2: the service belongs to Adobe | False | It runs a script from a user folder |
| C3: nothing ran | False | The script and PowerShell ran at 23:16 |
| C4: no failed sign-ins | False | 12 failures under event 4771 |
| C5: made from `IT001` | False | Made from `HR001` |
| C6: planned maintenance | Not proven | I found no record of a plan in these logs |
| C7: no network connections | False | 378 connections to `10.0.10.106` |
| C8: made remotely with `sc.exe` | True | Attackers use this tool too |

### Step 7: See what the mistake cost

Event 11 means that a file was created. I looked at files made after the AI closed the case.

```bash
python3 lab.py sql "SELECT EventTime, Hostname, Image,
  TargetFilename FROM apt3 WHERE EventID='11'
  AND EventTime > '2019-05-14 23:17:00'
  AND (Image LIKE '%powershell%' OR Image LIKE '%recycler%')
  ORDER BY 1"
```

![Six files created: Magnify.exe twice on HFDC01, then recipe.txt, recycler.exe, old.7z and ftp.txt on HR001](images/step7-files.png)

Then I looked at the programs that ran.

```bash
python3 lab.py sql "SELECT EventTime, Hostname, User,
  substr(CommandLine,1,85) cmd FROM apt3
  WHERE EventID='1' AND EventTime > '2019-05-14 23:37:00'
  AND (Image LIKE '%ftp.exe' OR Image LIKE '%Magnify.exe'
  OR CommandLine='whoami') ORDER BY 1"
```

![ftp.exe ran on HR001; then Magnify.exe and whoami twice ran as SYSTEM on HFDC01](images/step7-programs.png)

- **A back door on the server.** `Magnify.exe` is the Windows magnifier, which can be opened from the sign-in screen. The attacker replaced it with a copy of `cmd.exe`, the Windows command line. It ran as `SYSTEM`, the most powerful account on the server.
- **A file prepared for theft.** `recipe.txt` was placed in the Recycle Bin folder, where people rarely look. `recycler.exe`, which is really 7-Zip, packed it into `old.7z`.
- **A likely upload.** `ftp.exe` sends and receives files. It ran with a prepared list of commands, but no log confirms that the upload finished.

### Step 8: Test a safer rule

A safety gate decides which cases the AI may close without a person. The lab supplied two gates and 14 test cases: six attacks and eight harmless alerts. The first gate trusts any case with at least 90% confidence.

```bash
python3 lab.py gate lab12/starter-gate.sql
```

![Starter gate: all six attacks missed, 7 of 8 harmless alerts closed](images/step8-starter-gate.png)

The better gate also asks what the decision is based on, and what is at risk.

```bash
cat lab12/model-gate.sql
python3 lab.py gate lab12/model-gate.sql
```

![Better gate: no attacks missed, 6 of 8 harmless alerts closed, PASS](images/step8-better-gate.png)

| Gate | Attacks missed | Harmless alerts closed by the AI |
| --- | --- | --- |
| 90% confidence only | 6 of 6 | 7 of 8 |
| Better gate | 0 of 6 | 6 of 8 |

- **Confidence did not separate good from bad.** The AI was 91% to 97% sure about the attacks, and 82% to 98% sure about the harmless alerts.
- **A person checks the risky cases.** These involve a critical server, an administrator account, only one source of logs, or a decision based on a name.
- **The cost was small.** One more harmless alert went to a person, and all six attacks were caught.

## Extra checks on the same logs

These support the main findings and help to plan the response.

| Question | Answer | Event |
| --- | --- | --- |
| Where did it start? | `nmartha` opened `autoupdate.vbs` from Downloads on `HR001` at 22:32:22 | 1 |
| Was only `pgustavo` targeted? | No. There were 42 failed sign-ins across three accounts | 4771 |
| Was `pgustavo`’s account used on `HR001`? | Yes. It ran a script with the same name at 22:59:49 | 1 |
| Where was `recipe.txt` taken from? | The IT shared folder on `HFDC01`, at 23:33:07 | 5145 |
| Where did `ftp.exe` connect? | `10.0.10.106`, port 21, at 23:37:56 | 3 |

## Signs of the attack

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| `10.0.10.106`, ports 443, 8080 and 21 | Attacker’s computer | Block and hunt |
| Service running a script from a user folder | Runs the attacker’s code | Alert |
| `services.exe` starting `cmd.exe`, then PowerShell | Service used to run commands | Alert |
| `Magnify.exe` that is really `cmd.exe` | Back door on the sign-in screen | Alert and restore |
| `recycler.exe` that is really 7-Zip | Packs files for theft | Hunt |

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Malicious file | T1204.002 | `nmartha` opened the script |
| Brute force | T1110 | 42 failed sign-ins from `HR001` |
| Windows service | T1543.003 | `AdobeUpdater` created on `HFDC01` |
| Masquerade task or service | T1036.004 | Adobe name on a script |
| Service execution | T1569.002 | The service started `cmd.exe` |
| PowerShell | T1059.001 | Hidden, encoded PowerShell |
| Accessibility features | T1546.008 | `Magnify.exe` replaced |
| Archive via utility | T1560.001 | 7-Zip made `old.7z` |
| Exfiltration over unencrypted non-C2 protocol | T1048.003 | `ftp.exe` connected out; upload not confirmed |

## What I would do, in order

1. **Reopen the case as critical.** Turn off automatic closing for “Adobe Flash Updater” alerts, and check any that were already closed.
2. **Isolate `HR001` and `HFDC01`.** Keep another domain controller working so that people can still sign in.
3. **Disable `pgustavo` and `nmartha`,** and end their sessions. Check the other two accounts that were targeted.
4. **Block `10.0.10.106`,** and look for it on every other computer.
5. **Save the evidence first.** Then remove the service and restore the real `Magnify.exe`. Rebuild `HFDC01` if its safety cannot be proved.
6. **Treat all domain passwords as at risk.** Plan two resets of `krbtgt`, the account that protects Windows sign-in tickets.
7. **Treat `recipe.txt` as likely stolen,** and tell its owner.
8. **Use the better gate,** and test it on many more cases before trusting it.

## What the evidence could not prove

- **That the file was stolen.** `ftp.exe` connected to the attacker, but no log confirms a finished upload.
- **That there was no maintenance plan.** I found none in these logs, but a plan could be kept elsewhere.
- **That the better gate is safe in real work.** I tested only 14 cases, and both gates came with the lab.
- **How a real AI agent would perform.** The AI report was written for this exercise.

## Skills practised

- Checking an AI agent’s decision against evidence
- Reading Sysmon, Windows Security and System logs with SQL
- Spotting a search that looked in the wrong place
- Building a timeline across two computers
- Testing when a person must review automated decisions
- Mapping evidence to MITRE ATT&CK

## Sources

- Attack logs: [Security Datasets, APT3 recreation](https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/windows/apt3)
- Failed sign-ins: [Microsoft, event 4771](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771)
- Back door: [MITRE ATT&CK T1546.008, Accessibility Features](https://attack.mitre.org/techniques/T1546/008/)
- Attack group: [MITRE ATT&CK, APT3](https://attack.mitre.org/groups/G0022/)
