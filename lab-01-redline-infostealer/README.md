# RedLine infostealer investigation

**Haris Ali** · 28 December 2026 · [PDF version](RedLine-infostealer-investigation.pdf)

A Windows computer sent about 562 kB to an attacker's server in just over eight seconds. I traced the theft from a packet capture and identified the user, the malware's servers, and the stolen login and document.

## Case at a glance

**The alert:** the firewall flagged one internal computer sending about half a megabyte to an unknown address on an unusual port. The user noticed nothing wrong.

| Question | Finding |
| --- | --- |
| Affected computer | DESKTOP-9PEA63H (10.7.10.47) |
| Affected user | rwalters |
| Malware | RedLine, which steals passwords and files |
| Command-and-control server | 194.26.135[.]119, TCP port 12432 |
| Data sent out | 562 kB in 8.2 seconds |
| Confirmed stolen | One login saved in Microsoft Edge, and one Word document |
| Date | 10 July 2023, 22:39 UTC |

This was a guided training lab, not an incident at an employer. The evidence is a public packet capture from Palo Alto Networks Unit 42, which I examined with `tshark` in an Ubuntu virtual machine. Malicious addresses are written with `[.]` so nobody can click them by accident.

## Attack timeline

| Time (UTC, 10 July 2023) | Event |
| --- | --- |
| 22:39:47 | PowerShell reports `status=start` to 623start[.]site |
| 22:39:48 | PowerShell reports `status=install` to the same site |
| 22:39:49 | `czx.jpg` requested from guiatelefonos[.]com |
| 22:39:50 | Connection opens to 194.26.135[.]119 on port 12432, and 562 kB leaves in 8.2 seconds |

## Investigation, step by step

### Step 1: Identify the computer and the user

Windows sign-in (Kerberos) traffic contains account names, so I started there.

```bash
tshark -r evidence/lab01/*.pcap -Y 'kerberos.CNameString' \
  -T fields -e ip.src -e kerberos.CNameString | sort | uniq -c
```

`-Y` keeps only packets with an account name, `-e` prints the sender's address and the name, and `sort | uniq -c` counts identical lines.

![Terminal output listing sign-in names for 10.7.10.47 and 10.7.10.9](images/step1-sign-ins.png)

**What it showed:** 10.7.10.47 is the user's computer, DESKTOP-9PEA63H, with rwalters signed in. A name ending in `$` is a computer account. The second address, 10.7.10.9, is the domain controller replying.

### Step 2: Find the malware's first contact

Next I listed every unencrypted web request the computer made.

```bash
tshark -r evidence/lab01/*.pcap -Y 'http.request && ip.src==10.7.10.47' \
  -T fields -e frame.time_utc -e http.host -e http.request.uri -e http.user_agent
```

![Terminal output showing the three web requests](images/step2-web-requests.png)

**What it showed:** three requests in under two seconds.

- **PowerShell made the first two.** The User-Agent names `WindowsPowerShell`, so a script sent them, not a person browsing.
- **The script reported its progress to 623start[.]site.** It sent `status=start` with the antivirus name, Windows Defender, and then `status=install`.
- **The third request asked guiatelefonos[.]com for `czx.jpg` with no User-Agent.** Browsers identify themselves, so another program asked for this "picture".

### Step 3: Find the connection that carried the data out

I listed the TCP connections and compared how much data went in and out.

```bash
tshark -r evidence/lab01/*.pcap -q -z conv,tcp | head -20
```

![Terminal output showing 562 kB sent to port 12432](images/step3-connections.png)

**What it showed:** the top connection went to 194.26.135[.]119 on port 12432, not the usual web ports 80 or 443. It sent 562 kB out and received 29 kB, about 19 times more out than in. That matches the alert.

The second line is the server behind guiatelefonos[.]com. It delivered 367 kB, and the connection to port 12432 opened less than a second after that download began. That order suggests `czx.jpg` was the malware.

### Step 4: Work out what was stolen

The connection to port 12432 was not encrypted, so I rebuilt it (TCP stream 71) and searched it for file and website names, then read the text around one of them.

```bash
tshark -r evidence/lab01/*.pcap -q -z follow,tcp,ascii,71 \
  | grep -aoE '[A-Za-z][A-Za-z0-9_-]+\.(docx?|txt|com|org|png)' | sort | uniq -c

tshark -r evidence/lab01/*.pcap -q -z follow,tcp,ascii,71 \
  | grep -aoE '.{40}overcoats.{120}'
```

![Terminal output showing the stolen login and document name, password hidden](images/step4-stolen-data.png)

**What it showed:** a login for overcoats-r-us.com saved in Microsoft Edge, with its password in plain text, and a document named `Top_secret_ducment.docx` (spelled that way in the evidence). I have blacked out the password in the screenshot.

### Step 5: Check indicators before blocking them

`tempuri.org` appeared eight times in the stolen-data stream. I checked whether the computer ever looked it up, then extracted two more details about the malware.

```bash
tshark -r evidence/lab01/*.pcap -Y 'dns.qry.name contains "tempuri"' | wc -l

tshark -r evidence/lab01/*.pcap -q -z follow,tcp,ascii,71 \
  | grep -aoE 'Authorization.{0,40}' | head -3

tshark -r evidence/lab01/*.pcap -q -z follow,tcp,ascii,71 \
  | grep -aoE 'AWS_[A-Z_]+' | sort -u
```

![Terminal output showing no tempuri.org lookups, the malware identifier and AWS key names](images/step5-indicators.png)

**What it showed:**

- **tempuri.org is not an attacker server.** There were no lookups. It is a default placeholder in Microsoft development tools, so blocking it would not stop this malware.
- **The malware sends a fixed identifier,** `c75a68098b33270de4b87af925fb5ffd`, which can help link other infections to this one.
- **It also searches for Amazon Web Services keys.** Cloud accounts could be at risk, not only browser passwords.

### Result

I answered all ten of the lab's questions correctly in its automatic checker.

![Lab checker showing a score of 10 out of 10](images/result-score.png)

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| 623start[.]site | Received the script's progress reports | Block and hunt |
| guiatelefonos[.]com | Delivered the suspected malware file, `czx.jpg` | Block and hunt |
| 194.26.135[.]119:12432 | Received the stolen data | Block and hunt |
| c75a68098b33270de4b87af925fb5ffd | Identifier sent by the malware | Hunt only |

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| PowerShell | T1059.001 | PowerShell User-Agent on the first two requests |
| Security software discovery | T1518.001 | Reported `av=Windows Defender` |
| Ingress tool transfer | T1105 | 367 kB download just before the theft |
| Credentials from web browsers | T1555.003 | Saved Edge login in the stream |
| Data from local system | T1005 | Word document name in the stream |
| Non-standard port | T1571 | TCP port 12432 |
| Exfiltration over C2 channel | T1041 | 562 kB sent to the same server |

## How I would respond

1. **Isolate the computer** from the network, but keep it switched on to preserve evidence in memory.
2. **Reset rwalters' passwords from a clean computer** and sign out every session. Start with the work account, then the shop login and any account that shares its password.
3. **Block the attacker's addresses** and check whether any other computer contacted them.
4. **Check for cloud keys** on the computer and replace any that are found.
5. **Collect the malware file, then wipe and reinstall** the computer.

**Wiping the computer does not close the case.** It removes the malware, but the attacker still has the password and the document. The accounts must be reset and watched for sign-ins from unknown places.

## What the capture alone could not prove

- **How the script reached the computer.** The traffic shows the script running, not how it arrived.
- **What was inside `czx.jpg`.** The download was encrypted. Unit 42's published answers confirm that it was RedLine.

## Skills practised

- Packet analysis with `tshark`: filters, connection statistics and stream reconstruction
- Finding data theft from traffic direction, volume and port
- Checking indicators before blocking them
- Building a timeline and mapping evidence to MITRE ATT&CK
- Writing an incident report that separates proof from suspicion

## Sources

- Evidence: [Unit 42 Wireshark quizzes, July 2023 capture](https://github.com/pan-unit42/Wireshark-quizzes)
- Published answers: [Wireshark Quiz: RedLine Stealer](https://unit42.paloaltonetworks.com/wireshark-quiz-redline-stealer-answers/), Palo Alto Networks Unit 42
- Techniques: [RedLine Stealer, S1240](https://attack.mitre.org/software/S1240/), MITRE ATT&CK
