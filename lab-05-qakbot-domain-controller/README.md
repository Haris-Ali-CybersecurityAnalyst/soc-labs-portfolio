# Qakbot: from one workstation to the domain controller

**Haris Ali** · 28 December 2026 · [PDF version](Qakbot-domain-controller-investigation.pdf)

Malware called Qakbot infected one Windows computer. In under three hours it copied itself to the domain controller, the server that manages every account in the company, and asked it to run the file. I traced each stage in the network traffic.

## Case at a glance

**The alert:** the mail team saw a workstation contacting dozens of outside mail servers. Minutes later, new services with random names appeared on the domain controller.

| Question | Finding |
| --- | --- |
| Infected computer | DESKTOP-E7FHJS4 (10.0.0.149) |
| Account used | WORK4US\\damon.bauer |
| Malware | Qakbot, downloaded as 86607.dat |
| Server reached | Domain controller WORK4US-DC (10.0.0.6) |
| Proof of spread | Three files on the server match the first download exactly |
| Time from download to server | 2 hours 43 minutes |
| Date | 3 February 2023, 17:04 to 19:49 UTC |

This was a guided training lab, not an incident at an employer. The evidence is a public network capture from Palo Alto Networks Unit 42, which I searched with tshark, the command-line version of Wireshark. Malicious addresses are written with `[.]` so nobody can click them by accident.

## Attack timeline

| Time (UTC, 3 February 2023) | Event |
| --- | --- |
| 17:04:23 | Workstation downloads 86607.dat with curl |
| 17:10:03 | First connection to a Qakbot server |
| 19:22:30 | Sweep of the office network begins |
| 19:23:16 | Remote-control (VNC) traffic appears |
| 19:24:38 | Contact with 43 outside mail servers begins |
| 19:47:14 | Malware copied to the domain controller |

## Investigation, step by step

A network capture records the packets a computer sent and received. Each command below filters it down to one question.

### Step 1: Find the first download

I listed the web requests from the infected computer and kept those made with curl, a command-line download tool. Office staff rarely use it, but scripts do.

```bash
tshark -r evidence/lab05/*.pcap \
  -Y 'tcp && http.request && ip.src==10.0.0.149' \
  -T fields -e frame.time_utc -e http.request.full_uri \
  -e http.user_agent | grep curl
```

![Terminal output showing 86607.dat downloaded with curl at 17:04:23](images/step1-download.png)

**What it showed:** at 17:04:23 the computer downloaded `86607.dat` from the bare address 128.254.207[.]55. A numbered address instead of a website name, plus curl, made this the likely start.

### Step 2: Take the file's fingerprint

I extracted the file from the capture without opening it, checked its real type and calculated its SHA-256. This is a fingerprint that changes if even one byte changes.

```bash
mkdir -p /tmp/lab05h
tshark -r evidence/lab05/*.pcap -q --export-objects http,/tmp/lab05h
file /tmp/lab05h/*.dat
sha256sum /tmp/lab05h/*.dat
```

![Terminal output showing the file is a Windows DLL, with its SHA-256 fingerprint](images/step2-fingerprint.png)

**What it showed:** the `.dat` name was a disguise. The file is a Windows DLL, which is program code. Unit 42 lists the same fingerprint, starting `713207`, as Qakbot.

### Step 3: See it map the network

A computer sends an ARP request to ask who has an address on the local network. I counted how many different addresses this one asked for.

```bash
tshark -r evidence/lab05/*.pcap \
  -Y 'arp.opcode==1 && arp.src.proto_ipv4==10.0.0.149' \
  -T fields -e arp.dst.proto_ipv4 | sort -u | wc -l
```

![Terminal output showing the end of the ARP command and its result, 254](images/step3-network-sweep.png)

**What it showed:** 254 addresses, a whole small office network. The sweep began at 19:22:30 and worked down from 10.0.0.254. The malware was looking for other computers to reach.

### Step 4: Watch files land on the server

SMB is the Windows file-sharing protocol. I listed every DLL file that the infected computer opened or created on another machine.

```bash
tshark -r evidence/lab05/*.pcap \
  -Y 'smb2.cmd==5 && ip.src==10.0.0.149' \
  -T fields -e frame.time_utc -e ip.dst -e smb2.tree \
  -e _ws.col.Info | grep '\.dll'
```

![Terminal output listing nine requests for three randomly named DLL files on 10.0.0.6](images/step4-files-on-server.png)

**What it showed:**

- **The target was the domain controller.** Every request went to 10.0.0.6, starting at 19:47:14.
- **Three files with random names arrived.** They went to three shared folders: `Shared`, `C$` and `ADMIN$`.
- **The access was powerful.** Normally only administrators can use `C$` and `ADMIN$`.

My first version of this command returned nothing, because newer versions of tshark no longer fill in the file name field for these requests. Searching the summary column works on older and newer versions. An empty result is not proof that nothing happened.

### Step 5: Prove it is the same malware

Random names prove nothing on their own, so I extracted the files sent to the server and compared fingerprints.

```bash
mkdir -p /tmp/lab05s
tshark -r evidence/lab05/*.pcap -q --export-objects smb,/tmp/lab05s
sha256sum /tmp/lab05s/*.dll
```

![Terminal output showing the same SHA-256 fingerprint for all three server files](images/step5-same-file.png)

**What it showed:** all three files have the same `713207` fingerprint as the first download. This is the strongest evidence in the case. The names changed, but the malware did not.

### Step 6: See how it was started

Windows can manage services on another computer through a channel called `svcctl`. Attackers use it to run programs remotely.

```bash
tshark -r evidence/lab05/*.pcap \
  -Y 'svcctl && ip.src==10.0.0.149' \
  -T fields -e frame.time_utc -e _ws.col.Info
```

![Terminal output showing requests to create, start and delete a service, three times](images/step6-remote-services.png)

**What it showed:** the same pattern three times, once for each file. The computer asked the server to create a service, start it, and delete it about 30 seconds later. Deleting the service removes an obvious trace.

### Step 7: Check the account, the remote control and the mail traffic

Three questions were left: which account opened the server, whether an attacker had remote control, and how large the mail activity in the alert was.

```bash
tshark -r evidence/lab05/*.pcap \
  -Y 'smb2.cmd==1 && ntlmssp.auth.username && ip.dst==10.0.0.6' \
  -T fields -e frame.time_utc -e ntlmssp.auth.domain \
  -e ntlmssp.auth.username

tshark -r evidence/lab05/*.pcap \
  -Y 'tcp.port==443 && tcp.payload contains "VNC "' \
  -T fields -e frame.time_utc -e ip.dst

tshark -r evidence/lab05/*.pcap \
  -Y 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==10.0.0.149
      && tcp.dstport in {25,465,587}' \
  -T fields -e ip.dst | sort -u | wc -l
```

| Question | Result |
| --- | --- |
| Account used on the server | WORK4US\\damon.bauer, from 19:47:12 |
| Remote control | VNC screen-sharing traffic to 78.31.67[.]7 at 19:23:16 |
| Outside mail servers contacted | 43, starting at 19:24:38 |

**What it showed:** the malware used the signed-in user's own account, and that account could write to the administrator folders. VNC on port 443, a port normally used for secure websites, suggests that an attacker could view or control the screen. Unit 42 describes the mail traffic as spambot activity.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| 128.254.207[.]55 | Sent the first malware file | Block and hunt |
| 102.156.32[.]143, port 443 | Qakbot server, first contacted at 17:10:03 | Block and hunt |
| 208.187.122[.]74, port 443 | Qakbot server with the most connections (78) | Block and hunt |
| 5.75.205[.]43, port 443 | Qakbot server | Block and hunt |
| 23.111.114[.]52, port 65400 | Qakbot server on an unusual port | Block and hunt |
| 78.31.67[.]7, port 443 | Remote control (VNC) | Block and hunt |

SHA-256 fingerprint shared by the download and all three server files:

```
713207d9d9875ec88d2f3a53377bf8c2d620147a4199eb183c13a7e957056432
```

File names: `86607.dat`, `efweioirfbtk.dll`, `umtqqzkklrgp.dll` and `ltoawuimupfxvg.dll`.

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Ingress tool transfer | T1105 | 86607.dat downloaded with curl |
| Remote system discovery | T1018 | ARP requests for 254 addresses |
| Domain accounts | T1078.002 | damon.bauer used on the domain controller |
| SMB/Windows admin shares | T1021.002 | Files written to C$ and ADMIN$ |
| Lateral tool transfer | T1570 | Same file copied to the server three times |
| Service execution | T1569.002 | Create and start requests for three remote services |
| Non-standard port | T1571 | Qakbot traffic on port 65400 |
| Remote access tools | T1219 | VNC to 78.31.67[.]7 |

## How I would respond

1. **Declare a major incident and isolate DESKTOP-E7FHJS4.** Keep it switched on, because memory may hold evidence.
2. **Restrict the domain controller's network access** and preserve its memory and logs before anything is cleaned.
3. **Check event 7045 on the domain controller.** Windows records each new service there, including what it was set to run.
4. **Disable damon.bauer's account and reset every administrator password.** If the malware ran on the server, treat all domain passwords as stolen.
5. **Search every computer for the fingerprint** and block the indicators.
6. **Confirm that offline backups are safe.** Qakbot infections have often led to ransomware.

**The domain controller changes the priority.** One infected workstation is a routine case. The same file on the server that controls every account is a company-wide emergency.

## What the capture could not prove

- **Whether the malware ran on the domain controller.** The start was requested three times, but the server's replies are encrypted. Event logs and memory from the server would answer this.
- **How the user was first tricked.** The capture starts less than two minutes before the download and shows no email or link.
- **What the attacker saw or did over VNC.** The capture shows the session, but I did not reconstruct the screen.
- **Whether data was stolen.** Traffic to the Qakbot servers was encrypted.

## Skills practised

- Filtering network traffic with tshark and extracting files safely
- Using SHA-256 to prove that renamed files are identical
- Recognising network sweeps and movement between computers over SMB
- Reading remote service activity
- Mapping evidence to MITRE ATT&CK and separating proof from suspicion

## Sources

- Evidence: [Wireshark quiz captures](https://github.com/pan-unit42/Wireshark-quizzes) by Palo Alto Networks Unit 42, February 2023
- Qakbot traffic: [Unit 42 quiz answers for February 2023](https://unit42.paloaltonetworks.com/feb-wireshark-quiz-answers/)
- Techniques: [MITRE ATT&CK](https://attack.mitre.org/)
- Qakbot and ransomware: [CISA and FBI joint advisory AA23-242A](https://www.ic3.gov/CSA/2023/230830.pdf)
