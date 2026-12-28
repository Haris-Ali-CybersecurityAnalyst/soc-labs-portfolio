# IcedID infection with a hands-on attacker

**Haris Ali** · 28 December 2026 · [PDF version](IcedID-hands-on-attacker-investigation.pdf)

Malware called IcedID infected one Windows computer. About five hours later, an attacker connected through it, listed the company's computers and browsed its drives. I traced both stages in the network traffic.

## Case at a glance

**The alert:** a user downloaded an invoice scan from a link. Later, the network team saw a long connection on port 443 that was not normal encrypted web traffic.

| Question | Finding |
| --- | --- |
| Infected computer | DESKTOP-SFF9LJF (10.4.19.136) |
| User | csilva |
| Malware | IcedID, checking in to 217.199.121[.]56 about every five minutes |
| Attacker's connection | 193.149.176[.]100 on port 443 |
| What the attacker did | Listed the domain's computers, then viewed drives C: and Z: |
| Second computer to check | DESKTOP-RETP4BU (10.4.19.138), user irichardson |
| Date | 19 April 2023, 15:31 to 21:22 UTC |

This was a guided training lab, not an incident at an employer. The evidence is a public network capture from Palo Alto Networks Unit 42, which I searched with tshark, the command-line version of Wireshark. Malicious addresses are written with `[.]` so nobody can click them by accident.

## Attack timeline

| Time (UTC, 19 April 2023) | Event |
| --- | --- |
| 15:31:08 | First computer opens a link that leads to Scan_Inv.zip |
| 15:35:39 | IcedID sends the computer and user name to skigimeetroc[.]com |
| 15:36:44 | Regular check-ins to 217.199.121[.]56 begin |
| 17:17:10 | Second computer downloads a suspicious zip file |
| 20:48:00 | Attacker's first connection to 193.149.176[.]100 opens |
| 20:49:17 | Attacker lists the domain's computers |

## Investigation, step by step

A network capture records every packet the computers sent and received. Each command below filters it down to one question.

### Step 1: List the web requests

I listed the web requests from every computer on the 10.4.19.x network and hid the normal Windows traffic.

```bash
tshark -r evidence/lab04/*.pcap \
  -Y 'tcp && http.request && ip.src==10.4.19.0/24' \
  -T fields -e frame.time_utc -e ip.src -e http.host \
  -e http.request.uri | grep -viE 'microsoft|windows|msft|digicert'
```

![Terminal output listing web requests from two computers, with times, sites and paths](images/step1-web-requests.png)

**What it showed:**

- **10.4.19.136 contacted two strange sites.** It opened a page on the bare address 80.77.25[.]175, then contacted skigimeetroc[.]com four and a half minutes later.
- **A second computer stood out.** 10.4.19.138 downloaded a zip file from cotecsecuritygroup[.]com at 17:17:10.
- **The rest looked ordinary.** ssl.com, lencr.org and adobe.com are certificate and software update checks.

### Step 2: Read the message hidden in the cookie

A cookie normally helps a website remember a visitor. The one sent to skigimeetroc[.]com held long strings of hexadecimal, so I turned two of them back into text.

```bash
tshark -r evidence/lab04/*.pcap \
  -Y 'http.request && ip.dst==192.153.57.233' \
  -T fields -e ip.src -e http.host -e http.cookie

python3 -c "print(bytes.fromhex('4445534B544F502D534646394C4A46').decode(),
  bytes.fromhex('6373696C7661').decode())"
```

![Terminal output showing the cookie and the decoded computer and user name](images/step2-hidden-cookie.png)

**What it showed:** the `_u=` value decodes to `DESKTOP-SFF9LJF` and `csilva`. IcedID was telling its server which computer and user it had infected.

### Step 3: Find the self-signed certificates

An encrypted website proves its identity with a certificate. "Internet Widgits" is the default company name in OpenSSL, a free certificate tool, so a real business site should never show it.

```bash
tshark -r evidence/lab04/*.pcap \
  -Y 'tls.handshake.type==11 && (x509sat.uTF8String contains "Internet Widgits"
      || x509sat.printableString contains "Internet Widgits")' \
  -T fields -e ip.src | sort | uniq -c
```

![Terminal output counting certificates: 4 from 104.168.53.18 and 69 from 217.199.121.56](images/step3-certificates.png)

**What it showed:** two servers used the default certificate. 104.168.53[.]18 sent it 4 times and 217.199.121[.]56 sent it 69 times. Unit 42 confirms that both are IcedID servers. It also warns that other malware uses the same default certificate, so this clue needs support from the other steps.

### Step 4: Find the attacker and read the command

I listed the connections to 193.149.176[.]100 with their conversation numbers, then opened conversation 951.

```bash
tshark -r evidence/lab04/*.pcap \
  -Y 'ip.dst==193.149.176.100 && tcp.flags.syn==1' \
  -T fields -e frame.time_utc -e ip.src -e tcp.dstport -e tcp.stream

tshark -r evidence/lab04/*.pcap -q -z follow,tcp,ascii,951
```

![Terminal output listing three connections on port 443, numbered 950, 951 and 953](images/step4-connections.png)

The command appears twice below because the computer repeated it back. The number above each piece is its size in bytes, and an indented number came from the attacker.

![Terminal output showing the net group command and the three computers it returned](images/step4-typed-command.png)

**What it showed:**

- **An attacker had a command prompt on the computer.** At 20:49:17 they ran `net group "Domain Computers" /domain`.
- **They received a list of possible next targets.** The reply named three computers, including the second one from Step 1.
- **Port 443 did not mean encrypted.** The conversation was readable text on a port normally used for encrypted websites.

Unit 42 calls this feature BackConnect. It lets an attacker control the computer through a connection that the malware opens from the inside.

### Step 5: Check the second computer

The second computer had downloaded a zip file, so I looked at what it did next.

```bash
tshark -r evidence/lab04/*.pcap \
  -Y 'ip.addr==10.4.19.138 && ip.addr==85.239.53.73'
```

![Terminal output showing five connection attempts without an answer, then a reset](images/step5-failed-connection.png)

**What it showed:** 28 seconds after the download, the computer tried to reach 85.239.53[.]73. It asked five times with no answer, and a reset ended the attempt after 75 seconds. This is a warning sign, not proof of infection.

### Step 6: Check the start, the rhythm and the file browsing

Three questions were left: where the first link led, whether the check-ins ran on a timer, and what conversation 953 contained.

```bash
tshark -r evidence/lab04/*.pcap \
  -Y 'ip.src==80.77.25.175 && http.response' \
  -T fields -e http.response.code -e http.location

tshark -r evidence/lab04/*.pcap \
  -Y 'ip.dst==217.199.121.56 && tls.handshake.type==1' \
  -T fields -e frame.time_epoch \
  | awk 'p{printf "%.0f\n", $1-p}{p=$1}' | sort -n | uniq -c

tshark -r evidence/lab04/*.pcap -q -z follow,tcp,ascii,953 \
  | grep -aE 'CDDIR|^[CZ]:'
```

| Question | Result |
| --- | --- |
| Where the first link led | A redirect to Scan_Inv.zip on Google's Firebase storage |
| Gaps between check-ins | 67 of 68 were 299 to 306 seconds, with a median of 302 |
| Conversation 953 | The attacker listed the drives, then opened Z: and C: |

**What it showed:** the attack began with a fake invoice scan stored on a trusted Google service. The regular check-ins are called beaconing and point to a timer. The commands on 193.149.176[.]100 came only when the attacker wanted something.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| 80.77.25[.]175 | Redirected the user to the zip file | Block and hunt |
| skigimeetroc[.]com, 192.153.57[.]233 | Received the computer name | Block and hunt |
| askamoshopsi[.]com and spakernakurs[.]com, 104.168.53[.]18 | IcedID server with two names | Block and hunt |
| skansnekssky[.]com, 217.199.121[.]56 | IcedID server, regular check-ins | Block and hunt |
| 193.149.176[.]100, port 443 | Attacker's remote control | Block and hunt |
| cotecsecuritygroup[.]com | Sent the second zip file | Block and hunt |
| 85.239.53[.]73, port 80 | Contacted by the second computer | Block and hunt |

SHA-256 fingerprint of the zip file on the second computer:

```
643d0491bcea1.zip  eb4db357dc6f2dd8facf132ecaf6916e7219bf0e29990601b1f4babefa4d02f9
```

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Web protocols | T1071.001 | Computer and user name sent in a web cookie |
| Encrypted channel | T1573 | Check-ins protected by self-signed certificates |
| Ingress tool transfer | T1105 | 520 KB file with a false gzip label |
| Windows command shell | T1059.003 | Command prompt in conversation 951 |
| Remote system discovery | T1018 | `net group "Domain Computers" /domain` |
| File and directory discovery | T1083 | Drives C: and Z: listed in conversation 953 |

## How I would respond

1. **Isolate DESKTOP-SFF9LJF now** but keep it switched on. An attacker is active on it, and memory may hold evidence.
2. **Isolate DESKTOP-RETP4BU as a precaution** and check whether the downloaded script was run.
3. **Reset the passwords for csilva and irichardson** from a clean computer and sign out every session.
4. **Check the domain controller and DESKTOP-JAL4D68** for unusual sign-ins, new accounts and new services.
5. **Block the indicators and search for them** on every other computer.
6. **Reinstall the infected computer** once the evidence is collected.

**The attacker changes the priority.** Malware on a timer is serious, but an attacker choosing the next computer means isolation comes first.

## What the capture could not prove

- **Whether the second computer was infected.** The zip held a script called `Complaint_Copy_634917.wsf`, but only the computer's own logs can show whether it ran.
- **Whether files were stolen.** Conversation 953 shows folder lists, not file copies, but other traffic was encrypted.
- **What the attacker did in conversation 950.** It stayed open until the capture ended, and its content was not readable.
- **Whether the attacker moved to another computer.** That needs sign-in logs from the domain controller and the other computers.

## Skills practised

- Filtering network traffic with tshark and following a single conversation
- Decoding hexadecimal data hidden in a cookie
- Recognising self-signed certificates and beaconing
- Telling automated malware traffic apart from a live attacker
- Mapping evidence to MITRE ATT&CK and separating proof from suspicion

## Sources

- Evidence: [Wireshark quiz captures](https://github.com/pan-unit42/Wireshark-quizzes) by Palo Alto Networks Unit 42, April 2023
- IcedID traffic: [Unit 42 quiz answers for IcedID](https://unit42.paloaltonetworks.com/wireshark-quiz-icedid-answers/)
- Techniques: [MITRE ATT&CK](https://attack.mitre.org/)
