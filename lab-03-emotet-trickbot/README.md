# Emotet and TrickBot infection

**Haris Ali** · 28 December 2026 · [PDF version](Emotet-TrickBot-investigation.pdf)

One Windows computer was running two pieces of malware. Emotet arrived first, then TrickBot stole saved passwords and mapped the company network. I traced both in the network traffic.

## Case at a glance

**The alert:** a workstation was sending data to a bare IP address, and nobody acted on it for three hours.

| Question | Finding |
| --- | --- |
| Infected computer | DESKTOP-90XVB7Q (172.16.1.101) |
| User | freddy.palmer |
| First malware | Emotet, checking in to 90.160.138[.]175 |
| Second malware | TrickBot, connecting to 102.164.208[.]44 on port 449 |
| Data stolen | Passwords saved in Edge, web form data, system and domain details |
| Where it went | 186.47.209[.]222 |
| Date | 5 January 2021, 17:15 to 20:43 UTC |

This was a guided training lab, not an incident at an employer. The evidence is a public network capture from Palo Alto Networks Unit 42, which I searched with tshark, the command-line version of Wireshark. Malicious addresses are written with `[.]` so nobody can click them by accident.

## Attack timeline

| Time (UTC, 5 January 2021) | Event |
| --- | --- |
| 17:15:55 | Probable Emotet download from fathekarim[.]com |
| 17:16:04 | Emotet checks in for the first time |
| 18:04:18 | TrickBot connects on port 449 |
| 18:10:27 | TrickBot uploads passwords saved in Edge |
| 18:14:09 | TrickBot uploads system and domain details |
| 20:18:51 to 20:19:09 | Two programs arrive disguised as pictures |

## Investigation, step by step

A network capture records every packet the computer sent and received. Each command below filters it down to one question.

### Step 1: Find data leaving the computer

A web request that uses `POST` sends data out, so I listed every POST with its time, destination, port and path.

```bash
tshark -r evidence/lab03/*.pcap -Y 'http.request.method==POST' \
  -T fields -e frame.time_utc -e ip.dst -e tcp.dstport \
  -e http.request.uri | head -20
```

![Terminal output listing the first 20 web posts, with times, addresses, ports and paths](images/step1-web-posts.png)

**What it showed:**

- **Emotet checked in about every 15 minutes.** The posts at 17:16, 17:31 and 17:46 went to 90.160.138[.]175 with random-looking paths.
- **Activity jumped at 18:02.** A second server, 167.99.105[.]11 on port 8080, joined in just before TrickBot appeared.
- **A different pattern began at 18:09.** Four posts to 186.47.209[.]222 carried the computer's name in the path. That is how TrickBot labels its victims.

### Step 2: Find unusual ports

Encrypted web traffic normally uses port 443. I counted encrypted connections by address and port to see what stood out.

```bash
tshark -r evidence/lab03/*.pcap -Y 'tls.handshake.type==1' \
  -T fields -e ip.dst -e tcp.dstport | sort | uniq -c | sort -rn | head
```

![Terminal output counting encrypted connections, with 51 to 102.164.208.44 on port 449](images/step2-unusual-ports.png)

**What it showed:** 51 connections went to 102.164.208[.]44 on port 449. Two more addresses used port 447. Unit 42 lists encrypted traffic on ports 447 and 449 as common in TrickBot infections, and an office computer rarely needs either port.

### Step 3: Measure the rhythm

People browse at random times, but malware often runs on a timer. I measured the seconds between connections to the port 449 server.

```bash
tshark -r evidence/lab03/*.pcap \
  -Y 'ip.dst==102.164.208.44 && tcp.flags.syn==1' \
  -T fields -e frame.time_epoch \
  | awk 'p{print int($1-p)}{p=$1}' | sort -n | uniq -c
```

The left column is how often a gap occurred. The right column is the gap in seconds.

![Terminal output counting the gaps in seconds between connections, mostly 202 to 209](images/step3-beacon-gaps.png)

**What it showed:** 30 of the 50 gaps were between 202 and 209 seconds, and the median was 204. This regular timing is called beaconing. It is not perfect, so a detection rule should allow some variation.

### Step 4: Read what was stolen

I listed the four TrickBot uploads with their conversation numbers, then opened conversation 47.

```bash
tshark -r evidence/lab03/*.pcap -Y 'http.request.uri contains "DESKTOP"' \
  -T fields -e frame.time_utc -e ip.dst -e tcp.dstport -e tcp.stream

tshark -r evidence/lab03/*.pcap -q -z follow,tcp,ascii,47 | head -60
```

The lines going back to 172.16.1.101 are the server's replies. I blacked out the stolen password in the second picture.

![Terminal output listing the four uploads and the start of conversation 47](images/step4-uploads.png)

![Terminal output showing the stolen Edge logins, with the password blacked out, and the 200 OK reply](images/step4-stolen-logins.png)

**What it showed:**

- **Saved passwords left the computer.** At 18:10:27 TrickBot uploaded two logins labelled "Edge passwords".
- **The theft succeeded.** The server answered `200 OK`.
- **Port 443 did not mean encrypted.** The upload used port 443 but was plain text, so anyone on the path could read it.

### Step 5: Check the pictures

The computer also downloaded files ending in `.png`. I extracted them without opening them, checked their real type and took their fingerprints.

```bash
mkdir -p /tmp/lab03
tshark -r evidence/lab03/*.pcap -q --export-objects http,/tmp/lab03
file /tmp/lab03/*.png
sha256sum /tmp/lab03/*.png
```

![Terminal output showing two .png files are Windows programs, with SHA-256 fingerprints](images/step5-fake-pictures.png)

**What it showed:** `mingup.png` and `saved(1).png` are Windows programs, not pictures. The third file, `saved.png`, is only a web page with a server error, left by a failed first attempt. A file's name proves nothing about its type.

### Step 6: Check the start and the last upload

Two questions were left: what happened before the first check-in, and what the final upload contained.

```bash
tshark -r evidence/lab03/*.pcap -Y 'tls.handshake.type==1' \
  -T fields -e frame.time_utc -e ip.dst \
  -e tls.handshake.extensions_server_name | head -1

tshark -r evidence/lab03/*.pcap -q -z follow,tcp,ascii,62 \
  | grep -E '^(User)?[Nn]ame:|Domain_Controller'
```

| Question | Result |
| --- | --- |
| First encrypted connection | 17:15:55, to fathekarim[.]com (173.254.250[.]226) |
| Domain controller named | StonyPebble-DC |
| Domain accounts listed | 8, including Administrator |
| Domain computers listed | 6, including the domain controller |

**What it showed:** the capture opens with a download from fathekarim[.]com, nine seconds before Emotet's first check-in. Unit 42 calls it a probable request for the Emotet program. The final upload gave the attacker a map of the company's network.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| fathekarim[.]com, 173.254.250[.]226 | Probable Emotet download | Block and hunt |
| 90.160.138[.]175, port 80 | Emotet server | Block and hunt |
| 167.99.105[.]11, port 8080 | Second Emotet server | Block and hunt |
| 102.164.208[.]44, port 449 | TrickBot server | Block and hunt |
| 103.220.47[.]220, port 447 | TrickBot server | Block and hunt |
| 110.39.160[.]66, port 447 | TrickBot server | Block and hunt |
| 186.47.209[.]222, port 443 | Received the stolen data | Block and hunt |
| 192.119.162[.]87, port 80 | Served the fake pictures | Block and hunt |

SHA-256 fingerprints of the two programs:

```
mingup.png    59e1711d6e4323da2dc22cdee30ba8876def991f6e476f29a0d3f983368ab461
saved(1).png  ed8dea5381a7f6c78108a04344dc73d5669690b7ecfe6e44b2c61687a2306785
```

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Web protocols | T1071.001 | Emotet check-ins sent as web posts |
| Non-standard port | T1571 | Encrypted traffic on ports 447 and 449 |
| Credentials from web browsers | T1555.003 | Passwords saved in Edge |
| Exfiltration over C2 channel | T1041 | Four uploads to 186.47.209[.]222 |
| Process discovery | T1057 | List of running programs uploaded |
| Domain account discovery | T1087.002 | Eight domain accounts uploaded |
| Ingress tool transfer | T1105 | Two Windows programs downloaded |
| Masquerade file type | T1036.008 | Programs named as .png pictures |

## How I would respond

1. **Disconnect DESKTOP-90XVB7Q from the network** but keep it switched on, so evidence in memory is not lost.
2. **Reset freddy.palmer's passwords from a clean computer** and sign out every session. Include the websites saved in Edge.
3. **Check the domain controller** for new accounts, new services and unusual sign-ins. Unit 42 notes that TrickBot's .png programs are used to infect domain controllers.
4. **Block the indicators and search for them** on every other computer.
5. **Watch the eight listed accounts** for unusual sign-ins, because the attacker now knows their names.
6. **Reinstall the computer** once the evidence is collected.

**Removing Emotet alone would not close the case.** TrickBot was already running, and the stolen passwords would still work until they were changed.

## What the capture could not prove

- **How the user was tricked.** The first packet is already the probable Emotet download, so any email or document that came before it is not recorded.
- **What that download contained.** The connection was encrypted.
- **Whether the two programs ran.** The capture shows them arriving, not what the computer did with them.
- **Whether the attacker reached the domain controller.** That needs its event logs.

## Skills practised

- Filtering network traffic with tshark and following a single conversation
- Recognising beaconing, unusual ports and unencrypted traffic on port 443
- Extracting files safely and checking their real type and fingerprint
- Building a timeline and mapping evidence to MITRE ATT&CK
- Writing an incident report that separates proof from suspicion

## Sources

- Evidence: [Emotet traffic captures](https://github.com/pan-unit42/wireshark-tutorial-Emotet-traffic) by Palo Alto Networks Unit 42, Example 4
- Emotet traffic: [Unit 42 Emotet tutorial](https://unit42.paloaltonetworks.com/wireshark-tutorial-emotet-infection/)
- TrickBot traffic: [Unit 42 TrickBot tutorial](https://unit42.paloaltonetworks.com/wireshark-tutorial-examining-trickbot-infections/)
- Techniques: [MITRE ATT&CK](https://attack.mitre.org/)
