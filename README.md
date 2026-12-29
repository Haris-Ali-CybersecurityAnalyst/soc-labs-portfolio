# SOC Labs Portfolio

Security incident investigations by **Haris Ali**. Each lab starts from an alert, a scan or an AI agent's decision, works through the evidence step by step, and ends with a response plan. Each write-up also says what the evidence could not prove.

| Lab | Starting point | What I found | Tools |
| --- | --- | --- | --- |
| [Lab 1: RedLine infostealer](lab-01-redline-infostealer/) | One computer sent half a megabyte to an unknown address | A stolen browser login and Word document, traced to the malware's server | `tshark`, MITRE ATT&CK |
| [Lab 2: Microsoft 365 email compromise](lab-02-microsoft-365-email-compromise/) | Invoice replies went missing, even after a password change | Hidden mail rules and a lookalike administrator account, traced to one address | SQL, Microsoft 365 audit log, MITRE ATT&CK |
| [Lab 3: Emotet and TrickBot infection](lab-03-emotet-trickbot/) | A workstation sent data to a bare IP address for three hours | Two pieces of malware on one computer, stolen browser passwords and programs disguised as pictures | `tshark`, MITRE ATT&CK |
| [Lab 4: IcedID with a hands-on attacker](lab-04-icedid-hands-on-attacker/) | A long connection on port 443 was not normal encrypted traffic | Malware on one computer, an attacker listing the network through it, and a second computer to check | `tshark`, MITRE ATT&CK |
| [Lab 5: Qakbot to the domain controller](lab-05-qakbot-domain-controller/) | A workstation contacted dozens of mail servers, then random services appeared on the domain controller | The same malware file copied to the server three times, proved by its fingerprint | `tshark`, SHA-256, MITRE ATT&CK |
| [Lab 6: Log4Shell on Linux and Windows](lab-06-log4shell/) | Two web servers called an unknown address straight after receiving a web request | One flaw attacked in two ways, and a detection rule that covers both | `tshark`, Sysmon, SQL, Sigma, Splunk, Microsoft Defender, MITRE ATT&CK |
| [Lab 7: AWS account attack](lab-07-aws-account-attack/) | One address made 2,154 requests to a cloud account in 35 minutes | Which actions failed and which worked: 20 secrets read, data shared outside and back doors created, then removed | SQL, AWS CloudTrail, MITRE ATT&CK |
| [Lab 8: APT29-style attack across two computers](lab-08-apt29-style-attack/) | A user opened a program disguised as a document | A Windows security prompt bypassed, two back doors, a second computer reached in 19 minutes and an attempt to erase the evidence | SQL, Sysmon, Windows event logs, MITRE ATT&CK |
| [Lab 9: Golden ticket attack on a Windows domain](lab-09-golden-ticket/) | An account with no recorded sign-in was given access to two computers | A forged Kerberos pass, proved with two sources of evidence, 22 minutes after one click | SQL, Sysmon, Windows Security and PowerShell logs, MITRE ATT&CK |
| [Lab 10: Suspected Golden SAML attack](lab-10-golden-saml/) | A program read a user's email minutes after an app gained new access | The sign-in server's settings and key read, then a cloud app given mail access. A forged sign-in is likely, not proven | SQL, AD FS, Active Directory, Microsoft Entra ID and Office 365 logs, MITRE ATT&CK |
| [Lab 11: What to fix first](lab-11-vulnerability-management/) | A scan of seven servers returned 413 findings | 16 to fix first, a server the scanner could not see inside and one that already showed signs of a break-in | SQL, CISA KEV, EPSS, OSV-Scanner, Suricata, MITRE ATT&CK |
| [Lab 12: Checking an AI SOC agent](lab-12-checking-an-ai-soc-agent/) | An AI agent closed an alert on the main server as harmless, with 96% confidence | Five of its eight reasons were false and the alert was a real attack. A safer review rule cut missed attacks from 6 to 0 in a 14-case test | SQL, Sysmon, Windows Security and System logs, MITRE ATT&CK |

These are guided training labs that use public evidence, not incidents at an employer. No malware or packet captures are stored here. Each write-up links to its source.

## Contact

[LinkedIn](https://www.linkedin.com/in/harisali-infosec) · [More labs on GitHub](https://github.com/Haris-Ali-CybersecurityAnalyst/cybersecurity-labs-portfolio)
