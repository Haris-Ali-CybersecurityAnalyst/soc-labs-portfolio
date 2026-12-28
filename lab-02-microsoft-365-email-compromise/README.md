# Microsoft 365 email compromise

**Haris Ali** · 28 December 2026 · [PDF version](Microsoft-365-email-compromise.pdf)

An attacker used two staff accounts to copy company email in secret and give a lookalike account administrator rights. I traced it in the audit log and found why a password reset was not enough.

## Case at a glance

**The alert:** A.Thulile reported that replies about an invoice had gone missing. The password had already been changed, but strange activity continued.

| Question | Finding |
| --- | --- |
| Accounts used by the attacker | joey and A.Thulile |
| Attacker's address | 62.149.20[.]10 |
| How email was stolen | A company-wide rule sent secret copies to ITCornpany@gmail[.]com |
| Words that triggered the copy | password, payment, invoice, project |
| Lasting access | A lookalike account, ITCornpany, with eight admin roles |
| Mailboxes opened to that account | AdeleV, A.Thulile and HenriettaM |
| Date | 16 April 2021, 07:55 to 12:29 UTC |

This was a guided training lab, not an incident at an employer. The evidence is a public audit log of 5,373 events from Invictus Incident Response, which I searched with SQL. Malicious addresses are written with `[.]` so nobody can click them by accident.

## Attack timeline

| Time (UTC, 16 April 2021) | Event |
| --- | --- |
| 07:55:01 | Attacker's address signs in as joey |
| 12:04:39 | Same address signs in as A.Thulile |
| 12:07:14 | Inbox rule deletes mail from the attacker's mailbox |
| 12:08:47 | Company-wide rule starts copying email in secret |
| 12:11:35 | Lookalike account ITCornpany gets administrator roles |
| 12:13:13 to 12:14:01 | ITCornpany gets full access to three mailboxes |

## Investigation, step by step

The log is a table called `ual`. Each row records one action: who did it, when, and from which address.

### Step 1: Find the address that does not belong

I listed every address that signed in as A.Thulile, with the date each one first appeared.

```sql
SELECT ClientIP, count(DISTINCT Id) n, min(CreationTime) first
FROM ual
WHERE Operation='UserLoggedIn' AND UserId LIKE 'a.thulile%'
GROUP BY 1 ORDER BY n DESC
```

`count(DISTINCT Id)` counts each event once, because the export contains duplicates.

![Terminal output listing four sign-in addresses for A.Thulile](images/step1-sign-in-addresses.png)

**What it showed:** 62.149.20[.]10 first appeared at 12:04:39 on the day of the alert. The other three addresses had been in use since March. The number of sign-ins alone would not have exposed it, but the date did.

### Step 2: Follow the address, not the user

A new address is only a suspicion, because people travel and use VPNs. I removed the user from the search to see everything that address did.

```sql
SELECT DISTINCT CreationTime, UserId, Operation
FROM ual
WHERE ClientIP LIKE '62.149.20.10%'
ORDER BY 1
```

![Terminal output listing everything done from the attacker's address](images/step2-attacker-activity.png)

**What it showed:**

- **A second account was involved.** The address signed in as joey at 07:55:01, four hours before it used A.Thulile.
- **One source used both accounts.** At 12:04 it moved from joey to A.Thulile in 28 seconds.
- **Two new mail rules followed.** `New-InboxRule` ran at 12:07:14 and `New-TransportRule` at 12:08:47.

### Step 3: Read the two mail rules

An inbox rule affects one mailbox. A transport rule affects the whole company, and only an administrator can create one.

```sql
SELECT DISTINCT CreationTime, Operation, Parameters
FROM ual
WHERE Operation IN ('New-InboxRule','New-TransportRule')
  AND ClientIP LIKE '62.149.20.10%'
ORDER BY 1
```

![Terminal output showing the settings of the two mail rules](images/step3-mail-rules.png)

**What it showed:**

- **The first rule hides email.** It deletes everything A.Thulile receives from ITCornpany@gmail[.]com.
- **The second rule steals email.** It sends that address a blind copy of any company message containing `password`, `payment`, `invoice` or `project`.
- **The name is a trick.** It says "Co**rn**pany", with an r and an n, which looks like "Company".
- **Both rules were made to be missed.** Each is named with a single dot, and the second is set to `DoNotAudit`.

### Step 4: Look for new access

Next I checked whether anyone gained extra access in the minutes after the rules were created.

```sql
SELECT DISTINCT CreationTime, UserId, Operation, ObjectId
FROM ual
WHERE (Operation LIKE 'Add member%' OR Operation LIKE 'Add-Mailbox%')
  AND CreationTime BETWEEN '2021-04-16T12:09' AND '2021-04-16T12:18'
ORDER BY 1
```

![Terminal output showing roles and mailbox permissions being added](images/step4-new-access.png)

**What it showed:** A.Thulile's account gave roles to ITCornpany@dutchmasterz.onmicrosoft[.]com, a lookalike account inside the company. The full records list eight roles, including Global Administrator, the most powerful role in Microsoft 365. They also show that ITCornpany received full access to three mailboxes.

This is why a password reset was not enough. The mail rules and the lookalike administrator account would both survive it.

### Step 5: Check the browser and the sent email

I compared the browser details for both accounts, then listed the email sent after the takeover.

```sql
SELECT DISTINCT UserId, UserAgent
FROM ual
WHERE ClientIP='62.149.20.10' AND UserAgent LIKE 'Mozilla%'

SELECT DISTINCT CreationTime, UserId, substr(Item,1,60) item
FROM ual
WHERE Operation='Send' AND CreationTime LIKE '2021-04-16T12:2%'
```

![Terminal output showing the shared browser and passwords.txt sent twice](images/step5-browser-and-sent-email.png)

**What it showed:** both accounts reported the same browser, Firefox 87 on Ubuntu. That supports the idea of one attacker, although a browser name can be faked. A.Thulile's account also sent a file named `passwords.txt` twice, at 12:26:34 and 12:29:00.

### Step 6: Check for the same behaviour later

Forwarding is another way to steal email, so I searched for it on another account, GradyA.

```sql
SELECT DISTINCT CreationTime, Parameters
FROM ual
WHERE Operation='Set-Mailbox' AND UserId LIKE 'GradyA%'
  AND Parameters LIKE '%ForwardingSmtpAddress%'
ORDER BY 1
```

![Terminal output showing forwarding switched on and off](images/step6-forwarding.png)

**What it showed:** on 15 June 2021, GradyA's email was set to forward to ex@exdigy[.]net, with no copy kept in the mailbox. It was switched off 11 seconds later. This was two months after the attack, so I treated it as a separate lead.

### Step 7: Look for access that survives a password reset

An approved app can keep its access after a password changes, so app approvals matter in a case like this.

```sql
SELECT DISTINCT CreationTime, UserId, json_extract(raw,'$.Target[3].ID') app
FROM ual
WHERE Operation='Consent to application.'
  AND CreationTime LIKE '2021-04-16%'
ORDER BY 1
```

| Time (UTC) | Account | App approved |
| --- | --- | --- |
| 07:21:42 | joey | rnicrosoft |
| 07:34:51 | A.Thulile | rnicrosoft_office |
| 07:52:17 | joey | rnicrosoft_office, for the whole company |
| 08:42:20 | GradyA | Email Security Solution |

**What it showed:** two apps use the same spelling trick, "**rn**icrosoft". They asked for permission to read and send email. All three approvals came before the attacker's address first signed in at 07:55:01.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| 62.149.20[.]10 | Signed in to both accounts and created the rules | Block and hunt |
| ITCornpany@gmail[.]com | Received secret copies of email | Block and hunt |
| ITCornpany@dutchmasterz.onmicrosoft[.]com | Lookalike administrator account | Disable and hunt |
| rnicrosoft, rnicrosoft_office | Suspicious apps with email access | Remove and hunt |

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Cloud accounts | T1078.004 | Sign-ins as joey and A.Thulile |
| Email hiding rules | T1564.008 | Inbox rule that deletes messages |
| Email forwarding rule | T1114.003 | Company-wide blind-copy rule |
| Additional cloud roles | T1098.003 | Eight roles given to ITCornpany |
| Additional email delegate permissions | T1098.002 | Full access to three mailboxes |
| Masquerade account name | T1036.010 | "ITCornpany" imitates "ITCompany" |
| Cloud application integration | T1671 | Approved "rnicrosoft" apps |

## How I would respond

1. **Disable the ITCornpany account** and remove its roles, so the attacker loses administrator access first.
2. **Sign out every session for joey and A.Thulile,** reset their passwords and require multi-factor authentication.
3. **Export both mail rules as evidence, then delete them.**
4. **Remove the mailbox access and the two "rnicrosoft" apps.**
5. **Block the attacker's address** and search for it on every other account.
6. **Warn the finance team** about fake invoices and changed bank details.

**Resetting the password does not close the case.** The rules, the extra administrator and the approved apps all keep working until someone removes them.

## What the log could not prove

- **How the attacker first got in.** The apps are a strong lead. Both were registered in March from the two staff accounts, so the compromise may have started weeks before the alert.
- **What was inside `passwords.txt`.** The log keeps the file name and size, not the content. The email was sent through a Microsoft service address, not directly from the attacker's address.
- **Whether the usual address is safe.** The same Ubuntu browser details also appeared from 178.85.138.132 that morning, so that address needs checking too.
- **Whether other role changes that day were malicious.** A.Thulile's account also made GradyA, HenriettaM and JoniS administrators.

## Skills practised

- Searching Microsoft 365 audit logs with SQL: filters, grouping and removing duplicates
- Moving from one user to an address to find other affected accounts
- Recognising hidden mail rules, lookalike names and risky app approvals
- Building a timeline and mapping evidence to MITRE ATT&CK
- Writing an incident report that separates proof from suspicion

## Sources

- Evidence: [Office 365 audit log dataset](https://github.com/invictus-ir/o365_dataset) by Invictus Incident Response, used under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)
- Techniques: [MITRE ATT&CK](https://attack.mitre.org/)
