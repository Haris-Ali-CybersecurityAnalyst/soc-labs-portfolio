# AWS account attack: what was tried and what worked

**Haris Ali** · 28 December 2026 · [PDF version](AWS-account-attack-investigation.pdf)

Someone with working keys to an Amazon Web Services (AWS) account made 2,154 requests in 35 minutes. I used the account's own log to separate what they only tried from what worked, then followed the data they shared and the back doors they made.

## Case at a glance

**The question:** one address suddenly made thousands of requests to a cloud account, and many of them failed. What did it achieve, and what needs fixing first?

| Question | Finding |
| --- | --- |
| Account used | The IAM user `bert-jan` |
| Main source address | 192.168.10.20 |
| Activity | 2,154 requests, 271 failed |
| Most serious result | 60 successful reads of 20 stored secrets |
| Data shared outside | A server image, a disk copy and a database copy |
| Back doors | Users, access keys, a changed role and a trust anchor |
| When | 10 July 2023, 11:54 to 12:29 UTC |

This was a guided training lab, not an incident at an employer. The evidence is a public set of CloudTrail logs from Invictus Incident Response. CloudTrail is the AWS record of who did what in an account. I searched it with SQL.

The attack was simulated with Stratus Red Team, a testing tool, so its name appears in the results. The tool also builds its own test targets, so the request count includes that setup work.

## Attack timeline

| Time (UTC, 10 July 2023) | Action | Result |
| --- | --- | --- |
| 11:54:47 | Get Windows passwords | Failed |
| 11:57:22 | Use a server role from outside | Worked |
| 11:57:50 | Start reading 20 secrets | Worked |
| 12:00:42 | Stop a CloudTrail log | Failed |
| 12:02:26 | Delete a network flow log | Worked |
| 12:06:42 | Start large servers | Failed |
| 12:11:01 | Share a server image, then a disk | Worked |
| 12:22:06 | Share a database copy | Worked |
| 12:24:49 | Create an administrator | Worked |
| 12:28:24 | Start removing users and keys | Worked |

## Investigation, step by step

Steps 1 to 3 find the attacker and what they achieved. Steps 4 and 5 follow the data and the back doors. Step 6 finds whose key was used.

### Step 1: Find the noisiest address

I counted the requests from each address and how many failed. In this log, an empty `errorCode` means that no error was recorded.

```bash
python3 lab.py sql "SELECT sourceIPAddress, count(*) n,
  sum(errorCode IS NOT NULL) failed,
  min(eventTime) first, max(eventTime) last
  FROM cloudtrail GROUP BY 1 ORDER BY n DESC LIMIT 5"
```

![Terminal output listing five sources, with 192.168.10.20 first at 2,154 requests and 271 failures](images/step1-addresses.png)

**What it showed:**

- **192.168.10.20 stands out.** It made about one request every second for 35 minutes. That speed suggests a tool, not a person clicking.
- **About 1 in 8 requests failed.** That can happen when someone tests what a key is allowed to do.
- **Two names belong to AWS itself.** `AWS Internal` and `secretsmanager.amazonaws.com` are Amazon services working in the background.

### Step 2: Separate tried from done

A log entry shows that someone asked for something, not that they got it. I picked six high-risk actions and grouped them by result.

```bash
python3 lab.py sql "SELECT eventName,
  coalesce(errorCode,'SUCCESS') result, count(*) n
  FROM cloudtrail WHERE eventName IN ('GetPasswordData',
  'GetSecretValue','StopLogging','DeleteFlowLogs',
  'RunInstances','LeaveOrganization') GROUP BY 1,2"
```

![Terminal output with eight rows showing each action, its result and its count](images/step2-tried-or-done.png)

| Action | Result | Meaning |
| --- | --- | --- |
| `GetSecretValue` | Worked 60 times | Stored secrets were read: 20 secrets, three times each |
| `DeleteFlowLogs` | Worked once | A record of network traffic was turned off |
| `RunInstances` | Worked twice, failed 6 times | Two servers started. An account limit blocked two larger requests |
| `GetPasswordData` | Failed 29 times | No Windows passwords were taken this way |
| `StopLogging` | Failed 3 times | The log it named did not exist |
| `LeaveOrganization` | Failed once | The account stayed under company control |

**This changes the priority.** The 29 password attempts look alarming, but they all failed. The secret reads raise no error at all, and they matter most.

### Step 3: Catch the stolen server role

An AWS server can be given a role, which works like a staff badge with temporary keys. I checked which addresses used one server's role.

```bash
python3 lab.py sql "SELECT sourceIPAddress, count(*) n,
  min(eventTime) first FROM cloudtrail
  WHERE userType='AssumedRole' AND userArn LIKE '%steal%'
  GROUP BY 1"
```

![Terminal output showing the same role used from 192.168.10.20 and 3.225.16.109](images/step3-stolen-role.png)

**What it showed:** the server at 3.225.16.109 used its role at 11:57:16. Six seconds later, 192.168.10.20 used the same role. A server's role should normally be used only from that server, so this is strong evidence that its temporary keys were stolen.

### Step 4: Find data shared outside

An attacker in the cloud does not have to download anything. They can give another AWS account permission to copy it. I looked for permissions being added or removed.

```bash
python3 lab.py sql "SELECT eventTime, eventName, requestParameters
  FROM cloudtrail WHERE eventName LIKE 'Modify%Attribute'
  AND errorCode IS NULL AND (requestParameters LIKE '%add%'
  OR requestParameters LIKE '%remove%') ORDER BY 1"
```

![Terminal output showing an image, a disk snapshot and a database snapshot shared with other accounts, then unshared](images/step4-shared-outside.png)

| What was shared | Shared | Unshared | Open for |
| --- | --- | --- | --- |
| Server image | 12:11:01 | 12:11:57 | 56 seconds |
| Disk snapshot | 12:11:28 | 12:11:57 | 29 seconds |
| Database snapshot named `exfiltration` | 12:22:06 | 12:28:24 | 6 minutes 18 seconds |

The database copy was shared with account 193672423079. Removing access later does not undo a copy that was already made, so I would treat all three as stolen.

### Step 5: Find the back doors

A back door lets an attacker return after the first key is disabled. I listed successful changes to users, keys, policies, roles and trust anchors.

```bash
python3 lab.py sql "SELECT eventTime, eventName,
  substr(requestParameters,1,90) p FROM cloudtrail
  WHERE errorCode IS NULL AND eventName IN ('CreateUser',
  'DeleteUser','CreateAccessKey','DeleteAccessKey',
  'AttachUserPolicy','DetachUserPolicy','CreateTrustAnchor',
  'DeleteTrustAnchor','UpdateAssumeRolePolicy') ORDER BY 1"
```

First, the back doors were made:

![Nine log rows from 12:23:05 to 12:27:13 creating users, access keys, an administrator policy link and a trust anchor](images/step5-backdoors-created.png)

Then they were removed:

![Nine log rows from 12:28:24 to 12:28:35 deleting the keys, users and trust anchor](images/step5-clean-up.png)

**What it showed:**

- **A new administrator appeared at 12:24:49.** `malicious-iam-user` was created, given `AdministratorAccess` and had its own key one second later.
- **Certificates were a second way in.** The trust anchor created at 12:27:13 tells AWS to trust certificates from an outside issuer, a step towards signing in without a password or key.
- **The clean-up looks automated.** Six changes happened in one second, at 12:28:24. By 12:28:35 all four new users were gone.

**Checking the account today would show none of these users.** Only the log still has them.

### Step 6: Find whose key was used

Blocking an address is not enough if the key still works. I listed which named users made requests, and from where.

```bash
python3 lab.py sql "SELECT sourceIPAddress, userArn, count(*) n
  FROM cloudtrail WHERE userType='IAMUser'
  GROUP BY 1,2 ORDER BY n DESC LIMIT 4"
```

![Terminal output showing bert-jan used from 192.168.10.20, 10.8.8.10 and AWS Internal, and benjamin from 10.248.16.43](images/step6-whose-key.png)

**What it showed:**

- **The attack used `bert-jan`.** That user made 2,104 of the 2,154 requests from 192.168.10.20.
- **`bert-jan` was also active from 10.8.8.10.** This could be the real person or the attacker. In a real case I would phone them and ask.
- **`benjamin` is a different user.** Nothing I found links their 89 requests to the attack, but 14 requests from that address failed, so they deserve a quick check.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| Access keys of `bert-jan` | Used for most of the attack | Disable |
| 192.168.10.20 | Main attack address | Hunt |
| 10.8.8.10 | Also used `bert-jan` | Ask the user |
| Account 193672423079 | Given the database copy | Alert and hunt |
| `malicious-iam-user` | New administrator | Hunt |
| `malicious-rolesanywhere-trust-anchor` | Certificate back door | Hunt |

The 192.168 and 10 addresses are private, so they only help inside this lab.

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| Cloud accounts | T1078.004 | `bert-jan` and a server role misused |
| Cloud secrets management stores | T1555.006 | 60 successful `GetSecretValue` calls |
| Disable or modify cloud log | T1685.002 | `DeleteFlowLogs` worked, `StopLogging` failed |
| Transfer data to cloud account | T1537 | Image, disk and database copies shared |
| Create cloud account | T1136.003 | `malicious-iam-user` created |
| Additional cloud credentials | T1098.001 | New access keys |
| Additional cloud roles | T1098.003 | `AdministratorAccess` attached |

## How I would respond

1. **Disable the access keys of `bert-jan` and revoke active role sessions.** A stolen role's temporary keys can keep working until they expire or are revoked.
2. **Change all 20 secrets that were read,** and check where each one was used.
3. **Treat the image, disk and database copies as stolen.** Tell the data protection team.
4. **Look for anything left behind:** users, keys, role changes, trust anchors and servers.
5. **Turn network flow logs back on** and limit who can change logging.
6. **Require multi-factor authentication** and give each user only the access they need.
7. **Add alerts** for server roles used elsewhere, outside sharing and new administrators.

**Deleting the attacker's users is not the end.** Stolen secrets work until they are changed.

## What the evidence could not prove

- **How the keys were stolen.** I saw them being used, not how the attacker got them.
- **Whether anyone copied the shared data.** The log only shows access was given.
- **Who was behind 10.8.8.10.** It could be the real user or the attacker.
- **Whether other logging changes worked.** I checked `StopLogging` and `DeleteFlowLogs` only. `DeleteTrail` and `PutEventSelectors` are the next check.

## Skills practised

- Investigating AWS CloudTrail logs with SQL
- Separating failed attempts from successful actions
- Spotting a stolen server role from its source addresses
- Tracing shared data, back doors and their clean-up
- Mapping evidence to MITRE ATT&CK

## Sources

- Evidence: [AWS dataset](https://github.com/invictus-ir/aws_dataset) by Invictus Incident Response, July 2023
- Stolen role credentials: [Amazon GuardDuty IAM finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)
- Response guidance: [Revoking IAM role sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)
- Techniques: [MITRE ATT&CK](https://attack.mitre.org/)
