# From sign-in server to cloud email in 27 minutes

**Haris Ali** · 29 December 2026 · [PDF version](Golden-SAML-attack-investigation.pdf)

An attacker went after the key that a company uses to sign its staff in to Microsoft 365. Within 27 minutes, an app had permission to change mail and a mailbox had been read. I used logs from the company network and the cloud to follow each step.

## Case at a glance

**The question:** a user’s email was read through a program. Was the sign-in behind it real or forged?

| Question | Finding |
| --- | --- |
| Sign-in server targeted | ADFS01 |
| Account that read the key | `wardog` |
| Account used in the cloud | `pgustavo` |
| Main server queried | DC01, the domain controller |
| Cloud changes | An app gained `Mail.ReadWrite` and a secret |
| Impact | Email of `pgustavo` read through an app interface |
| Forged sign-in? | Likely, but not proven |
| When | 2 August 2021, 13:05 to 13:32 UTC |

This was a guided training lab, not an incident at an employer. The evidence is a public Golden SAML dataset from the Security Datasets project, recorded while the attack was recreated in a test network.

I searched four sets of records with SQL: Windows events, Microsoft 365 Defender, the Azure Active Directory audit log and the Office 365 activity log. Azure Active Directory is now called Microsoft Entra ID. I wrapped one long line in the first screenshot so it is easier to read.

## What is Golden SAML?

Many companies use their own server to sign staff in to cloud services. Here that server runs Active Directory Federation Services (AD FS). It works like a passport office.

| Passport office | Sign-in system |
| --- | --- |
| The office | ADFS01, the AD FS server |
| A passport | A SAML token, which says who you are |
| The official stamp | The token-signing certificate |
| The locked box that holds the stamp | The AD FS database |
| The key to the box | The DKM key, stored on the domain controller |
| The border guard who trusts the stamp | Microsoft 365 |

In a **Golden SAML** attack, the attacker steals the stamp and makes a passport for any user. The password is not needed, and the real office has no record of the passport.

## Attack timeline

| Time (UTC, 2 August 2021) | Where | What happened |
| --- | --- | --- |
| 13:05:33 | Company network | `wardog` reads the AD FS settings |
| 13:08:18 | Company network | First directory copy as `pgustavo` |
| 13:11:39 | Company network | `wardog` first reads the AD FS key |
| 13:13:02 | Company network | Second directory copy as `pgustavo` |
| 13:25:12 | Cloud | `pgustavo` updates an app |
| 13:27:20 | Cloud | App allowed to read and change mail |
| 13:29:25 | Cloud | Secret added to the app |
| 13:32:07 | Cloud | Email read through an app interface |

## Investigation, step by step

Steps 1 to 3 follow the attack inside the company network. Steps 4 and 5 follow it into the cloud. Step 6 tests whether the sign-in was forged.

### Step 1: Find who opened the locked box

The signing certificate is stored, encrypted, in the AD FS settings. SQL Server audit event 33205 records who reads them.

```bash
python3 lab.py sql "SELECT TimeGenerated, Computer,
  substr(RenderedDescription,instr(RenderedDescription,
  'session_server_principal_name'),75) who,
  substr(RenderedDescription,instr(RenderedDescription,
  'statement:'),85) what
  FROM saml_windows WHERE EventID='33205'"
```

![One row: wardog read ServiceSettings on ADFS01 at 13:05:33](images/step1-settings-read.png)

- **The account is the warning sign.** `wardog` read `ServiceSettings` directly. Normally only the server’s own service account needs to.
- **The box is still locked.** The certificate in these settings is encrypted, so the attacker also needs the key.

### Step 2: Find who took the key to the box

The key is kept on the domain controller, in a field meant for a contact’s photo. The long code below is the ID of that field, `thumbnailPhoto`. Event 4662 records access to directory objects.

```bash
python3 lab.py sql "SELECT TimeGenerated, EventID, Computer,
  SubjectUserName FROM saml_windows WHERE Properties
  LIKE '%8d3bca50-1d7e-11d0-a081-00aa006c33ed%'
  ORDER BY 1"
```

![Five rows: wardog read the key field on DC01 between 13:11:39 and 13:13:11](images/step2-key-reads.png)

Next I checked which program had searched the directory at the same time.

```bash
python3 lab.py sql "SELECT Timestamp, DeviceName,
  InitiatingProcessFileName app,
  InitiatingProcessAccountName user FROM saml_defender
  WHERE ActionType='LdapSearch' ORDER BY 1"
```

![Five rows: PowerShell on ADFS01, run by wardog, searched the directory between 13:11:39 and 13:15:30](images/step2-directory-searches.png)

| Time | On DC01 | On ADFS01 |
| --- | --- | --- |
| 13:11:39 | `wardog` read the field twice | PowerShell searched twice |
| 13:11:53 | `wardog` read it once | PowerShell searched twice |
| 13:13:11 | `wardog` read it twice | No matching search |
| 13:15:30 | No matching read | PowerShell searched once |

**Two logs support each other.** At 13:11:39 and 13:11:53 the times match to within a tenth of a second. One log shows what was read, and the other shows which program asked. The rows without a partner show why one log is not enough.

### Step 3: Spot the directory copy

Domain controllers copy the directory from each other. This is called replication, and other servers rarely have a reason to ask for it.

```bash
python3 lab.py sql "SELECT Timestamp, DeviceName,
  ActionType, AccountName FROM saml_defender
  WHERE ActionType LIKE '%replication%' ORDER BY 1"
```

![Two rows: ADFS01 requested directory replication as pgustavo at 13:08:18 and 13:13:02](images/step3-replication.png)

- **The request came from the wrong place.** ADFS01 is a sign-in server, not a domain controller, yet it asked twice.
- **A second account appears.** Both requests used `pgustavo`, not `wardog`.
- **This fits DCSync.** In that attack, someone pretends to be a domain controller to collect password data. The log does not show what was copied.

### Step 4: Follow the attack into the cloud

Twelve minutes after the second copy, the same account appeared in the cloud audit log.

```bash
python3 lab.py sql "SELECT TimeGenerated, OperationName,
  substr(InitiatedBy,instr(InitiatedBy,
  'userPrincipalName'),48) who
  FROM saml_aad ORDER BY 1"
```

![Four rows: pgustavo updated an app, added a permission grant and added a secret, which was logged twice](images/step4-cloud-changes.png)

```bash
python3 lab.py sql "SELECT substr(TargetResources,
  instr(TargetResources,
  'DelegatedPermissionGrant.Scope'),100) change
  FROM saml_aad WHERE OperationName LIKE '%grant%'"
```

![One row: the permission changed from User.Read to User.Read Mail.ReadWrite](images/step4-permission.png)

| Time | What `pgustavo` did |
| --- | --- |
| 13:25:12 | Updated an app, `SimuLandApp` |
| 13:27:20 | Raised its permission from `User.Read` to `User.Read Mail.ReadWrite` |
| 13:29:25 | Added a secret, `SimuLandCreds`, which works as a password for the app |

**This is a new way in.** The app could now read and change mail for a signed-in user. The secret stays on the app even if the user’s password is changed. It was logged twice, but it is one secret.

### Step 5: Find the damage

The Office 365 activity log shows what happened to the mailbox.

```bash
python3 lab.py sql "SELECT TimeGenerated, Operation,
  UserId, ClientInfoString FROM saml_office"
```

![One row: MailItemsAccessed for pgustavo at 13:32:07 with Client=REST](images/step5-mail-read.png)

- **Mail was read at 13:32:07.** That is less than three minutes after the secret was added.
- **A program read it.** `Client=REST` means the mail was read through a programming interface, the kind that apps use.

### Step 6: Test whether the sign-in was forged

When AD FS signs someone in, it can record event 1202 for the password check and event 1200 for the token it issues. A forged token never passes through the server, so neither event would exist. I counted every Windows event type.

```bash
python3 lab.py sql "SELECT EventID, count(*) n
  FROM saml_windows GROUP BY 1"
```

![Seven event types counted, with no event 1200 or 1202](images/step6-event-counts.png)

| Evidence | What it suggests |
| --- | --- |
| No event 1200 or 1202 | No record of a real token being issued |
| Events 412 and 501 are present | Some AD FS auditing was being collected |
| The dataset is a selection of records | The missing events may have been left out |

**My conclusion is likely, not proven.** The attacker reached for both the box and its key, and there is no record of a real sign-in. But someone who knew the password could also have signed in normally.

## Indicators and attack techniques

| Indicator | Role in the attack | Action |
| --- | --- | --- |
| `wardog` reading `ServiceSettings` | Access to the encrypted certificate | Disable |
| PowerShell directory searches on ADFS01 | Matches reads of the key | Hunt |
| Replication requested by ADFS01 | Possible DCSync | Hunt |
| `pgustavo` changing an app | Cloud access | Disable |
| `Mail.ReadWrite` on `SimuLandApp` | Permission to change mail | Remove |
| Secret `SimuLandCreds` | Way back in | Remove |

These behaviours map to MITRE ATT&CK, the standard catalogue of attacker techniques:

| Technique | ID | Evidence |
| --- | --- | --- |
| PowerShell | T1059.001 | Directory searches on ADFS01 |
| Private keys | T1552.004 | AD FS settings and key field read |
| DCSync | T1003.006 | Replication requested by ADFS01 (suspected) |
| SAML tokens | T1606.002 | No 1200 or 1202 events (suspected) |
| Account manipulation | T1098 | `Mail.ReadWrite` granted to the app |
| Additional cloud credentials | T1098.001 | `SimuLandCreds` added |
| Remote email collection | T1114.002 | `MailItemsAccessed` through REST |

## How I would respond

1. **Isolate ADFS01, but keep it on.** Save its memory and logs first. Staff sign in through it, so agree a backup sign-in plan with senior managers.
2. **Disable `wardog` and `pgustavo`,** and end their sessions on the network and in the cloud.
3. **Remove the app’s new secret and its `Mail.ReadWrite` permission.** Check every other app for similar changes.
4. **Rebuild ADFS01 from a clean source.** New certificates are not safe on a server the attacker may still control.
5. **Replace the token-signing certificate twice,** update Microsoft Entra ID and delete the old certificates. Replace the server’s SSL certificates too.
6. **Revoke refresh tokens** so that affected users must sign in again.
7. **Reset both users’ passwords, all administrator passwords and `krbtgt` twice,** because password data may have been copied.
8. **Find out which emails were read,** and tell the data protection team.
9. **Add alerts** for reads of the AD FS key, replication from servers that are not domain controllers, and new app secrets or mail permissions.

**Why replace the certificate twice?** Microsoft Entra ID remembers the previous certificate as well as the current one. After one replacement, a token signed with the stolen certificate might still work. The second replacement pushes the old one out.

## What the evidence could not prove

- **That the sign-in was forged.** The missing events fit Golden SAML, but the dataset is only a selection.
- **That the box was opened.** I saw the settings and the key being read, not the certificate being decrypted.
- **What the directory copy contained.** The log records the request only.
- **That the new secret was used to read the mail.** The timing fits, but I did not find a direct link.
- **How many emails were read.** The full mail record lists them. Counting them is the next step.

## Skills practised

- Following one attack across a company network and the cloud with SQL
- Investigating AD FS, Active Directory, Microsoft Entra ID and Office 365 logs
- Matching two logs by time to confirm one action
- Recognising the signs of DCSync and Golden SAML
- Reviewing app permissions and secrets
- Separating what is likely from what is proven
- Mapping evidence to MITRE ATT&CK

## Sources

- Evidence: [Security Datasets](https://github.com/OTRF/Security-Datasets), Golden SAML AD FS mail access
- AD FS events: [Microsoft guide to AD FS auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/technical-reference/auditing-enhancements-to-ad-fs-in-windows-server)
- Recovery: [Microsoft guide to emergency replacement of AD FS certificates](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-emergency-ad-fs-certificate-rotation)
- Techniques: [MITRE ATT&CK, forged SAML tokens](https://attack.mitre.org/techniques/T1606/002/)
