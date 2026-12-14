# Persistence & Autostart Auditor

The `Persistence` module inventories Windows autostarts and reports changes.
It never executes, disables, edits, or removes an entry. It is enabled by
default and runs inside the hub alongside the other modules.

## Coverage

- **Registry:** `Run` and `RunOnce` under
  `Software\Microsoft\Windows\CurrentVersion` in the local machine hive
  (32-bit and 64-bit views), the hub account's own hive, and the hive of
  every signed-in user (`HKEY_USERS\<SID>`). See
  [whose keys are read](#whose-run-keys-and-startup-folders-are-read).
  Reports the value type and literal command, without expanding variables.
- **Startup folders:** the common Startup folder, the hub account's own,
  and each signed-in user's, or an explicit folder list. Inventories direct
  files and hashes their contents.
  A changed shortcut or script produces an alert. `desktop.ini` is ignored.
  Shortcuts are not executed or resolved, and their target binaries are not
  hashed. Large or unreadable files make that folder's inventory incomplete.
- **Scheduled tasks:** tasks visible to the hub's account, queried using the
  in-box Windows PowerShell at its full system path. Compares task actions,
  principal, enabled setting, and common trigger fields. Transient runtime
  state is excluded. This is not a full comparison of task XML or every task
  setting. Each query has a 60-second timeout and bounded output.
- **Services:** every Win32 service under
  `HKLM\SYSTEM\CurrentControlSet\Services` that starts automatically,
  including per-user service templates. Records the type, start type,
  `ImagePath`, `ServiceDll` (for services hosted in `svchost.exe`),
  account (`ObjectName`) and failure command, without expanding variables.
  A service switched to start automatically appears as added; one switched
  to manual or disabled appears as removed. Per-user service instances
  (the `_1a2b3c` copies Windows creates at each sign-in) and kernel drivers
  are left out. Read from the registry only; the Service Control Manager is
  not opened.
- **WMI event subscriptions:** permanent subscriptions in
  `root\subscription`, queried with the in-box Windows PowerShell like
  scheduled tasks: every `__EventFilter` (query, namespace), every
  `__EventConsumer` of any class with all its own properties (for example a
  `CommandLineEventConsumer`'s command or an `ActiveScriptEventConsumer`'s
  script), and every `__FilterToConsumerBinding`. The creator's SID is
  recorded. Entries are named `Filter/<name>`, `Consumer/<class>/<name>` and
  `Binding/<filter> -> <consumer>`. Windows itself ships a few (such as
  *SCM Event Log Filter*); they become part of the first baseline.

The first successful inventory of each source becomes its baseline, with an
informational entry. Existing entries are **not certified safe**. Subsequent
checks report additions and changes as warnings, and removals as information,
including previous and current values. The exceptions are WMI subscriptions
and services in user-writable folders, which are critical, and routine task
rescheduling and service version updates, which are informational; see
[How alerts are graded](#how-alerts-are-graded). The baseline advances automatically
after observing changes; it is a last-observed inventory, not an approved list
(for that, see [approving entries](#approving-entries-as-known-good)).
It survives hub restarts. Polling defaults to five minutes.

Long values are explicitly truncated in alert messages so both previous and
current excerpts fit. The baseline retains the complete observed values.

Alerts appear in normal hub logs and the [shared alert feed](../../docs/alerts-and-tray.md).
The tray companion displays warnings and critical alerts as Windows balloons.

## Approving entries as known-good

The baseline moves on by itself, so a change alerts once. Some entries come
back, though: an app that removes and re-adds its Run value, a task that
flips between two settings, a vendor tool that recreates its WMI
subscription. Once you have looked at such an entry, you can approve it so
that it stops alerting in that exact form:

1. On the dashboard's Alerts tab, select the *Autostart entry added* or
   *Autostart entry changed* alert (or the `VERIFY_*` alert that follows it)
   and choose **Approve as baseline…**. You can select several.
2. Windows asks for administrator permission and the settings editor opens on
   this module's page with one new line per entry in **Approved entries**.
3. **Save and restart hub** saves it like any other setting (checked, backed
   up, hub restarted). The dashboard then marks those alerts acknowledged.

An approval is the entry's source and name plus the SHA-256 of the exact
value the auditor recorded (the command, task definition, service settings,
Startup file hash or WMI properties shown as *Current* in the alert):

```json
"Persistence": {
  "ApprovedEntries": [
    "sha256:3f0c…e81a Registry/HKCU/Run/OneDrive"
  ]
}
```

When that entry is added, or changes, to exactly that value, there is no
alert; a line in the hub's log (and the dashboard's Activity tab) says it
matched an approval. Any other value raises the usual alert, graded and
verified as before, and removals are still reported. An approval does not
pin the contents of the program a command runs; the auditor never did. To
revoke one, remove its line in the settings editor and save. `IgnoredEntries`
remains the way to silence every change to an entry.

The hash comes from the last line of each `ENTRY_ADDED` and `ENTRY_CHANGED`
message, `Fingerprint: sha256:<hash>`, which the auditor always writes after
any text taken from the entry itself. A source/entry name longer than 512
characters is shortened in the alert and cannot be approved from the
dashboard.

## Verifying changed scheduled tasks

An alert says *that* an entry changed. Verification collects evidence about
*what* changed and whether it looks expected. When a scheduled task or a
service is added or changed, the hub verifies it automatically (on by
default) and raises one more alert with the outcome. Services are covered in
[verifying changed services](#verifying-changed-services); the rest of this
section describes scheduled tasks.

| Outcome | Alert | Meaning |
|---|---|---|
| **Checks passed** | `VERIFY_PASSED` (Info) | Known configuration, expected file, valid signature, no unexpected changes. |
| **Needs review** | `VERIFY_NEEDS_REVIEW` (Warning) | An unknown handler, an unfamiliar or missing signature, a missing file, or a check that could not be completed. |
| **Suspicious** | `VERIFY_SUSPICIOUS` (Critical) | The program or COM class was changed (other than a recognized move to a newer version folder), a program moved to an older version, the task gained highest privileges or now runs as SYSTEM or Administrators, a per-user COM registration overrides the machine or packaged one, a signature is invalid, the signer or package is not the expected one, other accounts can change a privileged entry's file or folders, the path goes through a link, or the task differs from the trusted baseline. |

### How alerts are graded

Windows and many updaters reschedule their own tasks all the time, so a change
alert is graded by what changed. Nothing is suppressed: every change still
raises `ENTRY_CHANGED`, is stored with its evidence, and is verified.

| What changed | `ENTRY_*` alert | Verification alert |
|---|---|---|
| Only trigger timing (start or end time, delay, repetition, days or months) of an existing trigger | `ENTRY_CHANGED` as **Info**, titled *schedule timing only* | Usually `VERIFY_PASSED` (Info) for signed Windows tasks; any failed check still raises Warning or Critical |
| A new task, Run value, Startup file or service | `ENTRY_ADDED` (Warning) | Tasks and services: the outcome, as above |
| A new or changed WMI event subscription (filter, consumer or binding) | `ENTRY_ADDED` / `ENTRY_CHANGED` as **Critical**, titled *WMI event subscription* | Not verified |
| A new or changed service whose program or DLL is in a user-writable folder (a user profile, ProgramData, Public, `C:\Windows\Temp`) | `ENTRY_ADDED` / `ENTRY_CHANGED` as **Critical**, titled *service runs from a user-writable folder* | `VERIFY_SUSPICIOUS` (Critical) |
| Only the folder of a service's program or DLL, same file name, both inside Windows, Program Files or Defender's platform folder (how Defender and many updaters install new versions), moving to a **newer** version | `ENTRY_CHANGED` as **Info**, titled *service updated in place* | Usually `VERIFY_PASSED` (Info); any failed check still raises Warning or Critical |
| Only the version folder of a task's program, same file name, inside protected folders, moving to a **newer** version; arguments, account, privileges, enabled state and triggers unchanged | `ENTRY_CHANGED` as **Info**, titled *program updated in place* | `VERIFY_PASSED` only for a [trusted versioned component](#trusted-versioned-components) whose every check passes (the Defender platform tasks); other tasks `VERIFY_NEEDS_REVIEW` |
| A task's or service's program moving to an **older** (or same-numbered) version folder | `ENTRY_CHANGED` (Warning), titled *program moved to an older version* for tasks | `VERIFY_SUSPICIOUS` (Critical) |
| A new per-user Windows feature task with the shape of a [trusted packaged-COM definition](#trusted-packaged-com-tasks) (`\SoftLanding\<your SID>\…`, one known COM class, limited rights) | `ENTRY_ADDED` as **Info**, titled *Windows feature task* | `VERIFY_PASSED` only when the package, file, signature, publisher and folder all check out |
| What a task does or what starts it: arguments, account, a re-enabled task, a trigger added or removed or changed in type, event or user | `ENTRY_CHANGED` (Warning) | `VERIFY_NEEDS_REVIEW` (Warning) or worse |
| The program or COM class a task runs, a gain of privileges (highest privileges, SYSTEM, Administrators), an invalid signature, a mismatch with the trusted baseline | `ENTRY_CHANGED` (Warning) | `VERIFY_SUSPICIOUS` (Critical) |

The timing-only, updated-in-place and Windows-feature downgrades apply only when automatic
verification will follow (`AutoVerifyAlerts` on, a scheduled task or
service). With it off, or for Run keys and Startup files, which are not
verified, those changes stay warnings. The critical grades apply either way. The
grade comes from the before/after definitions the auditor logged, which cover
the fields listed under *Coverage*; a change to a task setting outside them is
not seen at all. A Critical outcome is a strong reason to look, not proof of
compromise, and a Warning or Info one is not proof of safety.

None of these is a verdict that the task is harmless. A valid signature shows
who published a file, not what a task makes it do, and a Microsoft signature
never hides another warning: `powershell.exe -enc …` is Microsoft-signed and
still needs review. Anything that cannot be checked (a missing file, access
denied, a profile that is not loaded, a variable such as `%TEMP%` that depends
on the account) makes the result *needs review*, never *passed*.

### What is checked

| Check | How |
|---|---|
| Change in the alert | The definitions logged before and after the change, compared field by field (for example `Triggers[0].StartBoundary`). A changed program or COM class, or a gain of privileges, fails; changed arguments or account, a re-enabled task, or a trigger added, removed or changed in type, event, user or enabled state need review; a change to trigger timing only passes. |
| Current task | Read from the Task Scheduler API (`ITaskService`, `IRegisteredTask.Xml`). A removed task needs review. |
| Current task vs. alert | Has it changed again since the alert? Accounts are compared by SID, so `NETWORK SERVICE` and `S-1-5-20` match. Schedule drift is reported but passes. |
| Known configuration | The trusted baseline of Windows components, or, for a changed task, what it runs and its account being unchanged from the earlier recording. A new task that is in neither needs review. |
| COM registration | For COM handler actions: the CLSID is validated, then looked up in `HKLM\SOFTWARE\Classes\CLSID` (64-bit view, with the 32-bit view noted when it differs) and in the per-user classes of the account the task runs as, or of every signed-in user for tasks that run as whoever signs in. `TreatAs` redirections are followed. |
| Expected file / location | The registered DLL or program against the trusted baseline; tasks under `\Microsoft\Windows\` that run files from outside Windows or program folders need review. |
| Program / handler file | Exists; size, SHA-256, file version, product and company, timestamps. Links (reparse points) need review. Network paths are never opened (that would contact the host as the hub's account); device paths and alternate data streams fail. |
| Signature, publisher | WinVerifyTrust on the file, including Windows catalog signatures (most system DLLs, such as `sppcext.dll`, are catalog-signed). Revocation uses cached data only, so a check never waits on the network. Publishers other than Microsoft need review unless listed in `FamiliarPublishers`. |
| Host program | `cmd`, `powershell`, `rundll32`, `mshta` and similar run what their arguments say; shown with the arguments and always needs review. |
| Folder permissions | Who can change the target file and every folder above it, read from their access control lists (owner, allow and deny entries, inherit-only entries ignored), and whether any of them is a link (junction, symlink, mount point). Only SYSTEM, Administrators, TrustedInstaller and service SIDs may write. A link anywhere on the path fails. Others able to write fails for a task that runs as SYSTEM, Administrators or with highest privileges, and needs review otherwise (a user writing their own task's program gains nothing). Unreadable permissions are *Unknown*. |
| File identity | For trusted versioned components only: the file's version resource must name the expected program (`OriginalFilename`) and the version of the folder it sits in. A renamed Microsoft program, or a file older than its folder, fails; a file without that metadata is *Unknown*. |
| Component services | For trusted versioned components only: the component's own services are read again now (for Defender, `WinDefend` and, when installed, `MDCoreSvc`) and must run from the same version folder. A service on another version or running something else needs review; an unreadable one is *Unknown*. |
| Handler package | For trusted packaged-COM tasks only: the COM class must be registered by Windows' in-box package (name and publisher ID), installed in `%SystemRoot%\SystemApps\<package family>`, and served by the expected file there. |

#### Trusted versioned components

Some Windows components install each update into a new version folder and
point their tasks and services at it. Defender's platform does this
(`%ProgramData%\Microsoft\Windows Defender\Platform\4.18.26100.4-0` →
`…\4.18.26110.10-0`), and before this was understood each update raised four
critical alerts for the Defender tasks. `TrustedBaseline.VersionedTasks`
describes the four Defender tasks (`Windows Defender Cache Maintenance`,
`Cleanup`, `Scheduled Scan`, `Verification`) by stable facts only: the version
root, the program (`MpCmdRun.exe`), the arguments Windows uses, the account
(SYSTEM), the run level (highest), the expected signer (*Microsoft Windows
Publisher*) and the services that move with them. No version, hash or path
prefix is trusted.

A change to one of these tasks passes only when **all** of the following hold:

1. The logged change is *only* the version folder of the same program, to a
   **newer** version. Arguments, account, privileges, enabled state and
   triggers are unchanged. A downgrade or a differently spelled folder of
   the same version fails.
2. The current task has one action running `<root>\<version>\MpCmdRun.exe`,
   spelled plainly (no `..`, trailing dots, 8.3 short names, streams,
   variables that depend on the account, or search-order lookups), with
   known arguments, as SYSTEM, with highest privileges.
3. The file exists, has a valid Authenticode signature from the expected
   signer (a Microsoft signature from another certificate fails), and its
   version resource names `MpCmdRun.exe` and the folder's version.
4. No one but SYSTEM, Administrators, TrustedInstaller or service SIDs can
   change the file or any folder above it, and none of them is a link.
5. `WinDefend` (and `MDCoreSvc` when installed) runs from the same version
   folder now.

A check that could not be completed (permissions unreadable, services
unreadable, no version resource) leaves the outcome at *needs review*. A task
that is not a trusted versioned component and only changed version folder
inside protected folders gets an Info `ENTRY_CHANGED` but needs review, never
passes on that basis. The passing `VERIFY_PASSED` alert names the update
(*Recognized update: Microsoft Defender platform 4.18.26100.4-0 →
4.18.26110.10-0*).

#### Trusted packaged-COM tasks

Windows 11 creates per-user tasks under `\SoftLanding\<user SID>\` (tips and
notifications) and removes and re-creates them often. Their COM handlers are
registered through Packaged COM (`HKLM\SOFTWARE\Classes\PackagedCom`) by the
in-box package `MicrosoftWindows.Client.CBS_cw5n1h2txyewy`, not under
`HKLM\SOFTWARE\Classes\CLSID`, so they used to be reported as *not
registered*. Verification now also reads Packaged COM registrations for any
COM handler that has no classic registration. A per-user registration that
overrides a packaged class fails, as a hijack. A server path that leaves the
package's folder fails. Two packages claiming the class, or a package whose
install location cannot be read, need review.

`TrustedBaseline.PackagedComTasks` lists the SoftLanding folder, its three
CLSIDs, the package name and publisher ID, the server
(`SoftLandingTask\SoftLandingTask.exe`) and the signer (*Microsoft Windows*).
Such a task passes only when it is exactly `\SoftLanding\<user SID>\<name>`,
has one COM handler from that list, runs as that same user with limited
rights, the class is registered by that package installed in
`%SystemRoot%\SystemApps`, and the file, signature, publisher and folder
checks pass. Running as SYSTEM, as another user, or with highest privileges
fails.

The reference case is `\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask`,
whose COM handler `{B1AEBB5D-EAD9-4476-B375-9C3ED9F32AFC}` is served by
`C:\Windows\System32\sppcext.dll`. Windows reschedules it regularly, so it
often raises `ENTRY_CHANGED`; verification reports that only
`Triggers[0].StartBoundary` changed, and independently confirms the current
registration, the DLL and its Microsoft Windows catalog signature. The
Windows CI job runs this scenario against the real APIs.

### Verifying changed services

A new or changed auto-start service is verified the same way, with these
checks:

| Check | How |
|---|---|
| Change in the alert | The logged definitions, field by field. A different program or service DLL fails, unless only its version folder changed inside protected folders to a newer version; a move to an older version fails; a switch to LocalSystem fails; changed arguments, account, failure command or type need review. |
| Current service | Read again from the registry. A removed service needs review, and so does one that no longer starts automatically. |
| Current service vs. alert | Has it changed again since the alert? A different program or DLL fails. |
| Location | Where the program (or `ServiceDll`) is. Windows and Program Files folders pass; a user profile, ProgramData, Public or a Windows temp folder fails; anywhere else needs review. |
| Folder permissions | As for scheduled tasks. Every service account holds rights a standard user does not (such as impersonation), so another account that can change a service's file or folders fails, whatever account the service uses. |
| Program / service DLL, signature, publisher | As for scheduled tasks: hash, version, Authenticode (embedded or catalog), and Microsoft or a `FamiliarPublishers` entry. |
| Host program | A service that runs `cmd`, `powershell` and similar needs review, with its arguments. |
| Failure command | A program Windows runs when the service fails is shown and needs review; it is not inspected. |

### Findings and history

Findings are stored next to the alert feed, in `alerts.json.verifications.json`
(same folder and permissions as the feed: the hub writes, the tray user reads),
keyed by the alert's ID. Each record keeps the **original evidence** logged
with the alert (complete before/after definitions, stored once and never
replaced) separately from each **verification run** of the current state:
when and as which account it ran, every check with Pass, Warning, Fail or
Unknown, the field changes, each action's resolved path, hash, version and
signer, folder permissions and links, the current task XML, and any errors. The newest 400 alerts and 5 runs
per alert are kept, with up to 64 KB of evidence each. Every entry alert is recorded, even when it
cannot be verified (a Run key, say), so its complete before/after definitions reach the
[alert export](../../docs/dashboard.md#exporting-alerts). An unreadable findings file is moved aside, not
overwritten. Verification alerts also go to the Windows Event Log (IDs
5010–5013, see [event-log.md](../../docs/event-log.md)).

With `AutoVerifyAlerts` off, the original evidence is still stored, so an
entry can be verified later.

### In the dashboard

The [dashboard](../../docs/dashboard.md)'s Alerts tab has a **Verification**
column for scheduled-task and service alerts and their outcome alerts, and the selected
alert's details show the latest outcome, every check that did not pass, the
change logged with the alert and anything changed since. Two buttons work on
the selected alert:

- **Verify entry** checks the entry again now. It runs inside the dashboard,
  as you, with your normal rights: there is no channel from the dashboard to
  the hub, and no administrator prompt. Tasks, registry keys or files your
  account cannot read come out as *Unknown*, so a manual run can need review
  where the hub's run passed; the report says which account each run used.
  Manual runs are saved in your profile, in
  `%LOCALAPPDATA%\ScanAlways\manual-verifications.json` (with a copy of the
  original evidence), never in the hub's file.
- **View verification details…** (or double-clicking the alert) opens every
  run, automatic and manual, newest first: each check with its status, the
  overall assessment, and the full report with the evidence logged at alert
  time and the current state in separate sections. **Verify again** and
  **Copy report** are there too.

### What verification never does

It never runs the task, starts or reconfigures the service, activates the COM
class, or loads or executes the target file; it reads task XML, registry
keys and file bytes only. It never
disables tasks, deletes or quarantines files, or changes anything else;
there is no automatic remediation. Entry data is never put into a shell
command: task paths, CLSIDs, SIDs and file paths are validated and passed to
structured Windows APIs. Each run has a 90-second limit; a run that fails or
times out is recorded as needing review, with the error.

### Trusted baseline

`Verification/TrustedBaseline.cs` lists Windows tasks whose configuration is
known: task path, action type, CLSID, expected file and expected signer. It
deliberately holds only stable facts (no hashes or versions, which change
with every update) and starts with the reference task only. It also holds the
[trusted versioned components](#trusted-versioned-components) and
[trusted packaged-COM tasks](#trusted-packaged-com-tasks) described above.
None of them is a path, publisher or task-name allowlist: each names exact
tasks and requires every piece of evidence listed there. A mismatch is
reported as suspicious, so entries are added only after checking them on
clean installs; the Windows CI job fails if an entry does not match the
runner. Tasks that are not listed are treated as unknown, not as safe.

### Adding other persistence mechanisms

Verification is built around `IEntryVerifier` (in `Verification/VerificationEngine.cs`):
`AppliesTo` picks entries by source (for example `Registry/…`, `Startup/…`),
`VerifyAsync` returns checks, field changes and per-target evidence, and the
engine handles time limits, errors and the overall outcome. A new mechanism
(Run keys, Startup shortcuts, WMI event subscriptions) adds one verifier to
`VerificationFactory` and reuses `WindowsPath`, `FileInspector`, `FileChecks`
and the Authenticode inspector. Scheduled tasks (`ScheduledTaskVerifier`)
and services (`ServiceVerifier`) are verified today.

## Configuration

Settings live in the hub's `appsettings.json`, under `Persistence`:

| Setting | Default | Meaning |
|---|---|---|
| `CheckIntervalSeconds` | `300` | Poll interval; minimum 30 seconds. |
| `WatchRegistry` | `true` | Inventory Run and RunOnce keys. |
| `WatchStartupFolders` | `true` | Inventory Startup folder contents. |
| `WatchScheduledTasks` | `true` | Query accessible scheduled tasks. |
| `WatchServices` | `true` | Inventory auto-start services from the registry. |
| `WatchWmiSubscriptions` | `true` | Query permanent WMI event subscriptions in `root\subscription`. |
| `StartupFolders` | `[]` | Empty uses the account's Startup and common Startup folders; explicit paths replace those defaults. |
| `IgnoredEntries` | `[]` | Case-insensitive `*` / `?` patterns matching the full source/entry identity shown in alerts. Suppresses change alerts only; coverage failures remain visible. |
| `ApprovedEntries` | `[]` | Entries approved as known-good, one `sha256:<hash> <source>/<entry>` line each, normally added with **Approve as baseline**. See [approving entries](#approving-entries-as-known-good). |
| `BaselinePath` | `null` | Defaults to `%LOCALAPPDATA%\ScanAlways\persistence-baseline.json`. |
| `MaxStartupFileBytes` | `4194304` | Per-file hashing limit; clamped to 4 KiB–16 MiB. |
| `AutoVerifyAlerts` | `true` | Verify a scheduled task or service when an alert reports it added or changed, and raise a `VERIFY_*` alert. Never remediates. |
| `FamiliarPublishers` | `[]` | Certificate common names or organizations (for example `Google LLC`) whose signatures pass the publisher check, besides Microsoft. Other checks still apply. |

Example suppression for a known updater in a Run key:

```json
"Persistence": {
  "IgnoredEntries": ["Registry/*/Run/TrustedUpdater"]
}
```

Suppressed entries still advance the baseline. Removing a suppression does not
retroactively alert on changes already observed. Keep patterns narrow: software
installers and updaters legitimately change autostarts, and a changed entry is
not by itself evidence of malware.

Disable the module with `Modules:Persistence:Enabled=false`.

## Incomplete coverage and baseline recovery

An unreadable source produces a change-only coverage warning. Its previous
baseline stays intact; missing permissions are never interpreted as removals.
When access returns, the module reports recovery and compares against the last
successful inventory. Tasks hidden from the account cannot be enumerated at
all; the module cannot claim complete machine coverage.

A malformed or unsupported baseline pauses auditing and raises a warning. It
is never silently overwritten. To reset it deliberately, stop the hub, preserve
the old file for inspection, then move it out of the configured baseline path
and restart. That creates a new initial inventory and loses comparison with
the old baseline. If saving fails, the module reports it, tracks changes in
memory, and retries the save; those changes may be reported again after a crash.

## Service accounts and limits

### Whose Run keys and Startup folders are read

The hub runs as LocalSystem, whose own HKCU and Startup folder belong to the
system account, not to you. So on every check the auditor also reads each
**signed-in user's** keys: every local, domain or Entra ID account whose
hive is loaded under `HKEY_USERS` (any account signed in, including through
fast user switching or Remote Desktop). Service accounts and the default
profile are left out, because Windows does not run their Run keys at sign-in.

| Source ID | What it is |
|---|---|
| `Registry/HKCU-<SID>/Default/Run`, `.../RunOnce` | That user's `HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Run` (or `RunOnce`). For the hub's own account (`S-1-5-18` under LocalSystem) it is read through HKCU, as before. |
| `Registry/HKLM/<view>/Run`, `.../RunOnce` | The machine keys, in the 64-bit and 32-bit views. |
| `Startup/<folder>` | A Startup folder. Each signed-in user's comes from their `User Shell Folders\Startup` value; only `%USERPROFILE%` and `%APPDATA%` are expanded, with that user's values, and anything else falls back to `<profile>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`. |

The source IDs are the same as in earlier versions, so the hub account's
baseline, approvals and `IgnoredEntries` patterns keep working. The first
time a user is seen, their existing entries become their baseline with an
informational *Autostart baseline recorded* alert, not a warning.

A user who is **signed out** has no loaded hive, so their keys are not read
until they sign in again. Nothing is reported as removed in the meantime;
their baseline stays as it was, and anything added or changed while they
were away is reported on the first check after they sign in. Changes made
and undone while a user is signed out are not seen.

If you list `StartupFolders` yourself, only those folders are read, and no
per-user Startup folders are added. Run keys have no such list: every signed-in user is
always read. Run the hub elevated (as the service is) to read other users'
hives; without administrator rights, hives it may not open are skipped
rather than reported. Setting up a shared tray feed does not change the
auditor's account or permissions.

### Other limits

This version does not inventory kernel drivers, services that start only on
a trigger or on demand, WMI subscriptions outside `root\subscription`, browser
extensions, every registry autostart location, or the keys of users who are
not signed in. Reading
`root\subscription` needs administrator rights, which the hub has as
LocalSystem. Changes
made and undone between checks can be missed. The baseline and alert feed are
local files, not tamper-proof evidence; protect their directories with normal
Windows permissions. Command lines can contain sensitive data, so restrict
who can read the baseline and alerts. No inventory is available off Windows;
the module reports that limitation rather than claiming a healthy result.

### Verification limits

- Only scheduled tasks and services are verified. Run keys, Startup files and
  WMI subscriptions are not yet; a new WMI subscription is graded critical
  instead.
- Verification sees the task as it is when the check runs. A task changed and
  changed back between the alert and the check looks unchanged, though the
  alert's own before/after evidence is kept and compared.
- `rundll32`, script hosts and similar programs are flagged, but the DLL or
  script in their arguments is not resolved or inspected.
- Per-user COM registrations can only be checked for profiles whose registry
  hive is loaded (signed-in users and service accounts); otherwise the check is
  inconclusive.
- Revocation is checked only against cached revocation data.
- Manual checks from the dashboard run with your rights, not the hub's, so
  they may be less complete than the automatic check.
- Folder permissions are read from access control lists as the checking
  account sees them. Any SID other than SYSTEM, Administrators,
  TrustedInstaller and service SIDs that has write rights counts as another
  writer. Effective rights from privileges (backup, restore, take ownership)
  are not modeled.
- File identity relies on the version resource, which the file's publisher
  writes; it catches renamed or mismatched files, not a file forged and
  signed by the same publisher.
- The Defender and SoftLanding definitions came from one Windows 11 machine's
  alerts and Microsoft's published file details. The Windows CI job checks the
  Defender tasks on the runner; the SoftLanding package location and the
  Defender signer still need the hand checks in
  [windows-checks.md](../../docs/windows-checks.md#next-release).
- The trusted baseline is small. Most tasks are judged by their own history,
  signature and publisher, not against a known-good configuration.
- Signatures are evidence of origin. Signed malware and abused Microsoft
  programs exist; nothing here replaces Microsoft Defender.
