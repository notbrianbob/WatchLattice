# What to check by hand on Windows

CI builds and tests everything on a Windows runner and installs a
release-shaped package, but the dashboard windows, real Windows settings
changes and a real update can only be checked on a Windows 11 PC. This is
one list of those checks for the features added in 0.5.0 to 0.11.0, in an
order that works on one machine. Each step links to the detailed version.

Use a PC you can undo changes on. Every step below changes something
harmless and puts it back; none of them weakens Defender or touches a real
update host.

## Before you start

1. Install 0.4.0 (or keep the copy you have), then install 0.5.0 from the
   tray's **Install update**. Without exiting the tray yourself, its icon
   disappears and comes back within about 30 seconds: the tray restarts
   itself when an update replaced its files (#25). If you install the update
   from the dashboard of a second signed-in user, or with `--apply-update`,
   the first user's tray restarts the same way.
2. Do the [0.5.0 checks](#050), then update to 0.6.0 the same way and do the
   [0.6.0 checks](#060), then update to 0.7.0 the same way and do the
   [0.7.0 checks](#070). The 0.7.0 checks end by moving the PC to the MSI.
   Then upgrade that MSI install to 0.8.0 and do the [0.8.0 checks](#080),
   then update to 0.9.0 and do the [0.9.0 checks](#090), then update to
   0.10.0 and do the [0.10.0 checks](#0100), then update to 0.11.0 and do
   the [0.11.0 checks](#0110).

## 0.5.0

1. **Update check after boot** (#24). Restart the PC with the network
   unplugged and plug it in after a few minutes. The Application event log
   shows the hub's failed update checks about 1, 2 and 4 minutes apart, and
   the next one after the network is back succeeds, rather than the hub
   waiting 12 hours. See the
   [Updater README](../src/WatchLattice.Updater/README.md).
2. **Grouped alerts, acknowledge and dismiss** (#27). Follow step 7 of
   [the dashboard checks](dashboard.md#what-needs-checking-on-windows).
3. **Install integrity check** (#28). From the hub's install folder, run
   `.\ScanAlways.Protection.Service.exe --verify-install`: it exits with `0`
   and reports every file as matching. From an elevated prompt, create an
   empty `Hub\test.dll`, run it again: it names the unexpected file and exits
   with `1`; within an hour the dashboard shows an `INSTALL_MODIFIED` alert
   and Event Viewer has event 7001. Delete `test.dll`. See
   [checking by hand](install-integrity.md#checking-by-hand).
4. **Release notes** (#29). The 0.5.0 release page on GitHub starts with the
   0.5.0 section of [CHANGELOG.md](../CHANGELOG.md), with working links.

## 0.6.0

1. **Hosts file and proxy watchdog** (#30). The first check after the
   update records a baseline (event 8007) and raises nothing else. Then
   follow [Run](../src/WatchLattice.HostsProxyWatchdog/README.md#run) in its
   README: a test hosts line for `watchlattice-test.invalid` gives a
   `HOSTS_CHANGED` warning (8004) within a minute, and turning on a proxy at
   `127.0.0.1:9` gives `PROXY_CHANGED` (8006). Undo both: the removals show
   as Info.
2. **Services in the persistence auditor** (#31). The first inventory after
   the update is an informational baseline, with no warnings for services
   that were already there. From an elevated prompt, add a service that is
   never started:

   ```powershell
   sc.exe create WatchLatticeTest binPath= "C:\Windows\System32\notepad.exe" start= auto
   ```

   Within five minutes there is an `ENTRY_ADDED` warning (5002) and a
   verification result. Then point it at a user-writable folder:

   ```powershell
   sc.exe config WatchLatticeTest binPath= "C:\ProgramData\WatchLatticeTest\none.exe"
   ```

   The next check raises a **critical** *service runs from a user-writable
   folder* alert. Remove it with `sc.exe delete WatchLatticeTest` (before
   restarting the PC) and the removal shows as Info. After the next Defender
   platform update, the moved Defender service shows as Info, *service
   updated in place*, not a warning. See
   [Coverage](../src/WatchLattice.Persistence/README.md#coverage) and
   [how alerts are graded](../src/WatchLattice.Persistence/README.md#how-alerts-are-graded).
3. **WMI event subscriptions** (#31). The baseline lists the subscriptions
   Windows ships (such as *SCM Event Log Filter*) as Info. From an elevated
   PowerShell, add an event filter with no consumer, which on its own runs
   nothing:

   ```powershell
   New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property @{
       Name = 'WatchLatticeTest'; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'
       Query = "SELECT * FROM __InstanceCreationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'watchlattice-test.invalid'"
   }
   ```

   Within five minutes there is a **critical** *WMI event subscription* alert
   for `Filter/WatchLatticeTest`. Remove it:

   ```powershell
   Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -Filter "Name='WatchLatticeTest'" | Remove-CimInstance
   ```

4. **Alert export** (#32). Follow step 8 of
   [the dashboard checks](dashboard.md#what-needs-checking-on-windows). From
   the hub folder, `.\ScanAlways.Protection.Service.exe --export-alerts
   $env:TEMP\alerts.json --format json --group` writes the same rows as the
   dashboard with **Group repeats** on. See
   [exporting alerts](dashboard.md#exporting-alerts).
5. **Daily summary** (#32). Follow step 9 of
   [the dashboard checks](dashboard.md#what-needs-checking-on-windows): the
   Overview shows the latest summary, and Event Viewer has event 1007.

## 0.7.0

1. **Update from 0.6.0 with the new dependencies** (#34). After **Install
   update** to 0.7.0, the dashboard's Overview shows every module running and
   Activity shows the hub's startup lines. From the hub folder,
   `.\ScanAlways.Protection.Service.exe --check-update` prints
   *WatchLattice 0.7.0 is up to date.* The hub still runs on the .NET 8 runtime:
   nothing asks for .NET 10.
2. **Alert feed goes offline when the hub stops** (#36). From an elevated
   prompt, `Stop-Service 'ScanAlways Protection'`: the tray's tooltip changes
   to *WatchLattice: hub offline* within a few seconds, rather than after
   the feed goes stale. `Start-Service 'ScanAlways Protection'` brings it
   back to *hub connected*.
3. **The installers refuse each other** (#36). With the Install.cmd copy
   still installed, double-click `WatchLattice-0.7.0-win-x64.msi`: it stops
   with a message saying WatchLattice was installed with Install.cmd and to
   uninstall that first, and changes nothing.
4. **MSI install** (#36). Uninstall WatchLattice from Settings > Apps, then
   double-click the MSI: the license page, the administrator
   prompt and a progress bar appear, and with **Start the WatchLattice tray
   now** ticked the tray icon shows up after **Finish**, running as you (not
   elevated: Task Manager's *Elevated* column says No). Settings > Apps lists
   WatchLattice 0.7.0. Sign out and back in: the tray starts on its own.
   `--verify-install` from `C:\Program Files\WatchLattice\Hub` exits with
   `0`. See [the MSI](installing.md#the-msi).
5. **MSI uninstall** (#36). Uninstall WatchLattice from Settings > Apps. The
   tray closes, `C:\Program Files\WatchLattice` and
   `C:\ProgramData\WatchLattice` are gone, the canary files in your Desktop,
   Documents and Pictures are gone, and Startup apps in Task Manager no longer
   lists WatchLattice Tray. (Upgrading and reinstalling an MSI while keeping
   `appsettings.json` is covered by CI's `MSI installer` job; on a PC it is
   first possible with the next release's MSI.)
6. **Unattended MSI install** (#36). From an administrator terminal:

   ```powershell
   msiexec /i WatchLattice-0.7.0-win-x64.msi /qn /l*v $env:TEMP\wl-install.log DECOY=0 UPDATECHECK=0
   ```

   No window appears; afterwards the dashboard's Settings tab shows the decoy
   and update checks off, and the log ends with `Installation success or
   error status: 0`.
7. **winget manifests** (#37). Uninstall again, download
   `WatchLattice-0.7.0-winget.zip` from the release and follow step 2 of
   [publishing to winget](releasing.md#publishing-to-winget):
   `winget validate` passes, and `winget install --manifest` downloads the
   release's MSI, checks its hash and installs it like step 4. Leave it
   installed, or uninstall from Settings > Apps. Do not submit anything to
   winget unless you have decided to publish.

## 0.8.0

1. **Upgrade the 0.7.0 MSI** (#36). Double-click
   `WatchLattice-0.8.0-win-x64.msi` and accept the administrator prompt: it
   upgrades in place without asking the first-run questions again. Settings >
   Apps lists WatchLattice 0.8.0, `C:\Program Files\WatchLattice\Hub` has
   your `appsettings.json` with the release's copy next to it as
   `appsettings.json.default`, and `--verify-install` from that folder exits
   with `0`. The upgrade closes the tray; with **Start the WatchLattice tray
   now** ticked it is back after **Finish** (otherwise start it from the
   Start menu). The dashboard's Overview shows **Browser Extension
   Watchdog** running, the Settings tab lists **Script Host Audit** as off,
   and the alert history from 0.7.0 is still there. (On a zip
   install, **Install update** in the tray does the same, as for 0.7.0.)

2. **Browser extension watchdog** (#39). Within five minutes of the update
   the first check records a baseline (event 10001) listing how many Edge,
   Chrome and Firefox profiles and extensions it found, and raises nothing
   else. Check the counts look right for each browser you use.
3. Install any extension you trust from Edge Add-ons (or the Chrome Web
   Store, or addons.mozilla.org). Within five minutes there is a **New
   browser extension** warning (10002) with its name, ID and version, the
   browser, profile and your account, *from the store*, and *Installed by
   policy: no*. Remove the extension: the next check shows
   `EXTENSION_REMOVED` as Info (10004).
4. Add a force-install policy for an extension that doesn't exist, as in
   [Run](../src/WatchLattice.BrowserExtensionWatchdog/README.md#run) in its
   README. The next check raises `POLICY_EXTENSION_ADDED` (10006) for *this
   computer (all users)*, and `edge://policy` lists the entry. Remove it
   (and the key, if you created it): `POLICY_EXTENSION_REMOVED` is Info
   (10008).
5. Create a new Edge or Chrome profile. The next check shows
   `PROFILE_ADDED` as Info (10010) with the extensions it came with, not one
   warning each. Delete the profile: `PROFILE_REMOVED` (10011).
6. In the dashboard's Settings tab, **Browser Extension Watchdog** lists its
   settings with their defaults. Turning `WatchFirefox` off and back on
   shows Firefox's profiles as new (Info) instead of reporting their
   extensions as added.

7. **Approve as baseline** (#40). Add a harmless Run value from an elevated
   prompt: `reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v WLApproveTest /d "C:\Windows\System32\notepad.exe"`.
   Within five minutes there is an *Autostart entry added* warning whose
   details end with `Fingerprint: sha256:…` and a *Baseline* note. Select it
   and choose **Approve as baseline…**: the administrator prompt appears, then
   the editor on the Persistence page with one new **Approved entries** line
   and a *Staged to approve* note. Save. The hub restarts and the alert shows
   *Acknowledged*, with *Approved* in its details.
8. Delete the value (`reg delete … /v WLApproveTest /f`): the next check
   raises `ENTRY_REMOVED` (Info). Add it back exactly as before: no alert, and
   the Activity tab (with *Everything* shown) has a line saying it matched an
   approved entry. Add it again with `/d "C:\Windows\System32\notepad.exe /x" /f`:
   *Autostart entry changed* as usual. Remove the value and its approval line
   in Settings when done.
9. Choose **Approve as baseline…** and decline the prompt: nothing changes and
   the alert stays *New*. Select a `VERIFY_*` alert for a task: the button
   approves the task's entry alert. Select a *New browser extension* alert
   from step 3: the editor stages its ID in **Ignored extension IDs**.

10. **Script host audit** (#41). With the module still off, the dashboard's
   Settings tab lists **Script Host Audit** as off. Turn it on there (or set
   `Modules:ScriptHostAudit:Enabled` to `true`). If process creation auditing
   is off, which is the Windows default, the dashboard shows one
   *Process creation auditing is off* alert as Info (11001) and nothing
   else, and it does not repeat. Nothing in `auditpol /get /category:*`
   changed.
11. Turn auditing on as in
    [Turning on process creation auditing](../src/WatchLattice.ScriptHostAudit/README.md#turning-on-process-creation-auditing)
    in its README (both commands). Within 30 seconds the Info alert clears
    (11501). Run `powershell.exe -NoProfile -Command "Get-Date"`: no alert.
    Run `powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA==`:
    within 30 seconds there is a *Suspicious script host launch* warning
    (11005) naming `powershell.exe`, its parent (`powershell.exe` or
    `WindowsTerminal.exe`), your account, the command line and *passes an
    encoded command*. Event Viewer > Windows Logs > Security has the 4688
    event at the record ID it names.
12. Select that alert and choose **Approve as baseline…**: the editor stages
    one **Approved launches** line on the Script Host Audit page. Save. Run
    the same encoded command again from the same kind of window: no alert,
    and the Activity tab says it matched an approved launch. Run it with
    `-NonInteractive` added: it alerts again. Remove the approval line when
    done.
13. Turn command lines off with
    `reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 0 /f`
    and run the encoded command again: the alert says *Command line: not
    recorded*, has no *Approve as baseline* option, and a *Command lines are
    not recorded* Info alert (11002) appears. Set it back to `1`.
14. Stop the hub service, run the encoded command, start the service: the
    launch is reported once after the start. Undo auditing with the
    commands at the end of that README section if you don't want it on, and
    the module reports 11001 again.

## 0.9.0

1. **Update from 0.8.0** without installing anything first. Use **Install
   update** in the tray. The tray restarts on its own, the dashboard's
   Overview shows every module running, and
   `.\ScanAlways.Protection.Service.exe --check-update` in the hub folder
   says it is up to date. `Get-Content
   .\ScanAlways.Protection.Service.runtimeconfig.json` shows
   `includedFrameworks` with a 10.0 version.
2. **No .NET runtime needed.** On a PC (or VM) without any .NET runtime
   installed, the MSI and Install.cmd both install, and the hub and tray
   start. (`dotnet --list-runtimes` failing or listing nothing is fine.)
3. **The decoy and the hub's footprint.** With the decoy at `Balanced`,
   Task Manager shows the hub's memory near what 0.8.0 used (a
   self-contained app can use a few MB more) and no extra CPU.
4. **Install integrity** still reports every file as matching:
   `.\ScanAlways.Protection.Service.exe --verify-install` exits with `0`.
   It now hashes about 500 files instead of about 60, once an hour.

5. **Your Run key is watched.** After updating, the Alerts tab shows
   *Autostart baseline recorded* (Info) for
   `Registry/HKCU-<your SID>/Default/Run` and `RunOnce`, and for your
   Startup folder (`whoami /user` shows your SID). No warnings for entries
   that were already there.
6. **A new entry alerts.** In a normal (not elevated) PowerShell:
   `New-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name WLTest -Value 'C:\Windows\System32\notepad.exe'`.
   Within the check interval (5 minutes by default) an *Autostart entry
   added* warning names `Registry/HKCU-<your SID>/Default/Run/WLTest`.
   Then `Remove-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name WLTest`
   gives an *Autostart entry removed* Info alert.
7. **Your Startup folder is watched.** Copy any small file into
   `shell:startup` (Win+R) and wait for the *Autostart entry added* warning
   naming that folder; delete it again afterwards.
8. **Signing out is quiet.** With a second account (or after signing out
   and in again), no *removed* alerts appear for the signed-out user's
   entries.

## 0.10.0

1. **Canaries skip a junctioned folder.** As a standard user, make a test
   folder, add it to `Canary:Folders` with the editor, and let the hub plant
   its canaries. Stop the hub. Rename the folder, then
   `cmd /c mklink /J <folder> C:\Users\Public\Documents` and start the hub.
   The canary log says *Did not plant canary ... a junction or link*, and
   `C:\Users\Public\Documents` gets no canary files. Remove the junction,
   rename the folder back and remove it from the settings.
2. **Script host alerts hide secrets.** With the Script Host Audit and
   process creation auditing on, run
   `powershell -NoProfile -WindowStyle Hidden -Command "exit" -Password Hunter2`
   from a Command Prompt. Within the check interval, the alert for it says
   *values that look like passwords or tokens hidden* and shows
   `-Password [hidden]`. The Security log record still has the full line.
3. **The tray icon follows the state.** With the hub running and nothing new,
   the icon is a green shield with a tick, and hovering says *nothing new*.
   Stop the service (`sc.exe stop "ScanAlways Protection"` from an
   administrator prompt): within a minute the icon turns grey with a dash.
   Start it again and it turns green. At 200% display scaling the icon is
   still sharp.
4. **A critical alert opens a window.** Start typing in Notepad, then, from
   another window, rename one of the hidden canary files on your Desktop and
   rename it back (a canary rename is a critical alert). A red-headed window opens in the bottom right, above Notepad, and what you
   type still goes to Notepad. The icon is red. **Acknowledge** closes the
   window and the icon goes back to green (or amber if other warnings are
   new). Untick **Open this window for critical alerts**, trigger again: a
   balloon appears instead, and the tray menu item is unticked too.
5. **The welcome shows once.** Delete
   `%LOCALAPPDATA%\ScanAlways\tray-preferences.json`, exit and restart the
   tray. The welcome opens and lists the running modules. Close it, restart the
   tray: it does not open again. **About WatchLattice…** opens it.
6. **The security checkup only reads.** As a standard user, open the
   dashboard's **Checkup** tab. No administrator prompt appears, and within a
   few seconds every line has a result. Compare three of them with Windows
   Security (real-time protection, tamper protection, memory integrity): they
   match. Turn real-time protection off in Windows Security, choose **Run
   again**: that line becomes **Fix** and the tab says *1 to fix*. Turn it
   back on. **Open virus protection settings** opens the right page.

## 0.11.0

1. **Export all data.** As a standard user, open the dashboard's Overview
   tab and choose **Export all data for AI review…**. No administrator
   prompt appears. Save the suggested file name: within a minute (reading
   Defender's status can take a few seconds) the note under the button says
   where it was saved, and a question offers to copy it. Choose **Yes** and
   paste into Notepad: it is the same text as the file.
2. Open the file. It starts with *To the AI assistant reading this*, and
   sections 1 to 10 are all there. The modules match the Overview tab, the
   checkup matches the Checkup tab, and *Install integrity* says
   *Verified*. Search for your Windows user name and computer name
   (`whoami`, `hostname`): neither appears; paths show `C:\Users\<user>\`.
3. Untick **Hide my user and computer names** and export again: your user
   name now appears in paths, and section 10 says names were **kept**.
4. Upload the file to Claude or ChatGPT with no other text. The answer
   starts with an overall verdict and goes through health, Defender, alerts
   and settings without being asked.
5. From the hub folder, `.\ScanAlways.Protection.Service.exe --export-all -`
   prints the same file and exits with `0`.

## Next release

These cover the changes made after the 2026-12-14 alert export, where a
Defender platform update (4.18.26100.4-0 → 4.18.26110.10-0) raised four
critical alerts. Some values in the new trusted definitions could not be
confirmed without a Windows machine; steps 1, 4 and 6 check them.

1. **Defender's signer and file details.** In PowerShell:

   ```powershell
   $f = Get-ChildItem 'C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe' | Sort-Object FullName | Select-Object -Last 1
   (Get-AuthenticodeSignature $f.FullName).SignerCertificate.Subject
   $f.VersionInfo | Format-List OriginalFilename, FileVersion
   ```

   The subject starts with `CN=Microsoft Windows Publisher`, the original
   file name is `MpCmdRun.exe` and the file version starts with the version
   in the folder name. If any differs, send it over: the trusted definition
   needs fixing.
2. **Defender tasks verify.** On the dashboard's Alerts tab, select one of the
   Dec 14 *Windows Defender Verification* alerts and choose **Verify entry**.
   It comes out *Checks passed*, or *Needs review* only because of checks
   marked *Unknown* (your account can't read something). It is never
   *Suspicious*. **View verification details…** shows *Folder permissions*,
   *File identity* and *Component services* checks.
3. **The next Defender platform update.** When Defender next updates its
   platform (check `Get-MpComputerStatus | Select AMProductVersion`), the
   Alerts tab shows the WinDefend, MDCoreSvc and four task alerts in **one
   row**, Info: *service updated in place* / *program updated in place*,
   and *Verification passed* alerts that say *Recognized update: Microsoft
   Defender platform … → …*. No Critical alert.
4. **SoftLanding's package.** In PowerShell:

   ```powershell
   Get-ChildItem 'HKLM:\SOFTWARE\Classes\PackagedCom\ClassIndex\{F576B2F9-7850-4226-ADB0-E5993FED4F02}' | Select-Object PSChildName
   Get-ItemProperty 'HKLM:\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PackageRepository\Packages\MicrosoftWindows.Client.CBS_*' | Select-Object PSChildName, Path
   (Get-AuthenticodeSignature 'C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SoftLandingTask\SoftLandingTask.exe').SignerCertificate.Subject
   ```

   The first lists one `MicrosoftWindows.Client.CBS_…_cw5n1h2txyewy`
   package, the second shows its `Path` as
   `C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy`, and
   the subject starts with `CN=Microsoft Windows`. Send over anything
   different.
5. **SoftLanding alerts.** The next time Windows re-creates a
   `\SoftLanding\<SID>\…` task, its `ENTRY_ADDED` is Info (*Windows feature
   task*) and its verification passes. Removals stay Info as before.
6. **Tailscale.** In PowerShell:

   ```powershell
   (Get-CimInstance Win32_Service -Filter "Name='Tailscale'").PathName
   (Get-AuthenticodeSignature 'C:\Program Files\Tailscale\tailscaled.exe').SignerCertificate.Subject
   ```

   The path is `"C:\Program Files\Tailscale\tailscaled.exe"`. If the subject's
   `CN=` or `O=` is not `Tailscale Inc.`, put it in
   `HostsProxyWatchdog:TailscalePublishers`, or the next MagicDNS change stays
   a Warning. With it right, a device joining or leaving the tailnet gives an
   Info *Hosts file changed: Tailscale MagicDNS entries* alert.
7. **Alert archive.** After a day, the folder of the alert feed has an
   `alerts-archive` folder with `alerts-<date>.jsonl` files. From the hub
   folder, run
   `.\ScanAlways.Protection.Service.exe --export-alerts $env:USERPROFILE\persistence.csv --archive --since 30d --module Persistence`:
   it includes alerts older than the last 500.
8. **Export evidence.** Export the Alerts tab as CSV and open it in Excel.
   The Defender rows have `Correlation` filled and, for verified alerts,
   `VerificationOutcome`, `Checks`, `Before` and `After` with the complete
   task definitions (no *… (truncated)*).

## Already covered

Steps 1 to 6 of [the dashboard checks](dashboard.md#what-needs-checking-on-windows)
are from 0.4.0. Repeat them if the dashboard or settings editor changed in
the release you are checking.
