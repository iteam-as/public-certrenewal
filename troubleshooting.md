# Troubleshooting

## First, look here

Every run writes a transcript and event-log entries. Read those before anything else.

```powershell
Get-ChildItem 'C:\Cert\Renewal\log\' | Sort-Object LastWriteTime -Descending | Select-Object -First 5
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'CertRenewal' } -MaxEvents 30 |
    Format-Table TimeCreated, Id, LevelDisplayName, Message -AutoSize -Wrap
```

On **Linux** the same two things, in the two places Linux keeps them:

```bash
ls -t /var/log/certrenewal/ | head -5                  # per-run transcripts
journalctl -t CertRenewal -n 30 --no-pager             # everything the scripts logged
journalctl -u certrenewal.service -n 40 --no-pager     # what the nightly unit did
journalctl CERTRENEWAL_EID=1020 --since -7d            # one event id, e.g. every renewal this week
```

The event ids are the same on both platforms, so a dashboard or a runbook keyed on them works either way.

Colours in the console mean:

| Colour | Level | Meaning |
|---|---|---|
| Red | `ERROR` / `FATAL` | Something did not happen. A `FATAL:` line stops the run. |
| Yellow | `WARNING` | A best-effort step did not finish. The run continued; the next run usually heals it. |
| Green | `SUCCESS` | A step completed. |

Everything is safe to re-run. Add `-DryRun` to any script to see what it would do without changing anything.

## Bootstrap

| Symptom | What to do |
|---|---|
| *bootstrap.ps1 must run elevated* | Re-open PowerShell as Administrator. |
| *SP cert … not in LocalMachine\My and no PFX supplied* | Pass `-TelemetryCertPfxPath` and `-TelemetryCertPassword`. You need the PFX on the first run. |
| *Failed to install module …* (yellow) | Confirm outbound HTTPS to `www.powershellgallery.com`, then run bootstrap again. It skips what is already installed. |
| *Vault secrets sync failed* (yellow) | Confirm outbound HTTPS to `login.microsoftonline.com` and `*.vault.azure.net`. The box is set up; the next creator run and the daily renewal retry the sync. |
| Downloaded script rejected (*sha256 mismatch* or *NotSigned*) | Fetch a fresh `bootstrap.ps1` and run it again. If it persists, contact the cert team: the published files may be mid-release. |
| *Scheduled-task registration did not complete* | Look at the error above it. Run bootstrap again once the cause is fixed. |
| Migration count looks wrong in `-DryRun` | Do not migrate. Contact the cert team with the dry-run log. |

## Adding a certificate

| Symptom | What to do |
|---|---|
| Issuance pauses on DNS validation, *CNAME record not found* | Create the `_acme-challenge.<fqdn>` CNAME. The creator prints the exact name and target. Then **[R]etry**. |
| Issuance stops on *CNAME for … points at …, which is OUTSIDE the certval.no delegation* | The CNAME exists but its target is in another zone, so Let's Encrypt would look there and find nothing. Change the target to the record the creator prints (any name inside `certval.no` is accepted), then **[R]etry**. |
| *This server cannot reach the public resolvers* | Outbound DNS (port 53 to 8.8.8.8 / 1.1.1.1) is blocked on the server, so the check ran against internal DNS only. Verify the record from a machine with internet access: `nslookup -type=CNAME _acme-challenge.<fqdn> 8.8.8.8`. If it is there, internal DNS has not picked it up yet. Wait, then **[R]etry**. |
| Issuance pauses on CAA validation | Add a CAA record allowing `letsencrypt.org` (the creator prints the format), then **[R]etry**. |
| Let's Encrypt rejects the order with a CAA error although the pre-check passed | The CAA record that governs a name can sit **above** it: the check walks up the tree (RFC 8659) and stops at the first zone that answers, which for a host that is a CNAME (Application Proxy, a CDN, a load balancer) is usually the zone apex. Add `CAA 0 issue "letsencrypt.org"` there — plus `CAA 0 issuewild "letsencrypt.org"` for a wildcard — then **[R]etry**. Creators older than the current release could stop the walk on the CNAME chain and report CAA as fine. |
| *Required module 'DnsClient-PS' is not installed* | Run bootstrap again; it installs the module. |
| Chose Netsh but the creator says the binding is IIS-owned | Accept the offer to switch to **[W] IIS Web**. |
| Let's Encrypt rate limit | Wait. Duplicate-certificate limit is 5 per week per exact domain set. Do not loop `-Force`. |

## Daily renewal

| Symptom | What to do |
|---|---|
| *cert-secrets.json not found* | Run bootstrap again; it pulls the secrets from Key Vault. Confirm outbound HTTPS to Azure. |
| A certificate did not renew, Teams card says *failed* | The card shows the reason, the same text as the run log. Common causes: the `_acme-challenge` CNAME was removed, or outbound HTTPS to Let's Encrypt / Domeneshop is blocked. Fix, then `Renew-Cert.ps1 -Force` for that box or wait for the next daily run. |
| Card or log says *Let's Encrypt's resolvers got NXDOMAIN for `_acme-challenge.<name>`* (Let's Encrypt's own text: *NXDOMAIN looking up TXT for `_acme-challenge.<name>`*) | Let's Encrypt, looking from the internet, found nothing at that **exact** name. Every name on the certificate needs its own CNAME: one at `_acme-challenge.<zone>` (the apex) does **not** cover `_acme-challenge.connect.<zone>`. If the message says *Create it in PUBLIC DNS*, create the CNAME exactly as it says, `_acme-challenge.<name>` → the `certval.no` target it names, in the customer's **public** DNS. If it says *this server already sees* that CNAME, the record may be correct: either public DNS differs from what the server sees (split-horizon DNS) or the challenge record behind it was not yet visible to Let's Encrypt. Either way, check from a machine with internet access: `nslookup -type=CNAME _acme-challenge.<name> 8.8.8.8`. If public DNS is correct, just run again. The run does not retry this error within the same run (each attempt counts against Let's Encrypt's limit of 5 failed validations per name per hour). After several failed runs, wait an hour before running `Renew-Cert.ps1 -Force` by hand; the next daily run also picks it up. Same message in the creator: fix or verify the record, then add the certificate again. |
| Run log says *Plugin args on the order for … need a reset* (event 1047), or an older release failed with *The system cannot find the path specified* from `Get-PAPluginArgs` | The DNS credentials stored on that certificate's Posh-ACME order were written by the administrator who issued it, in a form only that account can read, so the nightly run could not use them. Current releases repair this by themselves on the run that needs them and renew; nothing to do. If the log also says *has no alternate plugin encryption*, run once, as the administrator who issued the certificates, in an elevated PowerShell with `$env:POSHACME_HOME` set to the path the log prints: `Set-PAServer LE_PROD; Set-PAAccount -ID <account id from the log> -UseAltPluginEncryption`. Future certificates then need no repair. |
| *Certificate Renewed - Post-Renewal Action Failed* card saying *Certificate file export failed* (event 1049) | The certificate renewed and is bound; only the exported files for the sidecar service were not written. Read the run log: the usual causes are a directory the renewal cannot create or write (a drive root or the Windows directory is refused by design), or a disk problem. Fix, then `Renew-Cert.ps1 -Force` or wait for the next daily run, which retries the export. |
| Run log says *Files.ReadAccess '…' does not resolve to an account on this box* | The account named for read access does not exist here (typo, or a domain account on a box that cannot resolve it). The files were written and stay readable by Administrators + SYSTEM only. Fix the name in **[U]pdate**; the creator validates it before saving. |
| Teams card *Possible Tampering With the Cert-Renewal Folders* (older releases: *… Install Folder*), or run log *Possible tampering: …* (event 1044; from bootstrap 1244) | Something in `C:\Cert\Renewal`, or in the Posh-ACME folder (the line names which), was owned by an account that is not SYSTEM, the Administrators group or TrustedInstaller and is not recognised as a direct member of the local Administrators group, gave such an account permissions of its own, or was a link such an account made. The run already made Administrators the owner, dropped the item's own permissions and removed the link (the link only). The run transcript in `C:\Cert\Renewal\log` lists every finding; the card and event show the first ones. A repair that keeps failing sends the card once, not every night. A line *an administrator made, kept ... verify that it still points where it should* is a link the run kept: check its target, and remove the link (`[System.IO.Directory]::Delete('<path>', $false)`) if it is not where you meant. It did **not** change any file's content. For each item: a script says whether its signature verified; anything that did not verify, and every other file, needs a look. Delete a file the scripts never create (for example `Renew-Cert.new.ps1`), run bootstrap again to replace the scripts, check `cert-config.json` (in particular `PreRenewalScript` / `PostRenewalScript`), and tell the cert team. *the reset FAILED* means it is still there: fix it by hand ([day-2-operations.md](day-2-operations.md#install-folder-permissions-windows), step 4). If the install folder was open before you protected it by hand (or before 2.15.0 closed it), delete `C:\Cert\Renewal\selfupdate-state.json` as part of the fix (`Remove-Item -LiteralPath 'C:\Cert\Renewal\selfupdate-state.json' -Force`; without `-Force` it fails on a read-only or hidden file); the next run starts from the default state. A line *a name Windows cannot address by its normal path* is a file or folder whose name ends in a dot or a space; Explorer and `Remove-Item` cannot remove it, so use the `\\?\` path the line ends with: `[System.IO.File]::Delete('\\?\<path>')` for a file. For a folder, first check whether it is a link: if `[System.IO.File]::GetAttributes('\\?\<path>')` includes `ReparsePoint`, remove the link alone with `[System.IO.Directory]::Delete('\\?\<path>', $false)`; only for a real folder, after looking inside, use `[System.IO.Directory]::Delete('\\?\<path>', $true)`, and remove any links inside it first, the same way (Windows PowerShell 5.1 fails with *access denied* on a folder that still holds a junction). A line *a reparse point that is not a link* that a non-administrator could change is left for you to inspect and remove. The same line from an administrator's folder (*… left unchanged; other accounts could write to the folders here until this run, so inspect it*) appears once, on the run that closes the folder: check that it is what you expect there (a cloud-file placeholder, a deduplicated file) and remove it if it is not. A line starting *(from an earlier run)* is a finding a previous run could not get to Teams (the post failed or the run stopped); treat it like the others. On a Windows client, a file created by an administrator who is one only through a group shows up once; that is harmless. A line about a folder **above** (`C:\Cert is owned by …` or `C:\Cert grants …`): see the next row. |
| Run log *Possible tampering: C:\Cert is owned by …* or *Possible tampering: C:\Cert grants …* (also in event 1044; from bootstrap 1244) | A folder **above** the install folder, usually `C:\Cert`, lets the named account rename or delete it and put its own `C:\Cert\Renewal` in its place. The scripts only report this: they **never change `C:\Cert`** (it can hold other tools). The check recognises `SYSTEM`, the Administrators group, `TrustedInstaller` and direct members of the local Administrators group only (membership through a domain group is not checked), so an account that is an administrator only through a domain group is reported too. If the run log also warns that *the local Administrators group could not be read in full*, a direct member can be reported as well: check the account by hand. A grant line reads *C:\Cert grants '<rights>' to <account>, …*. That is typically the technician who created `C:\Cert` by hand: the folder is theirs, and the `CREATOR OWNER` rule of `C:\` gave them FullControl on it. Fix it from an elevated prompt, using the account the line names (its name, or `*` and the SID shown in parentheses): `icacls C:\Cert /setowner *S-1-5-32-544`, then `icacls C:\Cert /inheritance:d` and `icacls C:\Cert /remove:g "<account>"`. The `/inheritance:d` step is needed because a grant from `CREATOR OWNER` is inherited (`icacls C:\Cert` lists it with `(I)`), and `/remove:g` leaves inherited grants in place; it keeps every other rule, as an explicit one. Without it, `/remove:g` still reports *Successfully processed 1 files* (the English text) while it changes nothing, so check with `icacls C:\Cert` that the account's line is gone. `/remove:g "<account>"` removes **every** grant that account has on `C:\Cert`, not only the one the line names: if it needs other access there (a tool of its own in `C:\Cert`, say), grant that again afterwards, without delete, change-permissions or take-ownership rights. On Windows 11 the line can name `Authenticated Users` (Modify inherited from `C:\`; for a built-in group the line says the grant lets *every account in that group* do it): remove it the same way, with `*S-1-5-11` as the account. Until it is fixed the warning repeats on every run, in the run log and the event only; it sends no Teams card. |
| Run log or Teams card *The Posh-ACME folder … was NOT protected* (event 1043 Warning; from bootstrap 1243) | `SharedPoshAcmePath` in `cert-config.json` names a folder the scripts will not lock down: a drive root, a system folder such as `C:\ProgramData` or a folder above one, a folder inside a user profile, a folder above `C:\Cert\Renewal`, a path with a short name (`PROGRA~1`) or a folder name ending in a dot or a space, or a folder whose own name does not contain `acme` (on Linux also a folder in `/tmp` or `/home`, or a path with `..`). If the line says *it is a link or other reparse point*, *it is a symbolic link*, *it is a file, not a folder*, *it could not be read* or *its mode could not be set*, the folder itself is the problem: see the next row. Its permissions were left as they were, so other accounts may still read the keys in it. Move the Posh-ACME data to a dedicated folder (for example `C:\ProgramData\Posh-ACME`) and update `SharedPoshAcmePath`, or protect the folder by hand ([day-2-operations.md](day-2-operations.md#posh-acme-folder-permissions-windows)). The warning repeats every run until then. A tampering line *… itself is a link (reparse point) … left unchanged* about the Posh-ACME folder or `C:\Cert\Renewal` means the folder itself was replaced by a link, and nothing behind it was changed. Find out who did it, remove the link (`[System.IO.Directory]::Delete('<path>', $false)`, the link only), put the real folder back and run bootstrap again. |
| `Create-New-Cert.ps1` stops with *The Posh-ACME folder could not be protected … no ACME account or private key is written into it* | The Posh-ACME folder is a link (junction or symbolic link, possibly pointing nowhere), a file, or its permissions or (Linux) its mode could not be set. The warning above it says which. The creator stops so that no key is written where other accounts could read it. A link or a file there was not made by the scripts: find out who made it, remove it (`[System.IO.Directory]::Delete('<path>', $false)` removes a folder link only; on Linux `sudo rm <path>` without `-r` removes a symbolic link), put back a real folder, and run the creator again. For a failed permission change, fix the folder by hand ([day-2-operations.md](day-2-operations.md#posh-acme-folder-permissions-windows)). |
| Run log says *Could not fully protect the permissions of C:\Cert\Renewal* or *Could not check the permissions* (event 1043 warning; from bootstrap 1243) | The renewal continued. Fix the folder by hand ([day-2-operations.md](day-2-operations.md#install-folder-permissions-windows)) and check that the next run logs nothing. |
| A log shipper, monitoring agent or non-elevated session can no longer read `C:\Cert\Renewal`, or a permission you added there keeps disappearing (event 1043) | Intended: only Administrators and SYSTEM may use that folder, and every run removes anything else from it. Read the logs from an elevated session or from the event log. Give a service the certificate files through the export's read access instead (**[U]pdate** → export files). |
| *Certificate Renewed - Post-Renewal Action Failed* card | The certificate renewed. The service restart or hook failed. Check the hook path exists, is a `.ps1`, and is writable by administrators only. |
| `Setup-AppProxy.ps1` stops right after sign-in: *no ACTIVE Global Administrator or Privileged Role Administrator role* | Only those two roles can grant the Microsoft Graph application roles the shared app needs. Activate the role (PIM) first, then run the setup again. Nothing was created. |
| `Setup-AppProxy.ps1` stops with `403 Authorization_RequestDenied` on *Granting Graph app-role …* | Entra refused the consent grant even after the setup retried it for about 90 seconds. Grant it by hand: Entra admin center → Enterprise applications → `AppProxy-Certificate-Updater` → Permissions → *Grant admin consent*, then run the setup again; it reuses everything already created. If the role was activated through PIM after signing in, the token predates it: run `Disconnect-MgGraph` first. |
| `Setup-AppProxy.ps1` stops with *The Graph sign-in does not carry the scope(s) …* | This tenant has not consented those delegated permissions to *Microsoft Graph Command Line Tools*, the app the sign-in uses. A Global Administrator grants it once per tenant: Enterprise applications → Microsoft Graph Command Line Tools → Permissions → *Grant admin consent*, then run the setup again. |
| App Proxy push failed (warning card) | The certificate is renewed locally. The daily run retries the push and reconciles on every run. If it keeps failing, re-run `Setup-AppProxy.ps1`. |
| Scripts do not seem to update | Run `Create-New-Cert.ps1`; it checks the manifest and updates. If it says it updated *itself*, run it again. |
| Log says *manifest signature refused* (event 1040) and the scripts stop updating | The scripts require a valid signature on the update manifest — missing, unreadable or wrong all refuse alike. **Certificates keep renewing normally**; only self-update stops, so this is not urgent out of hours. Tell the cert team and change nothing on the server; never download scripts by hand. The same run also reports a `manifest-unverified` line to the monitoring log, so the cert team usually sees it without being told. |
| On bootstrap: *manifest signature refused* and nothing is installed | Same cause, but during a first install there is nothing to fall back to, so bootstrap stops deliberately rather than placing unverified scripts. Nothing was changed on the server. Tell the cert team; re-run bootstrap once they confirm the manifest is fixed. |

## Linux-only

**`status=203/EXEC`, `Unable to locate executable '/snap/powershell/<n>/opt/powershell/pwsh'`.**
PowerShell on this box is the **snap**, and the unit was written by version 2.14.0 or earlier with
`ExecStart` pointing at one snap *revision*. snapd keeps two revisions, so a refresh removed that one, and
every nightly run since has failed before PowerShell started. That is why the box went quiet: the run that
would have reported it never starts, so there is no log line, no Teams card and no telemetry. Repair it as
root:

```bash
sed -i '/^ExecStart/ s#/snap/powershell/x\?[0-9]\+/#/snap/powershell/current/#' /etc/systemd/system/certrenewal.service
systemctl daemon-reload && systemctl start certrenewal.service
journalctl -u certrenewal.service -t pwsh -n 20     # the run starts again
```

`/snap/powershell/current` is snapd's stable link to whichever revision is active. Then re-run the
installer (`sudo sh install.sh`) once the box runs a version with this fix: from that version on, bootstrap
writes the stable path itself and rewrites a pinned unit. To check any snap box, run
`systemctl show -p ExecStart --value certrenewal.service`. A number right after `/snap/powershell/` means
the box is pinned. If the unit file is already fixed and this still shows a number, a drop-in under
`/etc/systemd/system/certrenewal.service.d/` sets `ExecStart`: `systemctl cat certrenewal.service` shows it.
Fix it there. A pinned box that has not broken yet reports it every night with the repair for that box: the
WARNING `certrenewal.service starts PowerShell from the snap revision path …`, event **1039**
(`journalctl CERTRENEWAL_EID=1039`), and a warning Teams card.

**`systemctl status certrenewal.service` says `inactive (dead)`.** That is success. The service is
`Type=oneshot`: it runs, finishes and exits. `systemctl list-timers certrenewal.timer` shows when it next
runs; `journalctl -u certrenewal.service` shows what the last run did.

**The timer fires later than 03:00.** Expected — up to an hour of deliberate jitter, so a whole fleet does
not hit Let's Encrypt at the same instant. `list-timers` shows the actual time chosen.

**A `System error` line in the journal after a run that ended `SUCCESS`.** That is PowerShell's health
channel logging exceptions the scripts *caught and handled*. If the run ended `SUCCESS`, nothing is wrong.

**A service cannot read its key.** Check the whole path, not just the file — a mode is worthless if a
parent directory cannot be traversed:

```bash
namei -l /var/lib/certrenewal/live/<domain>/privkey.pem
sudo -u www-data cat /var/lib/certrenewal/live/<domain>/privkey.pem >/dev/null && echo OK
```

`/var/lib/certrenewal` and `live/` are `0751` on purpose: traversable, but not listable. If they have been
"tidied" to `0750`, that breaks every certificate using `Files.Group`. Re-run bootstrap to repair them.
For the key itself, the service's group needs `Files.Group` **and** `PrivateMode 0640` — group ownership
alone grants nothing against a `0600` file. Most services (nginx, Apache, HAProxy) read the key as root
before dropping privileges and need neither.

**`The renewal cannot write to <directory>` (event 1046).** The nightly run is sandboxed
(`ProtectSystem=strict`) and the unit's `ReadWritePaths` is generated from `cert-config.json`, so the two
have gone out of step - almost always because the config was hand-edited and the installer was not
re-run afterwards. The run still exited 0; what is at risk is the **next** deployment to that directory.

```bash
systemctl show certrenewal.service -p ReadWritePaths   # what the unit allows
grep -i directory /etc/certrenewal/cert-config.json    # what the config asks for
sudo sh install.sh                                     # re-runnable; rewrites the unit from the config
```

If the directory belongs to a **hook** rather than to a certificate, nothing can derive it - declare it in
`/etc/systemd/system/certrenewal.service.d/10-local.conf`. See [linux.md](linux.md).

**A hook fails with `Read-only file system`.** Same cause, different symptom: the hook writes outside the
sandbox. Declare its directory in the drop-in above; do not turn the sandbox off.

**`Vault secrets sync failed: … no PEM path configured`.** The service-principal credential is not in
place. The box still renews certificates; only telemetry and the vault sync are skipped. See
[linux.md](linux.md).

> **Up to version 2.11.1 this message also appeared from bootstrap, and stopped the creator's `[A]dd`,
> even with the PEM in place and telemetry working.** That was a bug, not your setup: the creator and
> bootstrap never told the vault where the PEM is (the daily renewal always did). Update and it goes
> away — `sudo sh install.sh`, or wait for the nightly self-update.

**The renewal stopped self-updating.** Check the circuit breaker in
`/var/lib/certrenewal/selfupdate-state.json` and the last few runs in the journal. A refused update is
fail-closed and deliberate — report it rather than working around it.

## Before you contact the cert team

Include these and the fix is usually one message:

1. Output of `& 'C:\Cert\Renewal\Create-New-Cert.ps1' -CheckOnly` (versions, managed certificates).
2. The newest file in `C:\Cert\Renewal\log\`.
3. The exact red or yellow line you are asking about.

Back to [README.md](README.md) · [day-2-operations.md](day-2-operations.md) · [upgrade-from-v1.md](upgrade-from-v1.md)
