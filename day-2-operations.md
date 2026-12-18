# Day-2 operations

Everything after the install. All of it happens through `Create-New-Cert.ps1` (the creator), run in an
**elevated** PowerShell:

```powershell
& 'C:\Cert\Renewal\Create-New-Cert.ps1'
```

On **Linux**, the same menu, as root:

```bash
sudo pwsh -NoProfile -File /opt/certrenewal/Create-New-Cert.ps1
```

Everything on this page applies to both platforms. Where a path or command differs, the Linux form is
given alongside; [linux.md](linux.md) has the parts that exist only there.

With certificates present it shows an overview of the install (script versions, telemetry, billing, the
managed certificates) and a menu: **[A]dd / [U]pdate / [D]elete / [H]elp / [Q]uit**.

| I want to… | Do this |
|---|---|
| Add a certificate | **[A]dd**. Same prompts as the install, see [README.md](README.md#step-3--add-your-certificates). |
| Change how a certificate is deployed, its service restart, hooks or lead time | **[U]pdate** → pick the certificate. |
| Change the domains or SANs on a certificate | **[D]elete** it, then **[A]dd** it again. |
| Edit the billing block | **[U]pdate** → **[B]**. |
| Remove a certificate | **[D]elete**. Deleting the last one offers to remove the task and config too. |
| See status without changing anything | `Create-New-Cert.ps1 -CheckOnly`, or `Renew-Cert.ps1 -DryRun`. |
| Open this guide from the server | **[H]elp** opens it in the browser. |
| Renew everything right now | `Renew-Cert.ps1 -Force` (read [Force a renewal](#force-a-renewal-now) first). |

---

## Update a certificate

**[U]pdate** first asks what to change: a managed certificate or the billing block. For a certificate it
changes how it is deployed (CertStore → IIS, moved between Netsh / IIS Web / IIS FTP), the post-renewal
service restart, the pre/post-renewal hooks, the App Proxy target, or the renewal lead time.

Each setting that already has a value is offered as **[K]eep (press Enter) / [C]hange / [R]emove**, so
editing one setting never wipes the others. Only **[R]emove** clears a value.

Update **re-binds the existing certificate** in place. It does **not** re-issue, because the domains are
unchanged, and it leaves the old binding alone.

## Billing

The customer identifiers stamped on Teams cards and telemetry. Captured once by bootstrap and afterwards
edited via **[U]pdate → [B]**; each field keeps its current value on Enter. **Abbreviation and invoice
code are required**, everything else is optional.

## Renewal lead time

By default a certificate renews when it has **30 days or less** to expiry. Set a different per-certificate
value at the **[A]dd** or **[U]pdate** prompt, or put a `RenewalThresholdDays` number on the certificate's
entry in `cert-config.json` (picked up on the next daily run). Avoid values at or above about 90 days: the
certificate would renew on every run and hit Let's Encrypt's rate limits.

## Force a renewal now

```powershell
& 'C:\Cert\Renewal\Renew-Cert.ps1' -Force            # renews EVERY managed cert immediately
& 'C:\Cert\Renewal\Renew-Cert.ps1' -Force -DryRun    # shows what would renew, including hooks
```

On **Linux**:

```bash
sudo pwsh -NoProfile -File /opt/certrenewal/Renew-Cert.ps1 -Force
sudo pwsh -NoProfile -File /opt/certrenewal/Renew-Cert.ps1 -Force -DryRun
```

Or let the timer's own unit do it, which is closer to what happens at 03:00:

```bash
sudo systemctl start certrenewal.service && journalctl -u certrenewal.service -n 40
```

`-Force` ignores the lead time and Let's Encrypt's renewal window and re-issues a genuinely new
certificate for every managed name. Use it for an on-demand rotation, for example after a key compromise,
or to exercise a freshly configured hook. **Do not loop it**: repeated forced re-issues hit the
duplicate-certificate rate limit (5 per week per exact domain set).

## Pre- and post-renewal hooks

Point a certificate at your own `.ps1` to run **before** issuance (`PreRenewalScript`) and/or **after** a
successful renew and deploy (`PostRenewalScript`). Set them at the **[A]dd** or **[U]pdate** prompts, or
by hand on the certificate's entry in `cert-config.json`.

The daily renewal runs the hook, so:

- It runs **as SYSTEM**. ⚠️ Keep the `.ps1` somewhere **only administrators can write**, such as under
  `C:\Cert\Renewal\` or `%ProgramFiles%`. A hook on a path standard users can modify is a
  privilege-escalation hole: SYSTEM executes whatever it contains.
- It is **best-effort**. A missing file, a non-`.ps1`, a thrown error or a non-zero exit is logged
  (WARNING plus event `1031`) and **never fails the renewal**. A failing *pre* hook still proceeds to renew.
  A failed hook or service restart on a certificate that did renew raises a warning Teams card
  (*Certificate Renewed - Post-Renewal Action Failed*) so you are told.
- It gets its context from environment variables: `CERTRENEWAL_HOOK_PHASE` (`Pre` or `Post`),
  `CERTRENEWAL_HOOK_DOMAIN`, `CERTRENEWAL_HOOK_TYPE`, `CERTRENEWAL_HOOK_THUMBPRINT`,
  `CERTRENEWAL_HOOK_NOTAFTER`. An existing script needs no special parameters.
- On `-DryRun` the renewal logs `WOULD run …` and does not execute it.

## Export the certificate as files for a service (Windows)

nginx, HAProxy, Tomcat, MongoDB and similar want `cert.pem` / `chain.pem` / `fullchain.pem` /
`privkey.pem` (or one `cert.pfx`) on disk instead of the certificate store. The creator does this for
any deployment type: at **[A]dd**, after the deployment type, answer **y** to *Also export certificate
files for a service?*, pick the format (PEM, PFX or both), the directory (default
`C:\Cert\Renewal\live\<domain>`) and the accounts that may read the files — the service's own account,
such as `NT SERVICE\nginx` or `CORP\svc-tomcat`; press Enter for administrators only. **[U]pdate** adds,
changes or removes the export on an existing certificate and writes the files at once; **[D]elete**
offers to remove them.

What the renewal then does, every night the certificate renews: writes the files, locks the directory
to Administrators + SYSTEM plus the accounts you named (nothing inherited, reapplied on every run, so a
directory somebody loosened by hand is tightened again), and tells your hook where they are in
`CERTRENEWAL_HOOK_CERTDIR`. Use `RestartService` or a post-renewal hook to make the service reload. If
the export fails you get a warning Teams card (*Certificate Renewed - Post-Renewal Action Failed*) and
event `1049`; the certificate itself is still renewed and bound.

The private key is written as Posh-ACME produces it (`BEGIN RSA PRIVATE KEY` / `BEGIN EC PRIVATE KEY`),
the PFX with Posh-ACME's password (`poshacme` unless you changed it). A consumer that insists on PKCS#8
needs `openssl pkcs8 -topk8 -nocrypt` in a post-renewal hook.

### Manual alternative: a post-renewal hook that exports PEM files

The built-in export above is the normal way. The recipe below is for a box that cannot take the current
release yet, or for a layout the export does not produce. A post-renewal hook copies Posh-ACME's files
where the service reads them and locks the directory down. The hook runs inside the renewal, so
Posh-ACME is loaded and the account is selected. Save this as `C:\Cert\Renewal\hooks\Export-Pem.ps1`
(administrators-only path) and set it as the certificate's `PostRenewalScript`:

```powershell
$dir = 'C:\certs\' + $env:CERTRENEWAL_HOOK_DOMAIN          # where the service reads from
$pa  = Get-PACertificate -MainDomain $env:CERTRENEWAL_HOOK_DOMAIN
if (-not $pa) { throw "Posh-ACME has no certificate for $env:CERTRENEWAL_HOOK_DOMAIN" }
New-Item -ItemType Directory -Path $dir -Force | Out-Null
# Administrators + SYSTEM full control, the service account read-only, nothing inherited.
icacls $dir /inheritance:r /grant:r 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'NT SERVICE\nginx:(OI)(CI)RX' | Out-Null
foreach ($pair in @{ 'cert.pem' = $pa.CertFile; 'chain.pem' = $pa.ChainFile; 'fullchain.pem' = $pa.FullChainFile; 'privkey.pem' = $pa.KeyFile }.GetEnumerator()) {
    Copy-Item -LiteralPath $pair.Value -Destination (Join-Path $dir $pair.Key) -Force
}
Restart-Service nginx   # or whatever reloads the consumer
```

Replace `NT SERVICE\nginx` with the account the service runs as (`CORP\svc-tomcat`, a local user, or
drop that entry when the service runs as SYSTEM or an administrator). The key is a plaintext private key:
the `icacls` line is not optional. Two limits of this recipe: hooks fire only on a **scheduled renewal**,
so the files first appear at the first renewal rather than at issuance (run `Renew-Cert.ps1 -Force` once
if you need them today), and the key is in the format Posh-ACME writes (`BEGIN RSA PRIVATE KEY` or
`BEGIN EC PRIVATE KEY`); a consumer that insists on PKCS#8 needs one more `openssl pkcs8 -topk8 -nocrypt`
step in the hook.

## Entra Application Proxy certificate sync

If a certificate is published through an **Entra Application Proxy** app, the renewal can push each
renewed certificate straight into Entra, so App Proxy never serves a stale certificate. No portal
re-upload, no separate scheduled task.

One-time setup per server. Run it signed in as a **Global Administrator** or **Privileged Role
Administrator**: the consent step assigns Microsoft Graph application roles to the shared app, which
Application Administrator / Cloud Application Administrator cannot grant. The setup checks that one of
those roles is *active* right after sign-in and stops before creating anything if not. If you activate the
role through PIM, do it *before* the sign-in prompt (a token issued earlier does not carry it).

If the consent step is still refused (the setup retries it for about 90 seconds first, because a brand-new
service principal can take a moment to replicate), grant it by hand and rerun: Entra admin center →
**Enterprise applications** → `AppProxy-Certificate-Updater` → **Permissions** → **Grant admin consent**,
then run `Setup-AppProxy.ps1` again. The rerun reuses the app, the service principal and the certificate it
already created and finds the roles granted.

```powershell
# Fresh setup: registers the shared Entra app, mints a per-machine auth cert, writes the AppProxyAuth block
& 'C:\Cert\Renewal\Setup-AppProxy.ps1'

# Already running the standalone AdHoc App Proxy tool? Adopt it instead: reuses its app + cert, maps its
# proxies onto your managed certs, removes its 3:30 AM task, archives its files
& 'C:\Cert\Renewal\Setup-AppProxy.ps1' -Migrate      # add -DryRun first to see the plan
```

On **Linux** it is the same tool and the same one-time setup, with three differences:

```sh
sudo pwsh /opt/certrenewal/Setup-AppProxy.ps1        # add -DryRun first to see the plan
```

- **Sign-in uses a device code.** A server has no browser, so the tool prints a code and a URL to
  complete on your own workstation. **Have the browser ready: the code is valid for two minutes**, and
  the sign-in gives up after that (run the tool again for a fresh code). Run it from a real terminal —
  over SSH use `ssh -t` — because a piped or scripted session cannot show you the code, and the tool
  refuses rather than hanging.
- **The auth credential is a file, not a certificate store entry**:
  `/etc/certrenewal/keys/appproxy-auth.pem`, `0600 root:root`, holding the certificate and its private
  key. The config then carries `AppProxyAuth.AuthCertPath` instead of `AuthCertThumbprint` — the two are
  mutually exclusive, and running the tool rewrites the block with the one this platform reads. Back it
  up as you would any other credential; if it is lost, re-run the tool and a new one is minted and
  registered (the old public key stays on the app, harmlessly, until it expires).
- **`-Migrate` is refused**, because the AdHoc tool it adopts only ever existed on Windows.

The per-server auth credential is per server on both platforms: each box mints its own and appends its
own public key to the one shared Entra app, so a Linux box that publishes through App Proxy has to run
this locally.

Then, per certificate, choose the App Proxy app at the creator's **[A]dd** or **[U]pdate** prompt
(*Sync this certificate to an Entra Application Proxy app?*). From then on the daily renewal pushes the
new certificate after a renewal **and** reconciles drift on every run, so a missed push heals itself. It
also renews its own auth credential before expiry, on both platforms: within 30 days of expiry it mints
a replacement, registers it alongside the current one and switches to it on the **next** run, so the
overlap covers Entra's replication. On Linux the new credential is written **beside** the old one as
`/etc/certrenewal/keys/appproxy-auth-<yyyyMMdd>.pem` and the old file is kept — it is the rollback, and
it is the only on-disk trace that a rotation happened. A successful push raises a Teams card; a failure
raises a warning card and never blocks the renewal. If App Proxy is not set up on a box, the prompt is
simply skipped.

## Operator accountability

The creator's Add / Update / Delete / Billing actions, and bootstrap, ask once per session for **your work
email**. It is recorded on the telemetry rows so a change is attributable even when the logged-in account
is a shared admin account. The OS identity is recorded as well. The daily renewal has no operator, and a
non-interactive bootstrap skips the prompt.

## Config backups

Before every change the creator and the daily renewal write a snapshot of the previous `cert-config.json`
to `C:\Cert\Renewal\config-backups\cert-config.<timestamp>.<reason>.json`. The newest 20 are kept. Use
them to see exactly what a save changed, or restore one by copying it back over `cert-config.json`.

## Decommissioning a server or offboarding a customer

**You do not need to do anything on the server.** A server that is switched off or deleted simply stops
reporting, and the cert team's fleet view ages it out on its own: flagged **stale** after two days
without a report, **retired** (hidden) after 14. If a customer's servers all go quiet together, that is
flagged once for the customer as a whole. A server that comes back is shown again automatically.

Only if you are removing cert-renewal from a server that **keeps running**:

1. Run the creator and **[D]elete** every certificate. Deleting the last one also removes the daily run
   (the scheduled task on Windows, `certrenewal.timer` on Linux) and offers to remove the renewal script
   and its config.
2. Decide separately what happens to the deployed certificate files; a service may still be using them.

A replacement server is set up like any new one, and its first certificate `[A]dd` re-issues the names
the old one held. Nothing renews a terminated server's certificates, and nothing revokes them: they
expire on their own date.

## Things that happen without you

- **Secret rotation.** If the cert team rotates the Domeneshop token or Teams webhook in Key Vault, the
  daily run picks up the new value.
- **Script updates.** The renewal and the creator check the published manifest each run and replace
  themselves in place after verifying the signature. Run `Create-New-Cert.ps1` to force a check now; if the
  creator updates *itself* it stops and asks you to run it again.
- **Self-healing.** A certificate misconfigured as Netsh that is really IIS-owned is reclassified on its
  next daily run. A missed App Proxy push is retried on the next run.
- **Install folder permissions.** Every run makes sure `C:\Cert\Renewal` is open to Administrators and
  SYSTEM only, and reports anything in it owned by another account as possible tampering. See
  [Install folder permissions](#install-folder-permissions-windows).
- **Posh-ACME folder permissions.** Every run also makes sure the folder holding the ACME account key and
  the certificates' private keys is open to Administrators and SYSTEM only. See
  [Posh-ACME folder permissions](#posh-acme-folder-permissions-windows).

## Install folder permissions (Windows)

`C:\Cert\Renewal` holds the scripts the nightly task runs as SYSTEM, so only Administrators and SYSTEM may
write there. Bootstrap and every renewal run set this up and keep it that way: inheritance off, owner
Administrators, full control for SYSTEM and Administrators, nothing else. They change it only when it
drifted, and log what changed (event `1043`, from bootstrap `1243`). This happens first, before the run writes
its log. Two effects to know about:

- **Accounts that are not administrators lose access to the folder**: a log shipper, a monitoring account, or
  an administrator in a PowerShell that is not elevated. A permission you add on `C:\Cert\Renewal` itself is
  removed again by the next run (event `1043`). To give a service the certificate files, use the export's
  read access (**[U]pdate** → export files); the export directory keeps it.
- `Renew-Cert.ps1 -CheckOnly` only reports; it changes no permissions.

The same check looks for **possible tampering** (event `1044`, from bootstrap `1244`): anything in the folder
whose owner is not SYSTEM, the Administrators group or TrustedInstaller and is not recognised as a direct
member of the local Administrators group (membership through a domain group is not checked), that gives such
an account permissions of its own, or that denies SYSTEM or Administrators. Those items get Administrators as
owner and lose their own permissions. Their **content is not changed**. A script is checked against the
publisher's signature and the finding says whether it verified; any other file is flagged for you to review.
A **link** (junction or
symbolic link) inside the folder is removed, the link only and not what it points at, unless an
administrator made it: a link whose own owner is an administrator (a `log` folder moved to another volume,
say) is kept, never followed, and noted in the run log. On the run that first protects the folder, each kept
link is also on the card with its target: while the folder was open, other accounts could re-aim a link
without changing its owner, so check that it still points where you meant. When the run changed something,
or could not, the
renewal sends an attention card to Teams; a repair that keeps failing sends it once, not every night, until
the set of failures changes. The run transcript lists every finding (event `1044` holds the first 20). The
check also warns when a folder **above** (`C:\Cert`) lets other accounts rename or delete
`C:\Cert\Renewal`, through its owner or a grant, by the same rule: a `C:\Cert` that a technician created
by hand is usually reported, because that account owns it. That finding is only reported, in the run log and
event `1044`, every night until it is fixed; it sends no card, and the scripts never change `C:\Cert`. See
[troubleshooting.md](troubleshooting.md).

### Check or harden a server by hand

A server running an older release has none of this: its folder inherits `C:\`. Updating fixes it. Run
bootstrap again, or let the nightly run update itself and fix the folder on the following run. To check or fix
it now, from an **elevated** PowerShell, in this order:

1. **Find links and remove them.** `icacls /T` follows a link to whatever it points at, so the steps below
   would act on the target rather than the link. `Get-Acl` reads the link's own permissions, so the `Owner`
   column below is whoever made the link. The scripts never create links: keep one only if you made it
   yourself (its owner is an administrator), and remove any other.

   ```powershell
   Get-ChildItem -LiteralPath 'C:\Cert\Renewal' -Recurse -Force -Attributes ReparsePoint |
       Select-Object FullName, LinkType, Target, @{ n = 'Owner'; e = { (Get-Acl -LiteralPath $_.FullName).Owner } }
   ```

   Remove each one with `[System.IO.Directory]::Delete('<path>', $false)` (a folder link) or
   `[System.IO.File]::Delete('<path>')` (a file link). Both remove the link only. If either says access is
   denied, the link itself is probably read-only: clear that with
   `[System.IO.File]::SetAttributes('<path>', 'Normal')`, which changes the link and not what it points at,
   and delete it again (the nightly run does the same). Never use
   `Remove-Item -Recurse` on a link: Windows PowerShell 5.1 then deletes the contents of the target. Run the
   listing again until it shows nothing.

   If the listing reports *Access is denied* (the English wording) for a folder, that folder's own
   permissions deny Administrators, and the listing cannot see what is inside it, links included. Step 4
   unlocks it. Then run this listing and step 3's again, before step 5.
2. **Protect the folder** (inheritance off, SYSTEM + Administrators only). From now on nobody else can
   create anything in it:

   ```powershell
   icacls C:\Cert\Renewal /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   ```

3. **List what is owned by, or gives permissions to, someone else.** On a server, expect only the export
   directories (`live\<domain>`), with the read access you configured. On a Windows client, files created by
   an administrator's own account are normal too.

   ```powershell
   $ok = 'S-1-5-18', 'S-1-5-32-544'
   Get-ChildItem -LiteralPath 'C:\Cert\Renewal' -Recurse -Force | ForEach-Object {
       $acl    = Get-Acl -LiteralPath $_.FullName
       $owner  = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
       $others = @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
           Where-Object { $_.IdentityReference.Value -notin $ok } | ForEach-Object { $_.IdentityReference.Value })
       if ($owner -notin $ok -or $others) { '{0}  owner {1}  own rules for: {2}' -f $_.FullName, $owner, ($others -join ', ') }
   }
   ```

4. **Fix each listed item, one at a time**, except the export directories. Delete anything the scripts do
   not create, in particular a `Renew-Cert.new.ps1`, and tell the cert team. For the rest:

   ```powershell
   takeown /F "<item>" /A
   icacls "<item>" /reset
   ```

   `takeown /A` makes Administrators the owner, also of an item whose own permissions deny Administrators
   (`icacls /setowner` is refused on such an item). It only changes the owner, and a file keeps any
   permission of its own until `/reset` removes it. Check first that the item is not a link (step 1).
   Never run `/reset /T` on `C:\Cert\Renewal`: it also strips the permissions `cert-secrets.json` and the
   export directories need. A listed script or config may have been changed. Replace the scripts by running
   bootstrap again, and check `cert-config.json` (in particular any `PreRenewalScript` / `PostRenewalScript`).
5. **Make Administrators the owner of everything else.** Run step 1's listing once more first: this command
   follows links. If you kept a link of your own, skip this step: `/T` would change the owner of everything
   the link points at.

   ```powershell
   icacls C:\Cert\Renewal /setowner *S-1-5-32-544 /T /C
   ```

6. **Verify.** `icacls C:\Cert\Renewal` must show exactly two lines, `NT AUTHORITY\SYSTEM:(OI)(CI)(F)` and
   `BUILTIN\Administrators:(OI)(CI)(F)` (names are localised). If more lines are left, the folder kept copies
   of the old rules: remove them with `icacls C:\Cert\Renewal /remove:g <name>`, or let the next run with a
   current release remove them. Step 3 should now list only the export directories.
7. **Reset the self-update state.** If the install folder was open before you protected it by hand (or
   before 2.15.0 closed it), delete `C:\Cert\Renewal\selfupdate-state.json` as part of the fix; the next run
   starts from the default state. Use `Remove-Item -LiteralPath 'C:\Cert\Renewal\selfupdate-state.json' -Force`:
   without `-Force` it fails on a read-only or hidden file. Whoever could change files in the open folder
   could have edited it in place, and a run resets it only when the check finds the file's own owner or
   permissions wrong (or the file is a link) or when the run itself closes the folder, so a folder already
   closed is never reset automatically.

## Posh-ACME folder permissions (Windows)

`C:\ProgramData\Posh-ACME` (or the folder `SharedPoshAcmePath` names in `cert-config.json`) holds the ACME
account key, the private key of every certificate issued on the server, and the Domeneshop credentials
together with the key that decrypts them. Older releases left it inheriting `C:\ProgramData`, so every
local account could read all of that. Bootstrap, every renewal run and
`Create-New-Cert.ps1` (before it issues anything) now give it the same protection and the same
**possible tampering** check as `C:\Cert\Renewal` (see
[Install folder permissions](#install-folder-permissions-windows)): inheritance off, owner Administrators,
full control for SYSTEM and Administrators, nothing else. Changes and findings use the same events (`1043`
and `1044`, from bootstrap `1243` and `1244`), and their text says *Posh-ACME folder*. A finding goes on
the same Teams card. One difference: inside this folder, even read access for another account is a finding
and is removed, because every folder in it holds keys. `Create-New-Cert.ps1` writes no event for this. It
shows its findings on screen and in its log, and the next nightly run puts them on the card. If the folder
itself is a link or a file, or its permissions could not be set, `Create-New-Cert.ps1` **stops** with
*The Posh-ACME folder could not be protected* before it writes any key. Fix the folder (below) and run it
again.

Nothing the scripts do needs other accounts to read this folder: IIS and the other bindings use the
certificate store, and a service that needs the files gets them through the export's read access. A
permission you add on the folder is removed again by the next run.

**Only a dedicated folder is protected.** The scripts leave the folder **unchanged** if `SharedPoshAcmePath`
points at any of these:

- a drive root;
- a system folder (`C:\Windows`, `C:\Program Files`, `C:\ProgramData`, `C:\Users`) or a folder above one;
- a folder inside `C:\Windows`, `C:\Program Files` or a user profile under `C:\Users`;
- a folder above `C:\Cert\Renewal`;
- a path written with a short name (`PROGRA~1`) or a folder name ending in a dot or a space;
- a folder whose own name does not contain `acme`. Changing the permissions of a shared folder would lock
other software out of it. Every run then warns *The Posh-ACME folder … was NOT protected* (event `1043`,
Warning) and puts it on the card. Move the Posh-ACME data to a dedicated folder and point
`SharedPoshAcmePath` at it, or protect the folder by hand (below). `Create-New-Cert.ps1` still creates
such a folder when it is missing and carries on. A folder inside `C:\Cert\Renewal` is already covered by
that folder's own check.

**If a finding says the Posh-ACME folder itself was owned by another account**, that account created it
before the scripts did. The run took it over, but a handle that account opened before then keeps working
until it is closed. Restart the server once, then run bootstrap again and check that it reports nothing
more. Treat the keys as exposed (next paragraph).

**If untrusted code could have run on the server** as a local account (a shared server, a compromised
application pool) while it ran an older release, assume the keys were read. Protecting the folder now does
not undo that. Tell the cert team, then replace what was readable:

- **The Domeneshop credentials.** The cert team rotates them in Key Vault. They are shared by every
  server, so this is their call. The next run on each server picks up the new values and re-stamps them
  onto the stored orders by itself.
- **The rest, on the server,** from an elevated PowerShell with `$env:POSHACME_HOME` set to the Posh-ACME
  folder and `Import-Module Posh-ACME`:
  1. `Set-PAServer LE_PROD; Set-PAAccount -ID <account id> -ResetAltPluginEncryption` replaces the key that
     decrypts the stored credentials. The account id is `PaAccount` in `cert-config.json`.
  2. `Set-PAAccount -ID <account id> -KeyRollover` replaces the ACME account key.
  3. Copy each order folder's `cert.cer` and `cert.key` somewhere only administrators can read. Then, for
     each certificate, run `Set-PAOrder -MainDomain <domain> -AlwaysNewKey`, and run `Renew-Cert.ps1 -Force`
     once (read [Force a renewal](#force-a-renewal-now) first). A normal renewal, and `-Force` on its own,
     keep the old key.
  4. When the new certificates are in place, revoke the old ones, whose keys may have been read:
     `Revoke-PACertificate -CertFile <copy of cert.cer> -KeyFile <copy of cert.key>` for each. Then delete
     the copies.

### Check or harden the Posh-ACME folder by hand

On a server running an older release, run bootstrap again, or wait for the nightly run to update itself
and protect the folder on the following run. To do it now, from an **elevated** PowerShell (use your
`SharedPoshAcmePath` if you changed it):

1. **Find links first**, the same way as for the install folder:

   ```powershell
   Get-ChildItem -LiteralPath 'C:\ProgramData\Posh-ACME' -Recurse -Force -Attributes ReparsePoint |
       Select-Object FullName, LinkType, Target, @{ n = 'Owner'; e = { (Get-Acl -LiteralPath $_.FullName).Owner } }
   ```

   Posh-ACME never creates links. Remove each one with `[System.IO.Directory]::Delete('<path>', $false)` (a
   folder link) or `[System.IO.File]::Delete('<path>')` (a file link); a read-only link needs
   `[System.IO.File]::SetAttributes('<path>', 'Normal')` first, as above. Also check that the folder itself is
   not a link: `(Get-Item -LiteralPath 'C:\ProgramData\Posh-ACME' -Force).LinkType` must be empty.

   If the listing reports *Access is denied* (the English wording) for a folder, that folder's own
   permissions deny Administrators, and the listing cannot see what is inside it, links included. If the
   listing shows that folder itself as a link, remove the link instead, as above: `takeown` and `icacls`
   change what a link points at, not the link. Otherwise unlock that folder on its own, without `/T`:
   `takeown /F "<folder>" /A`, then `icacls "<folder>" /reset`. `takeown /A` makes Administrators the owner
   even then; `/reset` drops the folder's own permissions. Then run the listing again. Repeat until it reports no error and no link: the `/T` commands in step 3
   follow any link they meet and change whatever it points at.
2. **Protect the folder.** `takeown /A` comes first: it makes Administrators the owner even when the
   folder's own permissions deny Administrators, where `icacls /setowner` is refused. `/reset` then drops
   every rule the folder carries itself (a Deny, or a grant for the account that created it), and the last
   command leaves exactly the two rules it grants:

   ```powershell
   takeown /F C:\ProgramData\Posh-ACME /A
   icacls C:\ProgramData\Posh-ACME /reset
   icacls C:\ProgramData\Posh-ACME /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
   ```

   Run the three lines together, as one paste. Between `/reset` and the last line the folder takes its
   permissions from `C:\ProgramData`, which lets every user create files and folders in it, and so a link.
   Then run step 1's listing once more and remove any link it shows: it also catches one made between step 1
   and step 2.

3. **Reset everything inside it** to the folder's permissions, with Administrators as owner. Nothing in
   this folder needs permissions of its own (unlike `C:\Cert\Renewal`), so `/T` is fine here, but only
   once step 1 reports no error and no link:

   ```powershell
   icacls C:\ProgramData\Posh-ACME\* /reset /T /C
   icacls C:\ProgramData\Posh-ACME /setowner *S-1-5-32-544 /T /C
   ```

   If either reports *Access is denied* (the English wording) for an item, its own permissions deny
   Administrators. Fix that item on its own, as in step 1 (`takeown /F "<item>" /A`, then
   `icacls "<item>" /reset`). If it is a folder, run step 1's listing again first and remove any link it now
   shows. Then run the two commands above again, until neither reports an error.

4. **Verify.** `icacls C:\ProgramData\Posh-ACME` must show exactly two lines,
   `NT AUTHORITY\SYSTEM:(OI)(CI)(F)` and `BUILTIN\Administrators:(OI)(CI)(F)` (names are localised). If it
   shows more, run step 2 again, then step 3. Look through the folder for anything Posh-ACME does not create
   (it writes `current-server.txt`, one folder per ACME server, account folders with `acct.json`, and order
   folders with `order.json`, keys and certificates), and tell the cert team about anything else.

## Where things live

| What | Where |
|---|---|
| Scripts and config | `C:\Cert\Renewal\` (`Renew-Cert.ps1`, `Create-New-Cert.ps1`, `Setup-AppProxy.ps1`, `cert-config.json`, `cert-secrets.json`) |
| Per-run logs (90 days) | `C:\Cert\Renewal\log\` |
| Event log | Windows Event Log → *Application* → source **CertRenewal** |
| Config snapshots | `C:\Cert\Renewal\config-backups\` |
| Shared ACME account and order state | `C:\ProgramData\Posh-ACME\` |

On **Linux**:

| What | Where |
|---|---|
| Scripts | `/opt/certrenewal/` |
| Config and secrets | `/etc/certrenewal/` (`cert-config.json`, `cert-secrets.json`, `keys/`) |
| Per-run logs (90 days) | `/var/log/certrenewal/` |
| Event log | journald — `journalctl -t CertRenewal`, or by event id: `journalctl CERTRENEWAL_EID=1020` (renewal succeeded) |
| Config snapshots | `/var/lib/certrenewal/config-backups/` |
| Shared ACME account and order state | `/var/lib/certrenewal/posh-acme/` |
| Deployed certificates | `/var/lib/certrenewal/live/<domain>/` (or wherever `Files.Directory` points) |

Something not working? See [troubleshooting.md](troubleshooting.md).
