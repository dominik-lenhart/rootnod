# Recovery

What to do when the phone, the approver, the hub or the host name is gone. Read this before you switch sudo over to
rootnod (deploy/INSTALL.md, step 8), and set up what the first section asks for: every procedure below starts from
it.

rootnod fails closed. When something breaks, sudo is denied and no secret is released; nothing runs as root by
accident. That also means that without a second way in you can lock yourself out of root.

## Before you switch on

1. **Break-glass.** An independent root path that does not go through sudo: a root SSH key that lives only on your
   laptop (`PermitRootLogin prohibit-password`), or your provider's console. Test it. A password typed into the
   owner's own terminal is not break-glass: in consent mode an agent with the owner's uid can capture it (ADR-0011).
   Every "root login" below means this path.
2. **Two passkeys.** `rootnod admin enroll` twice, on two devices (a phone and a Mac, or a phone and a security key).
   `rootnod admin credentials` lists them.
3. **A paper copy of the vault key.** From a root login: `rootnod admin vault recovery export`, write it down, then
   `rootnod admin vault recovery verify` to check what you wrote. Keep it offline. At the first prompt in
   `verify` or `restore`, enter the entire block unchanged, including each version on its own line. When the last
   version shows `8/8 groups read`, press Enter and wait for the result of the check. If you paste, use a
   trusted terminal and avoid shared clipboard history. The key in
   `/etc/credstore.encrypted/vault-kek` is sealed to this host (TPM or `/var/lib/systemd/credential.secret`), so a
   backup of the credstore alone does not open the vault on another machine.
4. **Backups** of `/var/lib/rootnod` (the journal with your pinned passkeys and secret policies, and the sealed vault)
   and `/etc/rootnod`. Restore them only together: the journal is hash-chained, and a partial or edited copy is
   refused.

## Switch rootnod off

The way back to plain sudo, from a root login. It works whatever state the approver and the hub are in.

1. In `/etc/pam.d/sudo` and `/etc/pam.d/sudo-i`, delete the `pam_rootnod` line and put back the line it replaced
   (`@include common-auth` on Ubuntu).
2. Put back the sudoers rule you replaced (for example `<agent user> ALL=(ALL) NOPASSWD: ALL`) and remove the file
   with `Defaults timestamp_timeout=0` if you do not want it any more.
3. `visudo -c`, then `sudo true` from another terminal before you close the root login.

The vault keeps working as long as the approver runs. The package refuses to be removed while a PAM file still loads
`pam_rootnod`, because sudo would then fail for everyone.

## A lost or broken device (another passkey is left)

1. From a root login, or with `sudo` approved on your remaining device: `rootnod admin credentials`, find the lost
   device's fingerprint, `rootnod admin revoke <fingerprint>`. The revocation is journaled before it takes effect;
   from then on the device's passkey approves nothing.
2. Enrol a replacement from a root login: `rootnod admin enroll`. Your remaining passkey vouches for the new one.
Revoking the passkey also ends the device's unlock (ADR-0014) and, within 30 seconds, its hub session. To end every
hub session at once: stop the hub, delete `/var/lib/rootnod-hub/sessions.db`, start it again. Pushes to the lost
device carry no command text.

Do this soon even if the device has a passcode: until you revoke it, whoever unlocks the device can approve.

## Every passkey lost

1. Root login. `rootnod admin credentials`, then `rootnod admin revoke <fingerprint>` for each one.
2. `rootnod admin enroll`: with no active passkey left, the first enrolment needs no vouching, only root's
   confirmation of the fingerprint at the terminal.
3. Enrol the second device the same way.

## Host or tailnet renamed (the RP ID changed)

Passkeys belong to the full host name (`ts.net` is on the Public Suffix List, so the relying party is the MagicDNS
name). A new host or tailnet name makes every enrolled passkey useless, and the PWA lives at a new origin.

1. Root login. `rootnod admin tailscale setup --dry-run`, then `rootnod admin tailscale setup` (add `--port <port>`
   if 443 is taken). It sets `origin` and `rp_id` and says so when `rp_id` changed.
2. `systemctl restart rootnod-approver rootnod-hub`.
3. Revoke the old passkeys (`rootnod admin credentials`, `rootnod admin revoke <fingerprint>`), then enrol two new
   ones with `rootnod admin enroll`.
4. On the phone, remove the old Home Screen app and add the new origin's, then allow notifications again.

## The approver is down

Symptoms: every `sudo` fails at once, `rootnod run --secret` and `rootnod doctor` cannot reach the vault.

1. Root login. `systemctl status rootnod-approver` and `journalctl -u rootnod-approver -n 50`.
2. **A configuration error** (an unknown key, a value out of range, a policy file that does not parse): the journal
   names it. Fix `/etc/rootnod/approver.toml` or `/etc/rootnod/policy.toml`, then `systemctl restart rootnod-approver`.
   Configuration files refuse unknown keys, so a key from a newer version stops an older approver.
3. **`journal corrupt at line N`**: do not edit the journal. Keep a copy of `/var/lib/rootnod`, switch rootnod off
   (above) so sudo works again, and report it (SECURITY.md if you suspect tampering). A torn last line from a crash is
   cut off on its own and is not this error.
4. **The vault key does not load**: the approver still starts, with the vault off, and sudo keeps working; only
   secrets are unavailable. See "The vault key is gone".

## The hub is down

The phone cannot load requests or approve. sudo requests wait until they expire (`ttl_secs`, 120 s by default) and are
then denied; nothing is approved without you.

1. `systemctl status rootnod-hub`, `journalctl -u rootnod-hub -n 50`, fix and restart.
2. Meanwhile a root login can decide single requests: `rootnod admin pending`, then `rootnod admin approve <id>` or
   `rootnod admin deny <id>`.

## The vault key is gone

A rebuilt host, a new disk or a lost `credential.secret`. You need the paper copy and a backup of `/var/lib/rootnod`.

1. Install rootnod and restore `/var/lib/rootnod` and `/etc/rootnod` from the backup.
2. Root login: `rootnod admin vault recovery restore` (type the paper copy at the terminal; it is never read from a
   file or a pipe). It checks that the copy opens every secret in the vault directory, then writes a new
   `systemd-creds` credential. It refuses to replace an existing one.
3. `systemctl restart rootnod-approver`, then `rootnod admin vault status`.

Without the paper copy the secrets cannot be recovered; set them again at their providers and with
`rootnod admin secret set <name>`.

## A secret leaked

`rootnod admin secret leaked <name>` denies the secret at once and lists who released it recently. It cannot take back
a value already released: rotate it at its provider, then `rootnod admin secret set <name>` with the new value.

## Automatic approval misbehaves

Pause it from the phone (Settings, "Pause automatic approval") or with `rootnod admin auto pause`: every request
goes to the phone again, and the pause survives a restart. Only root's terminal resumes it (`rootnod admin auto
resume`). To turn it off, set `auto_approve = "off"` in `approver.toml` and restart the approver (deploy/INSTALL.md,
step 11).
