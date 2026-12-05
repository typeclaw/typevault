# Vaults and members

Where vaults live, how people and machines join, and what git history keeps.

## Project and global vaults

Like `bun` and `npm`, every command works on the project unless you pass `-g`:

```sh
typevault ls                                     # the nearest .typevault/ up from the working directory
typevault -g ls                                  # the global vault in ~/.typevault
```

Without `-g`, a command run outside any project fails instead of falling back to the global vault, so a secret never
lands in the wrong one. `-g` goes before `--` in `run`; `TYPEVAULT_GLOBAL=1` does the same, and an explicit
`TYPEVAULT_DIR` always selects that path as the global container. `~/.typevault` is never taken for a project
vault, even from a directory inside your home.

If the project has `typevault` installed at a different version than the CLI you ran, the CLI refuses before opening
the vault. Use a trusted installation of the project's version. If you already trust the checkout, you can also run
its copy with `bunx typevault` or `bun run typevault`; TypeVault never runs it for you. The check does not apply to the
global vault (`-g`), and `lock`, `daemon stop`, and `daemon status` remain available even when versions differ.

Each container holds `vaults/<name>/`. `init` creates `default`. Vaults share the device's identity, not its permissions: each has its own owner, members, tiers, grants and audit trail.

```sh
typevault vault add ops
typevault --vault ops unlock
typevault --vault ops ls                         # entries in ops only
typevault vault ls                               # names, kinds and lock states
typevault vault rm ops --yes                     # locks ops and removes its directory
```

Use `TYPEVAULT_VAULT=ops` or the SDK option `vault: 'ops'` for the same selection. Put TypeVault's `--vault` **before** `import 1password` or `identity export`: after those commands it still names a 1Password vault. Linked git worktrees share sessions only for the same named vault. Vault names start with a lowercase letter or digit and can also contain hyphens and underscores (64 characters maximum; Windows device names are reserved).

A project vault holds only ciphertext, wrapped keys and signed manifests, so commit `.typevault/` as is. Each checkout
keeps its own trust pin, audit log and daemon under `~/.config/typevault/checkouts/<id>/`, keyed by the checkout's
path, unless you choose the directory (below). A collaborator gets access by joining as a member, or with a grant, as with the global vault. The global vault is laid
out the same way, so `~/.typevault` can be a git repository of its own, synced between your devices.

`audit-anchors/` changes as the audit log grows: every so often TypeVault appends the log's latest hash there. Those
committed hashes are what catch a local audit log rewritten after the fact. If the churn isn't worth that to you, add
`.typevault/vaults/default/audit-anchors/` to `.gitignore`, untrack the anchors already committed with
`git rm -r --cached .typevault/vaults/default/audit-anchors` (your local copies stay), and commit both changes together. Everything
else keeps working, but the audit log is no longer tamper-evident.

To start over with the default vault, run `typevault vault rm default --yes`. Do not delete the container: it can hold other vaults. If you set `TYPEVAULT_STATE_DIR`, removal leaves its trust pin in place and `init` refuses to overwrite it. Point `TYPEVAULT_STATE_DIR` at a fresh directory, or remove the old state directory only if you mean to discard its pin, revision marks and audit log.

Then run `typevault init`. Without an explicit state directory, `init` stops this checkout's daemon and clears its
runtime state (grants, session, revision marks), which belonged to the old vault, and pins the new owner key. The pin
stays keyed by path, so a vault whose `owner.json` is swapped through git is still refused: only `init` re-pins.

### Remote vaults

Use `typevault vault add <name> <url>` to attach a Git repository whose checked-out branch contains **one vault at its root** (`owner.json`, the signed manifests, encrypted entries and key wraps). Use `default` instead of running `init` for a remote default, or use `-g` for a global name. Only `git+ssh://` and `git+https://` are supported. Use a trusted URL for the first fetch: TypeVault derives the pin from the owner it finds, not from a command-line argument. Commit the resulting `vaults/<name>/remote.json` in your project.

TypeVault fetches on unlock, before owner commands and writes, once with a short timeout on a named read miss, and approximately every five minutes during an unlocked session. Revoking a live grant uses the local ceiling and works offline. Otherwise reads use the mirror. Writes publish immediately. A rejected push retries disjoint changes; if a newer signed entry would displace a requested write, or manifests conflict, the whole operation fails without publishing any of it. Offline writes fail rather than queue. Due audit checkpoints travel with the next published write, so a cached read never has to push.

Git runs in a TypeVault-owned mirror under `$XDG_CONFIG_HOME/typevault/remotes/` (normally `~/.config/typevault/remotes/`), not in the project. Use the same URL spelling in each project to share the mirror, daemon and unlock. Configure SSH (including the host key and SSH agent) or an HTTPS Git credential helper on the host; do not put secrets in the URL or mount host credentials into an agent. Git uses the configured commit name and email, falling back to `TypeVault <typevault@localhost>`. `vault ls` includes the URL and last successful sync. `vault rm <name> --yes` removes only the pointer: it does not delete the shared cache, end another project's session, or delete anything upstream.

Before moving to a fetched tip, TypeVault verifies owner handovers, signatures and locally remembered revisions. A valid handover carries the pin forward; an unrelated owner is refused. A history rewrite with valid content can be followed. **Withholding is different from rollback:** revision marks detect older revisions already superseded on this machine, but cannot tell that the remote is hiding a newer update (including a member removal).

A [sealed grant](grants.md) needs a mirror already present here. It never runs Git and cannot write a remote vault. Use a live grant for current values or writes.

Remote vaults do not automatically refresh OAuth tokens: when a token needs refreshing, refresh it yourself and set the entry again. Local vaults still refresh automatically.

Deleting a remote entry publishes its removal, but restoring the deleted revision upstream is not yet refused by mirrors (see #158).

If a push is acknowledged but updating the local mirror fails, the write is committed. Do not replay it; the next fetch refreshes the mirror. If the connection drops before acknowledgment, TypeVault checks the remote tip. If that check also fails, it leaves the mirror unchanged and reports an **unknown push outcome**: reconnect and check before retrying. `doctor --fix` does not edit managed mirrors; repair the source vault instead.

### Upgrading an existing checkout

Upgrade every client, including CI, before pulling a migrated repository: older releases cannot read the new layout. The first command in a root-layout checkout moves the committed vault into `vaults/default/`. If an older daemon is still running, the command locks it first, ending its sessions and live grants. TypeVault carries the checkout’s trust pin, revision marks, audit log and anchors forward; it never stages the moves. Review them and commit them together. An interrupted move resumes on the next command. If the checkout is read-only, run `typevault unlock` from a writable checkout to upgrade it.

After you pull an already-migrated tree with the daemon stopped, migration re-keys any existing path-derived private state (the default) and revokes its persisted live grants; with a fixed `TYPEVAULT_STATE_DIR` and no pending migration journal, migration is skipped and unexpired live grants survive as after any restart. Run `typevault lock` to revoke them explicitly.

### Private state in a directory you choose

`TYPEVAULT_STATE_DIR` (SDK: `stateDir`) puts a vault's private state (trust pin, audit log, `run/`) in that directory
instead of `checkouts/<id>/`. Every opener given the same state directory acts as one checkout, whatever path or home it
reaches the vault through, so a folder carrying both the vault and its state can move or be mounted elsewhere and keep
its trust pin, rollback protection and audit chain. Its audit anchors are named by the vault's first owner key, not by host or
path, and keep that name across owner rotations, so a
deleted audit log still fails against them. Give each vault its own state directory, and keep it out of git's reach as you would
`~/.config`.

Socket-only clients can use an empty vault container with the daemon socket mounted at its derived path. Migration changes that path: the checkout hash now includes `vaults/default`. Remount the socket at the new path or set `TYPEVAULT_RUN_DIR` to keep a fixed mount point.

A deep state directory can push socket paths past the AF_UNIX limit (about 104 bytes on macOS, 108 on Linux):
`TYPEVAULT_RUN_DIR` (SDK: `runDir`) moves the daemon's sockets to a short directory of their own, one per vault.

One machine at a time may use a state directory. Its locks hold only within one machine (flock does not cross a bind
mount between macOS and a Linux VM), so a daemon also claims the directory in `run/daemon.holder` (its host, pid and
start time) for as long as it runs. A direct open or a daemon on another machine fails with `in_use` while that claim
is there, however old: a crashed daemon can't be told from a paused one, so its claim is never taken over from another
machine. If that machine's daemon is gone for good, delete the file; the same machine replaces its own leftover claim
on its next start. The host is a hash of the machine ID (`IOPlatformUUID` on macOS, `/etc/machine-id` on Linux), or the
hostname where there is none. Set `TYPEVAULT_HOST_ID` where neither identifies the machine: a container whose hostname
changes on every start, or clones of one image sharing a machine ID.

## Members and unlocking

```sh
typevault init                                   # the first time: choose a password, save the printed Secret Key
typevault unlock 8h                              # your key goes to the daemon until then (at most 30d)
typevault lock                                   # ends the session and every live grant now
typevault passwd                                 # new password; your key and every vault stay the same
typevault touch-id enable                        # on a Mac: unlock with Touch ID instead of the password

# Someone joins (in their clone), then an owner adds them with the line it printed
typevault join                                   # prints: typevault member add bob tvp1:... --tier <tiers>
typevault member add bob tvp1:... --tier default # rotates every tier bob reaches
typevault member rm bob                          # rotates again; lists what bob could read
typevault member ls

# A machine (CI, an agent host): no password, its own key
typevault join --machine --name ci
```

Each device has one identity, `~/.config/typevault/identity.json` (0600), used in every vault it joins. A person's
holds their Secret Key and their member key sealed by password and Secret Key; `init` and `join` also commit that
sealed copy to `members/<name>.key`, so on a new device `typevault identity restore <name>` needs only the Secret Key
and the password. Keep the Secret Key somewhere safe: `typevault identity export --to 1password --vault Backup`. A
machine identity created by this release holds its key wrapped by a key in the device's OS key store (Keychain, Credential Manager or Secret
Service), which unlocks it with no prompt, so a copied `identity.json` alone opens nothing. Where the device has no key
store (or on Windows with Bun older than 1.4.3, which would let the credential roam) the key is kept in the file
itself, and `typevault doctor` says `machine key: unprotected file`. A machine identity created by an earlier release
keeps its key in the file too: it is not wrapped on upgrade, so it stays unprotected and `doctor` says so as well. The
key can also come from `TYPEVAULT_KEY`. Wrapping protects against a copy of `identity.json`, not against another program running as the same user: on macOS the
Keychain item opens without a prompt for any program while the user's Keychain is unlocked.

`unlock` starts a daemon that holds your key until its duration runs out (8h by default, 30d at most) or `typevault lock`. The vault counts
as unlocked only while that session is running: a daemon without one (a machine member's, or one left from an older
release) is stopped and replaced, once the password checks out. Without a grant, your CLI and your agents read through
the session. Agents never see the password or the key, and live grants you issue work only while it runs.

One unlock serves every git worktree of the repository. An agent working in another worktree reads through a session
the unlocked one starts there, with the worktree's own files and state, until the original session ends; `typevault
lock` in any of them locks them all. Only worktrees the repository lists count: a clone of the repository or a copy of
the vault needs its own `unlock`.

When TypeVault finds a daemon from a different release, it ends sessions and revokes live grants in this vault's
worktrees, leaving other vaults alone. If the command can ask for your password or Touch ID, it can unlock again
right away; otherwise run `typevault unlock`. Issue fresh live grants after unlocking. A machine member using its
key can start a replacement daemon automatically.

### Recover from a legacy daemon

An agent with only the agent socket needs a human to run `typevault lock` and `typevault unlock` on the host and
issue a fresh grant. If `typevault lock` refuses because the old daemon holds no daemon lock, read `daemon.pid`
in the daemon's run directory (the error names the file), verify in the host's process list that the PID is the
TypeVault daemon for this vault, and terminate that process; then run `typevault lock` and `typevault unlock` on
the host and issue fresh grants.

On a Mac with Touch ID, `typevault touch-id enable` asks for your password once and seals a copy of your member key to
a key in the Mac's Secure Enclave that works only after a touch; from then on `unlock` (and owner commands) ask for
your finger instead. The copy lives only in this device's `identity.json` and opens only on this Mac, with the
fingerprints enrolled when you turned it on: after adding or removing one, or when you cancel the dialog, TypeVault asks
for your password, and running `enable` again restores Touch ID. Like the password, it is asked only at a terminal, so
an agent can't raise the dialog. `typevault touch-id disable` goes back to the password; other platforms keep the
password.

While a person's vault is locked, an agent's command fails with `the vault is locked: ask a human to run typevault
unlock`; in a terminal, the command asks for the password and unlocks on the spot. Owner commands (`tier`, `member`,
`key rotate`, `ceiling`, `signer`) go through the unlocked session too, but only within 5 minutes of the last time an
owner command proved you were there with your password or touch. An unlock for reading opens nothing, but an owner
command that unlocks the session itself counts. So `typevault tier add ops && typevault member add ...` asks once.
Agents run as you and can read the session token. They can't open that window, but while it is open, anything holding
the token can make owner changes too, so keep owner work brief. Under `TYPEVAULT_GRANT`, owner commands never use the
session and ask every time. Scripts pass passwords on
stdin with `--vault-password-stdin`, one per line. Removing an owner requires another owner to remain. It rotates the
owner key and every tier key. Commit and pull the change, lock and unlock existing sessions, and issue fresh grants.
Previously distributed plaintext, offline sealed snapshots, and old ciphertext in Git history cannot be recalled;
rotate exposed secrets at their source. Removal refuses to run while any entry file is unreadable, and names those
files: run `typevault doctor`, and move a file you can't vouch for (say, an expired sealed-grant write) out of
`entries/` or restore it from Git before retrying.

## Working with a teammate

Agents read through grants and sessions, but the steps that need a password or a decision stay with people. When a
teammate joins a project vault, each of you does this by hand:

1. **Teammate, in their clone:** run `typevault join`. The first time on a device it asks for a new password and prints
   a Secret Key: save both (a password manager, or on paper). Commit and push the `members/<name>.key` it wrote, then
   send an owner the `typevault member add ...` line it printed. That line holds only a public key, so any chat will do.
2. **Owner:** pull, run that line with the tiers the teammate should reach (`--tier default`, or `--owner` for a
   co-owner), type your password, then commit and push `.typevault/`.
3. **Teammate:** pull and run `typevault unlock`. From then on their own agents read through their own session.

After that, day to day:

- **Each of you unlocks on your own machine.** Never share a password, Secret Key or grant; a teammate who needs more
  gets more tiers from an owner instead.
- **Commit `.typevault/` like code.** A secret one of you sets reaches the other on their next pull. A non-owner reads
  and writes the tiers they were added to and every tier those include; an owner reaches every tier.
- **When an agent says the vault is locked,** run `typevault unlock` yourself. When it sends a `typevault request`
  link, open it, check the match code against the chat, and enter the value.
- **After a pull with git conflicts in `.typevault/vaults/<name>/entries/`,** an owner runs `typevault doctor --fix`: it keeps the
  newer validly signed side of each entry and removes same-tier duplicates. Other problems it only reports. A conflict
  in a signed manifest (`members.json`, `tiers.json`, `owner.json`, ...), such as two owners adding members at once,
  keeps the vault from opening, so doctor can't run: restore one side's consistent `.typevault/` from git first, then
  redo the other change.
- **When a teammate leaves,** an owner runs `typevault member rm <name>`, commits, then rotates each listed secret at
  its source and re-sets it.

## Git history

Old ciphertext stays in history forever. If a key leaks, rotate the key **and** every secret it could reach.
`typevault key rotate <tier>` rotates that tier and every tier it reaches, including transitively included tiers.
Rotate the listed secrets at their source, then re-set them; old ciphertext and previously exposed values remain compromised.
Removing an entry does not remove it from history. Adding a member rotates every tier they reach first, so their key
opens none of the ciphertext from before they joined; removing one rotates again and lists what they could read.

Every old revision is still validly signed, so each machine remembers the newest revision it has seen of every entry
and manifest, and every entry it deleted, and refuses older or deleted ones restored from history. A fresh clone trusts
what it first sees.

---

Back to the [README](../README.md).
