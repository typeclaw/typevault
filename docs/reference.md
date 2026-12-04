# Reference

Environment variables, on-disk layout, and known limits.

## Environment

| Variable                                        | Effect                                                                                                      |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `TYPEVAULT_GRANT`                               | The grant this process uses; unset means the unlocked session, or direct mode for a machine                 |
| `TYPEVAULT_GLOBAL`                              | Same as `-g`                                                                                                |
| `TYPEVAULT_VAULT`                               | Vault name within the selected container, like `--vault <name>` (default `default`, or the name in a grant) |
| `TYPEVAULT_DIR`                                 | Use this container for global vaults (default `~/.typevault`)                                               |
| `TYPEVAULT_KEY`                                 | A machine member's key, instead of the identity file (`identity export`)                                    |
| `TYPEVAULT_TIER`                                | Default tier for `set`                                                                                      |
| `TYPEVAULT_CEILING`                             | Admin socket to grant through (default `default`)                                                           |
| `TYPEVAULT_OWNER`                               | Pin the owner key (or an earlier one it was handed over from) instead of trusting it on first use           |
| `TYPEVAULT_PROMPT_PORT`, `TYPEVAULT_PUBLIC_URL` | Where the daemon serves `request` pages                                                                     |
| `TYPEVAULT_STATE_DIR`                           | The vault's private state, instead of `checkouts/<id>/`; one machine at a time                              |
| `TYPEVAULT_RUN_DIR`                             | Where the daemon's sockets live, for a state directory too deep for a socket path                           |
| `TYPEVAULT_HOST_ID`                             | This machine's name in `daemon.holder` and audit anchors (default: the machine ID's hash)                   |
| `TYPEVAULT_DEBUG`                               | Set to `1` to include unexpected CLI error stacks in diagnostics                                            |

## Layout

```
~/.typevault/vaults/<name>/  # under the global container ($TYPEVAULT_DIR); default is a name too
  entries/              # one signed file per entry, named <tier>.<random id>
  tiers/                # tier keys wrapped to the owner, including tiers and members
  owner/                # the owner key wrapped to each owner member
  members/              # each person's member key, sealed by their password and Secret Key
  tiers.json members.json signers.json ceilings.json   # owner-signed
  owner.json
  audit-anchors/        # one file per checkout's audit chain

<project>/.typevault/vaults/<name>/  # a project vault: the same files, all safe to commit

~/.config/typevault/    # $XDG_CONFIG_HOME/typevault: private to this user, never commit
  identity.json         # this device's identity (0600)
  checkouts/<id>/       # one per vault on this device, the global one included, keyed by its path
    trust.json          # the owner key this machine trusts
    audit/              # full local audit log
    run/                # sockets, locks, grants, session token, daemon.log, staged transactions, revision marks

$TYPEVAULT_STATE_DIR/   # when set: the same contents as checkouts/<id>/, in place of it
$TYPEVAULT_RUN_DIR/     # when set: the sockets, instead of run/
```

`vault add <name>` creates a local vault. `vault add <name> <url>` attaches a remote (`git+ssh://` or `git+https://`) and derives its owner pin on first fetch. `vault ls` reports name, kind, lock state, URL and last sync. `vault rm <name> --yes` locks and removes a local vault, or removes a remote pointer while retaining its shared cache. See [Remote vaults](vaults-and-members.md#remote-vaults) for fetch timing, credentials, offline reads, push conflicts and the withheld-updates gap.

## Known limits

- Redaction is best effort: values shorter than 4 characters, hex or composed encodings (such as HTTP Basic auth) can slip
  through. Prefer `run` over `get`.
- The local audit chain is unkeyed: a process running as the same user can rewrite records since the last anchor.
- Same-user processes that can reach one admin socket share its ceiling; isolate sessions to enforce more.

---

Back to the [README](../README.md).
