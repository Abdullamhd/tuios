# D90 threat note: remote settings, remote update, secret store

This note covers three link abilities that can change a machine or hold
secrets. Each one needs a new grant word in `[hosts.NAME] allow`. No new word
is in `DefaultLinkAllow` or in the relay set, so a host gets it only when the
person writes it. A pinned peer with no `[hosts.NAME]` table gets nothing.

Note: a peer with `open` can already run any program here (`start-agent`). So
these words do not add code execution for such a peer. They matter for a peer
that has `list` or `write` but not `open`, and for an audit of who may change
what.

## 5. Remote settings (`settings`)

- Read: `get-option` and `list-options` stay under `list`. No change.
- Write: `set-option` over a link needs `settings`. Today it needs only
  `write`. This is stricter: a peer with `write` and without `settings` loses
  remote option writes.
- Over a link, `set-option` refuses these keys, even with `settings`. Each one
  runs a program or names a folder that tuios writes to:
  `appearance.link_opener`, `appearance.preferred_shell`,
  `appearance.selection.copy_command`, `appearance.sidebar.editor`,
  `notifications.agent.command`, `launcher.gui_command`, `agents.askpass`,
  `agents.enabled`, `daemon.pane_log_dir`, `daemon.resume_programs`,
  `screenshot.directory`, `recording.directory`, `worktree.path`.
- No link verb writes `[hosts.*]`, `[tailscale]` or plugin tables. A peer
  cannot raise its own grant.
- Threat left: a peer with `settings` can change how the person's screen
  looks and how notifications behave (annoyance, hidden alerts:
  `notifications.*` toggles). Accepted.

## 6. Remote update (`update`)

- New verb `install-update {path, sha256}`. `path` is a file on this machine,
  sent first with `tuios cp` (so the copy needs `files` and lands in a
  `files_roots` folder). The verb needs `update`.
- The daemon checks: sha256 matches, the file is a regular file under a
  `files_roots` folder, it runs as `FILE --version` in 10 s and prints a tuios
  version, and it is for this OS and CPU. Then it writes it next to the
  installed binary and renames it into place (same steps as `hosts sync`).
- It never restarts or upgrades the running daemon. `daemon-upgrade` stays
  refused over a link. The reply says the daemon still runs the old version.
  The person moves it.
- Threat left: a peer with `update` and `files` can install any binary as
  `tuios`. The next start of tuios runs it. So `update` is equal to code
  execution at the next start. Give it only to a machine you trust as much as
  this one. This is why it is never on by default.

## 8. Secret store (`secrets`)

- Verbs: `secret-set {name, value}`, `secret-list` (names and times only),
  `secret-delete {name}`. Names are env names: `[A-Z_][A-Z0-9_]*`, not
  `TUIOS_*`. Over a link each needs `secrets`.
- No verb returns a value, local or over a link. A value leaves the store only
  as an env variable of an agent that `start-agent {secrets: [NAME...]}`
  starts. Over a link, the `secrets` param needs `secrets` as well as `open`.
- At rest: AES-256-GCM, one file `secrets.enc` in the state folder, mode 0600.
  The key is a random 32 byte file `secrets.key` in the config folder, mode
  0600. This keeps the values out of a copy of the state folder, a backup or a
  log. It does not stop a program that runs as this user: it can read both
  files. No OS keyring is used, because WSL and headless Linux have none.
- Threat left: a peer with `secrets` plus `write` and `list` can start an agent
  with a secret and then type `env` into its pane and read the screen. So
  `secrets` is equal to reading the values, for a peer that also has `write`
  and `list`. The verb refuses no combination; the note says it plainly.
- `display-env` and pane captures never read the store. They show a pane's
  env only as the pane prints it.

## Ruling asked

1. Is `set-option` over a link moving from `write` to `settings` correct
   (stricter than upstream)?
2. Is "install only, never restart" correct for `update`?
3. Is a key file next to the store (not a keyring, not a passphrase) enough
   for `secrets`?
