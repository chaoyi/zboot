# dataset

`dataset open` makes a declared encrypted tree available. Each opener gives
its hold a name. Repeating the command with that name has the same effect as
opening once. The last holder to close releases the key and mounts this session
acquired. A tree a legacy tool already opened can be held and released while
the original key and mounts stay available.

On the desktop, use a data name for an ordinary login hold. Opening a
closed dataset runs the configured `pass show` as the ordinary user. An
already-open dataset can accept a hold without reading its key.

```sh
dataset open documents restic
dataset status
dataset close documents
dataset open --login
dataset close --login
```

`--login` selects the current login group. An explicit name can still
release its hold after its key or group policy changes. `open --all`
selects the pass-backed entries whose enrolled `.gpg` files are visible
in the current password store. A multi-name open stops at the first
failure and retains earlier holds. A multi-name close attempts each
selected hold and reports failures.

Backups use a distinct holder and check the expected physical root.
`--if-open` joins only a fully open tree and never acquires storage.
Omit it to allow a cold open with the dataset's configured pass entry.

```sh
dataset open --if-open --as backup-example --expect-root tank/data/documents documents
dataset close --as backup-example --expect-root tank/data/documents documents
```

Safe and other explicit callers select the key input and holder directly.

```sh
dataset open --key prompt --as safe secrets
dataset status secrets
dataset close --as safe secrets
```

`--key prompt` asks on the caller's terminal, only when the key needs
loading, before the host's ZFS writer lock is taken. `--key stdin` accepts a
nonempty redirected key of up to 4 KiB and passes it to the root half through
a pipe. Every holder of the key clears it after use. Configured pass keys are accepted only after EOF and a successful
producer exit. `pass` writes its own stderr, where it and gpg say why a
decryption failed, straight to the caller's; dataset neither reads nor keeps it. The staging buffer is locked against swap, excluded from
dumps and fork children, and wiped on release. `SAFE_REQUIRE_CLOSED=1` on an open is the recovery contract. With
the tree locked against other dataset operations, it requires a closed tree,
no existing hold and `--key prompt`. A frontend using multiple runtime
directories sets a distinct, stable `SAFE_HOLD_ID` at both open and close. This
qualifies its holder name so one instance can release only its own hold.
Named login operations and root-checked backup operations use their literal
holder names independently of Safe's callback environment.

`status` exits 0 for an available key and every declared mount verified,
read-only where declared and writable elsewhere, 1 for an unavailable key and
no mounted member, and 2 when the tree is partly open, busy, changed, missing,
or cannot be observed, or while a dataset operation runs. Open and close exit 0
when the requested hold operation completes and 2 on failure. With no name,
`status` lists each configured dataset, its state, and verified holders in
tab-separated columns. It exits 0 when every state was determined and 2
if any state is uncertain.

## Images

`dataset image NAME` writes a raw recursive image of the tree to standard
output, for a backup reader. Standard output must not be a terminal.
`--expect-root ROOT` refuses another root. The reader must see its exit
status: a pipe into `restic backup --stdin` would keep a stream that
`dataset` rejected after it was read. restic 0.17 and later run it
themselves and keep nothing when it fails:

```sh
restic backup --stdin-filename vault.zfs --stdin-from-command -- dataset image --expect-root tank/vault vault
```

The root half observes the tree against its declaration: declared members,
one encryption root, and `readonly=on` on each declared read-only member
(members below one inherit it). It mounts nothing and takes no hold, so the
receipts and mount-unit checks of an open do not apply. Under
the writer lock it snapshots every member as `ROOT@image-YYYYMMDDTHHMMSSZ`
(UTC) through the zfs-tools library, which admits the declared read-only
members only unpaired on a writable pool. It then releases the lock, names
the snapshot on standard error and runs `zfs send --raw -R` of it to
standard output. It reads no key, changes no hold, and works on an open or
a closed tree: a raw stream is the ciphertext ZFS stores. It exits 2 if the
snapshot, the send, or the check after it fails: each member's `@image-…`
snapshot must still be the one captured, by its guid, or the stream is not
an image of that snapshot and its reader must not keep it. A snapshot
deleted during the send fails `zfs send`. Mounts and keys may change
meanwhile. A capture that does not finish sends nothing, and any `@image-…`
snapshot it made stays: the error says so and how to list them.

`dataset` never deletes an image snapshot. Each one keeps what was deleted
after it, and `zfs send -R` carries every snapshot of every member up to the
one named, so each later image holds the earlier ones as history. Retiring
an old one is the operator's `zfs destroy` of that name on each member; two
images begun in the same second collide, and the second fails before it
sends anything.

## Mapping

Fleet supplies `/etc/zfs-tools/datasets.json`. The directory and file belong
to root with write permission restricted to root. One ordinary UID owns the
holds for the mapped trees on this host. Each logical name maps to one
encryption root and the filesystems to mount under it. Include the encryption
root in `mounts` if its own mountpoint and `canmount` make it mountable.

```json
{
  "version": 1,
  "owner_uid": 1000,
  "datasets": {
    "vault": {
      "root": "tank/vault",
      "mounts": ["tank/vault/files", "tank/vault/tools"],
      "readonly_mounts": ["tank/vault/tools"]
    },
    "documents": {
      "root": "tank/data/documents",
      "mounts": ["tank/data/documents"],
      "password": "zfs/documents",
      "login": true
    }
  }
}
```

The optional `password` is a public pass entry name under `zfs/`.
Its dataset label must match the root's final component. The `secrets`
vault takes an explicit key. The optional `login` flag defaults to false.
Neither field is part of a physical hold receipt.

A read-only member requires the ZFS `readonly=on` property at admission and
a read-only mount once open. A writable legacy tools mount causes a refusal
before any changes. The operator makes that property change at the seat.

## Root half

The `dataset` package installs two programs from this crate:
`/usr/bin/dataset` and `/usr/libexec/dataset-root`. `dataset` runs as the
declared owner. It selects trees, reads pass-backed keys and reports status.
For each open, close or image it runs `sudo -n /usr/libexec/dataset-root` once.
The root half accepts only the registry's declared owner as `SUDO_UID`,
replaces its environment with a fixed `PATH`, and runs only in the host's
mount namespace: a mount made in a private copy would be invisible to the
host, and no close from the host could release it.

The root half asks for a prompted key and reads a piped key, unbuffered,
before taking any lock, so a key nobody types never holds off another tree's
close. It then takes its receipt lock and the zfs-tools writer lock that
zboot and zsnap also take. A key
is loaded only into the root incarnation (pool, GUID, creation and object
set) and key format observed before it was collected: by the root half for a
prompt, by `dataset` before it runs `pass`. Under that lock it observes the
tree, records each step in its receipt, and runs the step through the
zfs-tools library: `zfs load-key -L prompt` with the key on standard input,
`zfs mount` (`-o ro` for a read-only member), `zfs unmount` and `zfs
unload-key`. The library binds each command to the observed pool and dataset
identity. Before the spawn, dataset repeats its own observation: kernel mount
IDs, the mount visible at each mounted path, and, for each mounted member
and a path about to be mounted, components that are directories rather than
symlinks. An open checks every path it will mount on before it changes
anything; a close never checks an unmounted member's path, so one cannot
block it. Every step is read back before the
next one runs, and a new mount is read back twice before it is recorded.

ZFS and the kernel are the only state the root half acts on. It refuses to
open a tree that systemd also manages: a unit file for a member's mount unit,
a running `zfs-load-key@ROOT.service`, or a queued job on any of them. It
repeats that check before each load and mount, since a daemon-reload or a job
does not take the writer lock. OpenZFS's `zfs-mount-generator` writes the
mount units unless the root has `org.openzfs.systemd:ignore=on`; they bind to
the key unit and would stop the mounts dataset makes. The generator writes
the root's key unit even under that property, but with no mount unit binding
to it nothing starts it, and an inactive (or failed) key unit is accepted.
Set the property at the seat while the tree is closed, let ZED refresh
`/etc/zfs/zfs-list.cache`, and run `systemctl daemon-reload`. A close does
not consult units. It removes only what its custody acquired.

## Holds and interrupted calls

Receipts live in the root-owned `/run/dataset`, so they last as long as a
loaded key: until reboot, through logouts. Status reads them as the owner.
In that directory, the root half's `holds.lock` serializes requests; status
takes a shared lock on it, which only the declared owner's group can open,
and reports an operation in progress rather than a state. A live receipt
also reserves its physical tree against overlapping or renamed labels.
`NAME.json` records holder identities, dataset and pool identities, the
current operation, and the mounts acquired by this session by their
boot-unique IDs, which Linux never reuses (Linux 6.8 or later; an older
kernel is refused before any change). Changes replace the receipt
atomically.

An open refuses up front a layout no close could release: a child dataset
mounted above its parent's path, or a mounted descendant dataset the hold
did not mount beneath a member it would mount. It also refuses to mount on a
path that contains, or lies beneath, one held under another label: a
mount there would change what that holder sees and block its close. Mounts
are taken parent first, by dataset name and by path. A
close releases each acquired mount before any mount it lies beneath, by
dataset name or by path, and refuses an unmount while another dataset is
mounted beneath it or any other mount lies beneath its path: `zfs unmount`
would take those too. Busy unmounts and failed key unloads retain the last
hold and report ZFS's own error. Close the busy users and repeat the same
close to continue.
A key stays loaded while any mount namespace still mounts a member,
including a copy made with private propagation after the host has unmounted
it. When ZFS refuses such an unload, the root half names that namespace and
its processes. Neither half ends them. After an incomplete open,
the same holder may finish opening or close the resources already acquired.

Only a command that reported failure and changed nothing clears its step.
A command with an unknown outcome, or one that reported success while the
storage did not change (another writer may have acted), keeps its pending
step. An interrupted acquisition whose result is now present is treated as
pre-opened, preserving it on release. A release whose result is visible can
be completed from the receipt. An unresolved native call keeps its pending
action and identifies the receipt in the error. At the seat, confirm that
no `zfs` command it started is still running, compare the recorded
identities and mount IDs with storage, and restore or account for the named
effect before reconciling the receipt. Preserve it while any holder or effect
is unresolved. A reboot ends every key, mount and receipt together.

The writer lock coordinates dataset with zboot and zsnap on this host.

## Limits

The checks are guardrails against mistakes and other tools, not a privilege
boundary: the caller already runs any command as root through `sudo`.

- Custody assumes dataset alone mounts and unloads a held tree. Raw `zfs`
  and `mount` commands bypass the writer lock. One that mounts a member
  between the last check and `zfs unmount PARENT` loses that mount with the
  parent; one that replaces a member's mount between a command's exit and
  its read-back has it recorded as dataset's own; one that unloads and
  reloads the key between a busy close and its retry has its key unloaded.
- A mountpoint component the caller can rename, swapped for a symlink
  between the check and `zfs mount`, redirects the mount. A sudoers rule
  granting only `dataset-root` would therefore grant more than it names.
- The namespace check compares with PID 1 as the root half sees it. A
  container with its own PID namespace and procfs that also reaches the
  host's ZFS passes it.
- Only root writes: the host's writer lock is `root:root` 0600
  ([DESIGN.md](../../docs/DESIGN.md#writer-lock)). Until every root writer
  on the host carries that rule and the host reboots, another account may
  still hold the lock: a root writer built on the earlier library (zboot
  and zsnap 0.4.6, Fleet's engine at zfs-tools `51d95d50`, `dataset` before
  this change) resets it to 0644 on every acquire, and a descriptor opened
  while it was 0644 keeps working until it is closed. Such a holder delays
  a close until the close's 300 s wait fails, leaving the hold for a later
  retry.
- Path checks have no deadline of their own. A stalled lookup holds the
  writer lock until the operation is interrupted (Ctrl-C); a step it
  interrupts stays pending. Storage commands have their own deadlines, and
  the process census runs after the lock is released.
- A clone outside the declared tree that systemd mounts starts the root's
  key unit. A close does not consult units and can unload the key under it;
  the next open refuses until the unit is stopped.
- Status describes storage. While an open collects its key, from `pass` or
  at the root half's prompt, nothing has changed and the tree reads closed.
  Before the first operation since boot creates `holds.lock`, status takes no
  lock.

The previous `dataset` kept receipts in `/run/user/UID/dataset`. While any
receipt remains there, every action refuses: a tree held there may still be
open, and the root half cannot see it. Close those trees with the previous
version before upgrading, or reboot.
