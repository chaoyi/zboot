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

`--key prompt` gives the native key loader the caller's terminal when the key
needs loading. `--key stdin` accepts a nonempty redirected key of up to 64 KiB
and gives it to that one loader through a pipe. The command clears this buffer
after use. Configured pass keys are accepted only after EOF and a successful
producer exit. The staging buffer is locked against swap, excluded from
dumps and fork children, and wiped on release. `SAFE_REQUIRE_CLOSED=1` on an open is the recovery contract. With
the tree locked against other dataset operations, it requires a closed tree,
no existing hold and `--key prompt`. A frontend using multiple runtime
directories sets a distinct, stable `SAFE_HOLD_ID` at both open and close. This
qualifies its holder name so one instance can release only its own hold.
Named login operations and root-checked backup operations use their literal
holder names independently of Safe's callback environment.

`status` exits 0 for an available key and every declared mount verified, 1
for an unavailable key and no mounted member, and 2 when the tree is partly
open, busy, changed, missing, or cannot be observed. Open and close exit 0
when the requested hold operation completes and 2 on failure. With no name,
`status` lists each configured dataset, its state, and verified holders in
tab-separated columns. It exits 0 when every state was determined and 2
if any state is uncertain.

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

Fleet packages `dataset` from `cargo build --release --locked -p dataset`.
The installed command uses the existing native `/usr/bin/secrets-storage`
helper for privileged effects via `sudo -n`. The helper must support
`dataset-effect`. Each call supplies the exact encryption root, pool and
filesystem identity, mountpoint, read-only property and expected mount ID.
The helper must perform the requested acquisition and return the acquired
mount ID. For a cold read-only member the requested action is
`mount-readonly`. An already-mounted member is checked through the helper's
unprivileged `check-mount`, plus a check for read-only flags and subordinate
mounts on read-only members.

## Holds and interrupted calls

Under the declared UID's private `/run/user/UID/dataset` directory,
`holds.lock` serializes requests. A live receipt also reserves its physical
tree against overlapping or renamed labels. `NAME.json` records holder identities,
dataset and pool identities, mount IDs acquired by this session, and the
current operation. Changes replace the receipt atomically. The command takes
mounts in parent-first order and releases acquired mounts in child-first
order. Busy unmounts and failed key unloads retain the last hold. Close the
busy users and repeat the same close to continue. After an incomplete open,
the same holder may finish opening or close the resources already acquired.

An interrupted acquisition whose result is now present is treated as
pre-opened, preserving it on release. A release whose result is visible can
be completed from the receipt. An unresolved native call keeps its pending
action and identifies the receipt in the error. At the seat, confirm that
the original helper and its children have ended, compare the recorded
identities and mount IDs with storage, and restore or account for the named
effect before reconciling the receipt. Preserve it while any holder or effect
is unresolved. Loss of the entire runtime directory loses custody, so a later
opener treats existing resources as pre-opened.

The lock coordinates callers of this command. During a pilot with the legacy
manager, keep that manager running for the lifetime of the Safe hold and
stop Safe first. Legacy tools and direct storage changes can operate outside
this protocol.
