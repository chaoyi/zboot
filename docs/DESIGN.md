# ZFS tools design

This document describes the zfs-tools library, zboot and zsnap as the source
implements them: the rules they keep and why. [CLI.md](CLI.md) owns the
syntax and the per-verb behavior, [BUILD.md](BUILD.md) the UKI build and root
tars, [TESTING.md](TESTING.md) the test suites and which QEMU cases exercise
each rule, and [RECOVERY.md](RECOVERY.md) the procedures.

Two words are used precisely. The **zboot UKI** is the file `zboot.efi`: a
kernel, a small initramfs and zboot, started by firmware from an ESP, a stick
or the network. The **menu** is the screen it shows.

## Boot implementation lineage

The early boot implementation used
[ZFSBootMenu's source](https://github.com/zbm-dev/zfsbootmenu) directly as a
reference for discovery, `kexec` handoff, startup and device readiness
([attribution](../README.md#origins-and-attribution)). The current boot path
uses Debian kernel and initramfs layouts and its own bootstrap,
[`dist/initramfs/init.sh`](../dist/initramfs/init.sh): it starts udev,
triggers device events and runs `udevadm settle` before the menu. During
handoff it checks and stages the selected files in RAM, unmounts the boot
environment, loads the kernel and exports the read-only pool before execution
(zboot's `handoff`, `boot_environment` and `menu::hostid_adopt` modules).

## Product boundary

zboot manages boot environments, ordinary dataset trees, pairs, disks, ESPs
and whole-disk restore, both on a running system and in the menu. zsnap manages
snapshot policy and supervised readers of protected snapshots. The
`zfs-tools` library holds the supported Rust API (its `api`, `effects`,
`inventory` and `reader` modules) and the private engine: native ZFS access,
the writer lock, operation records, holds and streams. The engine is a
hidden public module for zboot and zsnap only; it is unsupported and
unstable. `zboot-helpers` holds two internal, dynamically
linked helpers, `zboot-probe-signatures` and `zboot-change-key`.

The library depends on neither application. zboot is standalone: recovery
needs no catalog, controller or network service. Its syntax, tokens, JSON and
exit statuses are compatibility contracts. The library targets Linux/OpenZFS;
boot and recovery target x86-64 UEFI/Debian. zboot ships no OpenZFS of its
own. Before a replacement activates, the old writer must be unable to write:
a known-offline device or a physical fence suffices, an acknowledgment that it
might be live does not.

The checkpoint API observes an object's current *incarnation*: that particular
instance, so a replacement at the same name is a different target.
Observations are evidence, not permission. A `WriterSession` admits exact
targets afresh under the writer lock, and before each effect the ZFS
observations and the caller's guard run again. Capture and deletion act on
exact members, never descendants, and report partial and uncertain outcomes
([library guide](../crates/zfs-tools/README.md)). Capture refuses a dataset
whose `readonly` property is on, because a fenced pair copy is read-only and
follows its working copy. A caller that declares a member read-only by
design, as `dataset` does a vault's tools, may name it for a capture: it is
admitted only unpaired on a writable pool, with no pair record of its own or
naming it or a dataset above it, and no unreadable record, so a fenced copy
is refused by its record rather than its readonly bit. A copy whose own
record is gone while its working copy's pool is not imported reads as
unpaired, as it does to `zboot`; the declaration names only the caller's own
trees. Such a scope does not delete. The read-only
inventory of a dataset tree takes no lock; it reports absence only from
successful queries and refuses a tree or pool that changed between its
queries.

## What the design rests on

1. zboot's state lives in ZFS properties. A boot environment is
   found, not registered. So one UKI serves every host, and an ESP, a stick
   and a network boot behave the same.
2. Stock Debian does the mounting and the kernel updates. zboot sets a
   dataset's role once, when it creates it, and a switch changes only
   `bootfs`.
3. One kind of artifact provisions everything: an ordinary root tar.
   `deploy` installs it as a host, or with `--portable` as a rescue stick;
   `boot --tar` runs it in RAM. Nothing about a tar is special to its use.
4. One grammar serves the operator, a script and the menu: the same verbs,
   `--dry-run` and `--json`. Confirmation, and `--confirm TOKEN`, exist only
   where data can be lost.
5. An ordinary boot never writes to a pool. Launching a BE with a visible one-time request briefly reopens the marked pool to consume the request after loading the kernel and before handoff.

## Model

- A boot environment (BE) is a filesystem with `mountpoint=/` and a kernel and
  initrd under its `/boot`, unless a zboot role fences it
  ([Menu discovery](#menu-discovery)). Each host has exactly one boot default:
  the `bootfs` of one imported pool.
- A pair joins two leaf datasets (datasets with no children), each with at
  most one mutual peer, recorded in identity-bound `zboot:pair` records on
  both sides. Containers (`rpool/data`) are plain structure made on each
  side; a boot environment is one leaf, as is a volume. Only the primary
  mounts writable. The secondary is *fenced*: read-only, `canmount=noauto`,
  and for a volume a local `volmode=none`, so it is never written, mounted or
  exposed as a device by accident. Its own `readonly` and `canmount`, and for
  a volume a `volmode` set by hand, are saved in a local `zboot:placement`,
  which activation restores; with no saved `volmode`, activation inherits it
  ([Pairs](#pairs)).
- Every object is bound by pool GUID, GUID, `createtxg` and `objsetid`
  (snapshots also by parent) and re-read before each effect, so a renamed or
  replaced object never inherits stale consent. Unknown schemas and ambiguous
  observations refuse mutation.
- The history rule compares two leaves' snapshot GUIDs in creation order: they
  need a common snapshot, their common snapshots in the same order, and newer
  snapshots on one side at most. Older snapshots may differ, because either
  side may have pruned what the other keeps. Equal names are not ancestry.
  Raw encryption (cipher and the IV sets of common snapshots), clones and
  placement conflicts are checked. The ahead side starts as primary.
- `sync` never overwrites divergent receiver history; that needs a typed
  `primary` takeover. The tree verbs act only on unpaired datasets, except
  that `fork` also takes a pair's working copy.
- A pair's working copy may have clones of its snapshots; its fenced copy may
  not, and a paired leaf is never itself a clone. *Why:* a fork of the
  running system is the usual way to try an upgrade, and the root is the
  dataset most worth pairing. Sending is unaffected by clones. The risk is on
  the side that receives, or is rolled back: a receive with rollback, or a
  `rollback -r`, cannot remove a snapshot a clone depends on (zboot never
  passes `-R`, which would destroy the clone). So the receiving side must
  have none, deletions keep a snapshot that has a clone, and `primary`, which
  can fence and roll back the working copy, refuses while either side has
  one.
- Common snapshots stay held on both sides until a newer verified base
  replaces them. These held snapshots are the pair's *anchors*, the starting
  point of the next incremental transfer. Foreign holds are honoured.
- A peer that is gone (pool not imported, dataset absent, or no longer naming
  this side) strands its survivor until the operator says so, by a typed
  `unpair` or `primary` on the survivor. The exceptions are `snapshot` and
  `fork` of a working copy whose peer's pool is not imported
  ([Pairs](#pairs)).

## Command line

[CLI.md](CLI.md) is the interface. The rules behind it:

- **Names are resolved by how they are written, never by what exists**
  ([Names](CLI.md#names)). *Why short names:* almost every daily command
  names the running boot environment or a sibling. *Why by spelling only:* a
  rule that asked "is there a sibling, else a pool, of this name?" would let
  the same line change meaning when a dataset is created, between a preview
  and its confirmation, or between two hosts. The menu's numbers are each
  bound to a native identity for the same reason.
- **Targets are resolved after parsing.** The grammar marks which arguments
  are targets; nothing else is rewritten, so quoted values and a `chroot --`
  tail pass through untouched. One clap definition parses both the command
  line and a menu line. *Why:* "the menu takes the same verbs" then holds by
  construction.
- **`--confirm TOKEN` only where data can be lost.** Every verb that changes
  a pool, a disk or an ESP takes `--dry-run`; only a verb whose plan can lose
  data takes `--confirm`, and it checks the token even when this plan loses
  nothing. *Why:* a script can run exactly what it previewed wherever that
  binding protects data; on a creation or metadata verb a token bound nothing
  worth binding and cost a second plan on every run.
- **Each form carries only its legal options.** *Why `deploy into POOL` is a
  subcommand:* it shares the content options with `deploy DISK` and nothing
  else; as one flat form every pool, ESP and hostid option needed a conflict
  rule and a refusal for the pool form. A disk path starts with `/dev/`, so
  it is never read as `into`.
- **A token that no longer matches is refused**, with no new token. *Why:* a
  caller that retries with whatever token the output contains would otherwise
  confirm a plan nobody reviewed.
- **A disk may be chosen from a list, only by a person.** `wipe`, a
  whole-disk `deploy` and `restore SOURCE` without DISK list the disks when
  stdin and stdout are a terminal and neither `--json` nor `--confirm` is
  given; elsewhere DISK stays required ([CLI](CLI.md#choosing-the-disk)).
  Each disk is checked by the verb's own planner, so a disk it would refuse
  shows that reason and has no number. *Why the serial is still typed:* the
  number only picks a line of a list that may be stale by the time it is
  read; the plan observes the chosen disk afresh and the typed serial
  confirms that disk, as when DISK is given. *Why never for a script:* a
  script must say which disk it erases, and a list it cannot read would be
  a prompt it never answers.
- **An erase states its loss in host terms.** The plans of `wipe` and
  `deploy DISK` add, under `Loses:`, the pools on the disk (with datasets
  and boot environments when imported), its ESPs and filesystems, and the
  pairs with a side there. *Why shown and not bound:* the erase review
  already binds the partitions; these lines are read from the pools at plan
  time, and an imported pool's datasets may change without changing what
  the erase destroys.
- **Exit status 4** applies from the first durable effect on, an operation
  record included; verbs that keep no record (`wipe`, `deploy`, `esp`) count
  their first write. *Why:* a script can tell "nothing happened" (1, 3) from
  "needs `resume` or a rerun" (4) without parsing JSON.
- **Pool access follows the environment, not the prompt.** The UKI keeps
  every pool imported read-only. Any zboot command there, at the menu, in its
  shell or over SSH, plans on the read-only pools; only after the answer, under
  its writer lock, does it reopen writable the pools its plan names, by GUID,
  and then it returns them to read-only. *Why:* an agent that got in over SSH
  runs `zboot deploy` or `zboot sync` directly; if only menu lines had this
  handling, those would fail. *Why the plan:* it already names every pool the
  verb writes.
- **`fork` forks only a boot environment**, and `fork DEST` snapshots the
  running one and clones it in one resumable record. *Why:* the common
  upgrade flow takes one command, and the operator does not fork data trees
  (`zfs clone` remains for those). With one member the record stays under
  the 6000-byte limit, so fork keeps no separate receipt.
- **There is no cross-pool move.** Moving a leaf is `sync`, `primary`,
  `unpair --release-anchors`, `drop`: each step is resumable with its own
  checks, and no record spans the four. MOVE-BY-PAIR checks the recipe.

## Consent

[CLI.md](CLI.md#confirmation) gives what the operator sees. The design adds:

- A disk is typed by serial or WWN, never by a `/dev` name.
- The token is 128 bits of a hash over a versioned canonical plan: the
  operation, native identities, loss scope, placement changes and artifact
  digests. Timestamps, operation ids and free space are excluded and
  rechecked instead.
- After the answer, or with `--confirm TOKEN`, the verb takes the writer lock,
  plans again, proceeds only if the token is unchanged, and executes that
  fresh plan.
- Read-only imports and exports and filesystem inspection are not durable
  effects. Inspection never makes an existing mount read-only.

## Writer lock

Only one cooperating zboot or zsnap writer runs at a time on a host: they share
one `flock` at `/run/zfs-tools/writer.lock`. It does not exclude another host
or direct `zfs` and `zpool` commands. Read-only and session commands never take
it. A zboot writer plans, previews and asks without it and takes it when it is
about to act, where its engine plans again; a writer that cannot lose data
takes it first and plans once under it. A zsnap writer takes it at entry,
except a `prune` that asks, which takes it after the answer and plans again
under it, refusing if what it would delete has changed. A preview or a
prompt never holds it, so a zsnap timer never waits on a prompt.

Only root writes. The lock is `root:root` 0600: the boot rule
(`tmpfiles.d/zfs-tools.conf`) and the RAM Menu create it so, and every root
writer repairs the mode of the same inode, whatever the umask or an earlier
version left; replacing the inode would split the lock. A writer that is not
root is refused at once, before it opens the lock: *ZFS writers run as root,
and this process is not root*. *Why:* any account that can open the lock can
hold it and stall every writer, as the earlier 0644 lock allowed. Joining it
read-only served `zfs allow` delegated writers, and no caller is one.

Earlier versions made the lock 0644. A descriptor opened while it was 0644
keeps working until it is closed or the host reboots. A root writer built
on the earlier library resets the lock to 0644 on every acquire: zboot and
zsnap 0.4.6, Fleet's engine pinned at zfs-tools `51d95d50`, and `dataset`
before this change. The fix holds only once all of them carry it, followed
by a reboot.

## Caller-owned effects

An application that keeps its own policy (Fleet's volumes, bound pools and
data preparation) runs its native effects through the library rather than
its own `zfs` and `zpool` children: `WriterSession::admit_effects` admits
exact targets and `EffectScope::dispatch` runs one closed `Effect`. The
[library guide](../crates/zfs-tools/README.md#caller-owned-effects) owns the
API, the shapes and the caller each was added for, the revalidation order and
the observation deadlines. The rules and why:

- **One constructor per shape, each argv pinned.** Required flags are part
  of the shape: import is `-N -o cachefile=none -d LEAF GUID`, create has no
  `-f`, destroy and rollback take no flags, set and clone are `-u`. *Why:* a
  general effect grammar would let each caller choose its own flags, and
  binding the operands of an arbitrary argv cannot be checked. zboot's typed
  verbs were rejected too: the library would absorb the caller's executors
  and policy.
- **Operands are admitted targets**, with the same incarnation, bound against
  the observation made for this dispatch: a created name must be absent below
  an admitted filesystem parent, a clone origin must be the exact admitted
  snapshot and not marked for deferred destruction, a rollback point must be
  the newest snapshot, a key load needs an encryption root whose
  `keylocation` is `prompt`. The guard runs again right before the spawn and
  sees the effect with its bound argv, so a caller's consent can name exactly
  one effect.
- **No management key.** No shape sets or inherits a `zboot:` or
  `org.zfs-tools:` key, and pool targets refuse a pool carrying one.
  *Why:* zboot refuses what it does not read in its namespace, so another
  writer's record there would block the host's boot (Fleet's records move to
  `org.fleet:`).
- **Inheritable changes admit the subtree.** Setting or inheriting any key
  that descendants can inherit (every key but `canmount`, `keylocation`,
  `quota`, `refquota`, `reservation`, `refreservation` and `volsize`) needs
  the target admitted with its subtree, so a descendant the caller did not
  review cannot change underneath it.
- **zboot's pairs and unfinished work are left alone.** Every dataset
  shape refuses a dataset that is paired, that another dataset's local pair
  record still names as its peer (a pair or `zboot unpair` stopped between
  its two records), or whose pool holds a `zboot:operation` record; pool
  export and sync refuse that record too. An inheritable change or an
  unmount checks every dataset below the target, a key load or unload every
  dataset sharing the key. *Why:* a set or unmount on a fenced secondary
  would unfence it, and `ownership` alone reads the cleared side of a
  half-done unpair as unpaired.
- **Destroy refuses what a flagless destroy must not take:** descendants,
  snapshots, a boot default and the last clone of an external origin marked
  for deferred destruction, the same rule as `zboot drop`.
- **`volsize` is never set.** OpenZFS truncates a volume set to a smaller
  size without refusing, so a set would lose a VM disk's tail; no caller
  resizes, so there is no grow shape.
- **Custody from the session.** The child inherits the session's own flock
  open-file description, not the thread-local custody zboot's engine uses, so
  it holds the lock from any thread and after its caller dies. A deadline
  kills its process group; a kill or reap not confirmed within ten seconds
  poisons the session, which then refuses every admission and dispatch,
  because the child may still run.
- **A caller-set deadline bounds a whole observation, not each query.**
  *Why:* a fixed per-query bound is the wrong policy for a big or degraded
  pool, and only the caller knows its budget (Fleet sums it into its stop
  budget). zboot's and zsnap's own reads have none.
- **A stop signals only a known child and owns the reap.** Pipes are read on
  the calling thread and the leader is waited for with `WNOWAIT`, so its PID
  still names its group until the reap; a stopped query's output is
  discarded. *Why:* a runner that stops timing at the leader's exit, joins
  detached readers, or treats partial output as a result turns a hung `zpool`
  into a hung caller or a false observation. A read-only query holds no
  writer lock, so its expiry does not poison the session.
- **The reply is what the command said:** `Succeeded`, `Failed{status,
  stderr}` or `Uncertain{why}`. A failed or uncertain command may still have
  changed ZFS; the caller reads back and never retries blindly. An effect
  that adds or removes a dataset or pool, or rolls one back, ends the
  admission.
- **Devices are taken as given.** A `DevicePath` is checked only for shape;
  the caller keeps its own wrong-disk proof.

## Operation records and resume

An operation that makes several lasting changes records what it intends to do
before its first change, in one record.

- **The intent record.** One versioned `zboot:operation` user property on the
  root of the pool that survives the operation. It holds roots, snapshot
  boundaries and digests rather than member lists, so it fits one atomic
  `zfs set`; an oversized record is refused before any effect. It is the
  pool's single operation slot, so a pool holds one operation at a time, and
  the only entry to `resume` and `abandon`. It holds the operation's whole
  progress: a transfer and its receive keep theirs in the record of the sync
  or `primary` they run in, and a bootstrap's nested pair its phases there
  too. A verb clears it right after its last effect; no step is left that
  only cleans up.
- **Attachments.** A payload too large for the record (a transfer's frozen
  plan, a bootstrap's nested pair plan, restore's receipt) is a write-once
  attachment: checksummed `zboot:attachment:ID:SLOT:NNNN` properties on one
  dataset in the record's pool, named in the record. The record names it
  from the write that commits it until a state that no longer reads it; only
  then are its chunks removed, and the record is cleared last, so a finished
  or abandoned operation leaves no property behind. The one exception is
  deliberate: an abandoned restore whose staging holds the only copy of the
  data keeps an archive of its receipt there. Chunks the record never named
  are a write cut before its commit and are discarded; a named attachment
  that does not read back refuses. An attachment whose operation no longer
  has a record (a write cut before its commit, then the record abandoned
  from elsewhere or cleared by hand) makes its dataset and every descendant
  refuse every operation: `status` lists it as an orphaned attachment, and
  it is never continued. It names the `zfs inherit` command that removes it
  only while the attachment's pool records no operation; on a pool whose
  record this build cannot read, the attachment may be that record's, and
  it is listed as such, never for removal.

After an uncertain result, zboot reads ZFS state to find what happened instead
of repeating a command that may have worked. Members are found again by native
marks (`zboot:pending=ID` on a fenced source, `zboot:staging=ID` on a copy or
clone until it is published), and a resume acts only on marked members and
planned identities, so anything made after an interruption is never destroyed.

Only records written by this build are resumed or abandoned; anything else is
refused before any effect: "ID is a KIND record from an earlier zboot; finish
or abandon it with the build that started it". `abandon` refuses the same way
when an attachment its record names does not read back, rather than
abandoning around it. Continuing within the recorded consent needs no new
answer; an erase still ahead or a changed loss needs fresh consent. `abandon`
never destroys the only copy of data. `wipe`, `deploy` and `esp` keep no
record; they are rerun.

## Safety rules

| # | Rule |
|---|---|
| 1 | Never write a disk that is in use (mounted, pool member, swap, holder, running root) or is not the confirmed one. |
| 2 | The zboot UKI imports read-only and reopens a pool writable only for a command, after its answer. |
| 3 | A secondary is fenced before the final capture; the new primary activates only after a verified transfer. |
| 4 | Loss is exactly the approved scope. |
| 5 | An interrupted operation resumes or is abandoned; its record, keys and media live off the disk being destroyed. |
| 6 | One boot default per host; kexec carries the BE's cmdline plus exactly one reviewed `spl.spl_hostid` when a hostid was adopted; the zboot UKI adopts one coherent host or none, and no write runs over a hibernation image. |
| 7 | Common anchors stay held on both sides until a newer verified base replaces them. |
| 8 | A secondary, an inactive boot environment's children and staging never mount by themselves. Roles set at creation and the host-wide automount check enforce it. |

Each rule's engine tests sit beside the engine they cover;
[TESTING](TESTING.md#coverage-of-the-safety-rules) lists the QEMU cases that
exercise it natively.

## Pairs

zboot's `pairs` module implements `pair`, `sync`, `primary` and `unpair` with
the operation record and snapshot holds; `sync` runs the `transfer` engine
under that record.

- **A pair joins leaves**, and `pair`, a bootstrapping `sync` and `primary`
  refuse a dataset with children. A child that appears later does not stop
  `sync`, because refusing would stop the backup of data that is still fine;
  `sync` names it and `sync --all` exits 4. `primary` refuses while either
  side has one: a child is `canmount=on` by default and inherits the leaf's
  path, so on the side that becomes dormant the next boot would mount it over
  the live copy. `status` lists such children so the operator moves them out
  first.
- **A sync receives only into the fenced copy.** From a pair's secondary it
  is refused before any effect, and the message names `primary SRC`, which
  is how the working copy changes. *Why:* receiving into the working copy
  meant unmounting and fencing it, then restoring its placement and any
  received property layer and mounting it again, machinery nothing else
  needs.
- **A takeover loses exactly what was reviewed.** It checks the digest of its
  planned peer loss again once the peer is fenced, so a write between plan and
  fence is never rolled back unconfirmed. Activation needs the peer fenced, so
  a resumed switch never activates both sides.
- **One stuck pair never holds its pool.** The pool has one operation slot,
  so an interrupted `sync` can be abandoned until its data is verified: the
  snapshots the copy received are a valid prefix of the source's history,
  which the next `sync` continues from. After its data is verified, `abandon`
  refuses: resume it.
- **A volume's `volmode` follows the working copy.** A fence saves a local
  `volmode` other than `none` in the volume's placement record, and
  activation sets it back; `primary` gives the new working copy the value the
  old one had, read before its fence ([CLI](CLI.md#pairs)). The plan names
  the value, so the token binds it. *Why the old working copy's value:* it is
  the operator's latest intent; a survivor activated alone gets its own saved
  value. A local `none` is not saved, because at rest it cannot be told from
  the fence's. The field is omitted when absent, so a
  filesystem's record and every earlier record are unchanged; a build without
  the field refuses a record that carries it.
- **A working copy is snapshotted without its peer.** `snapshot` admits each
  dataset it takes as unpaired or as a working copy, writable. For a pair
  member, this side is checked:
  - its `zboot:pair` record is local on the leaf, or inherited from it,
    names that incarnation of the leaf, and is the same all the way down;
  - no member or ancestor carries an unfinished operation's mark or a key
    this build does not read;
  - the record names it the working copy.

  With the peer seen, the peer is checked too: present at its recorded
  incarnation, holding the mirror record, with no unfinished mark, and
  fenced. Those checks are what `sync`, `primary` and `unpair` need before
  they write the pair. A snapshot only adds a point to the working copy, and
  changes nothing they rely on.

  So when the peer's pool is not imported, under its name or under its GUID,
  `snapshot` and its dry run judge the working copy on this side alone. They
  say on stderr that the peer's pool is not imported, so the pair was not
  checked; the JSON preview lists it as `peers_not_seen`. If the pair still
  stands once that pool is imported, the next `sync` sends the snapshot like
  any other snapshot since the anchor.

  This side must also show no pair verb under way. Its pool holds no
  operation record: `pair` and `sync` record on the working copy's pool, and
  `unpair` on the pool of the dataset it names. The working copy holds no
  local `zboot:placement`: `primary` saves one on the departing working copy
  before fencing it, and clears the activated side's before it finishes.

  *Why no further:* a peer whose pool is imported but that is missing,
  replaced or no longer mirrors is a pair that needs the operator, so
  `snapshot` refuses it as before. `fork` follows the same rule (next
  item); zsnap and every other verb still need the peer.

  *What this side cannot see:* an `unpair` or a takeover run from the peer's
  side, whether it finished there or stopped with its record on the peer's
  pool. A snapshot here harms neither. Once the peer is back, the records no
  longer mirror, so the pair verbs refuse until that operation is resumed or
  the pair is ended. So the stderr line says only that the pair was not
  checked, and promises no `sync`.
- **A working copy is forked from a snapshot without its peer.** `fork
  ROOT@SNAP NAME` checks, before any effect:
  - the source is a boot environment (one filesystem with `mountpoint=/` and
    no children). It is unpaired, or a working copy that `primary` has not
    fenced. It is admitted as the Menu admits a root: not the pair's copy,
    and its tree passes the ownership and management checks;
  - the snapshot exists and is not marked for deferred destruction;
  - the destination is in the same pool, under an unpaired parent with no
    staging mark, outside every boot environment, and not taken.

  Only the role check protects the pair's copy. A fenced copy receives every
  sync, and a clone of its snapshots would stop that sync or be lost with
  them, so `fork` refuses it. The peer half of the ownership check (the peer
  present, mirroring, fenced) protects nothing a fork touches. The clone is
  on the working copy's pool and pins one of its snapshots, and `sync`
  already allows that: a clone of the working copy's snapshots stays on the
  sending side.

  So when the peer's pool is not imported, `fork` of an existing snapshot
  judges the working copy on this side alone, under the same conditions as
  `snapshot`. The dry run and the fork say on stderr that the peer's pool is
  not imported, so the pair was not checked, and the JSON preview carries
  `peer_not_seen`. The fork carries no pair record, because its parent is
  unpaired. So the Menu boots it with the peer away, through `--boot` or by
  choosing it, and `default NAME` takes it; the paired working copy still
  needs its peer to boot. After a Change gone wrong with the copy's disk
  away, this is the way back: the snapshot, a fork of it, the fork booted.

  Fork's own capture (`fork NAME` without a snapshot) normally snapshots
  after recording its operation on the working copy's pool, and this side's
  evidence would read that record as a verb under way. So with the peer's
  pool not imported, `fork NAME` takes its snapshot first, as `snapshot`
  takes it and under the same conditions, then forks that existing
  snapshot under its own record: the two steps an operator would type. A
  crash between them leaves the snapshot and no operation; `fork` runs
  again, or forks that snapshot by name. With the peer present the capture
  stays under the fork's record.

  *The pair afterwards:* such a fork is an ordinary fork of the working
  copy. Once the peer's pool is back, `sync` sends the snapshot, if the pair
  still stands, and keeps the clone's origin; `unpair` does not look at
  clones. `primary` between two present sides refuses a clone-connected
  tree, as for any fork. It runs once the fork is dropped, or once the pair
  is ended before the fork is promoted. No new refusal or mark is needed.
- **One host's disks.** `pair` refuses pools whose labels record different
  hostids, before any import or record.
- **Pending deletions are reviewed.** A snapshot only on the copy and older
  than the anchor is deleted, before the transfer, only with `--confirm` or the
  typed summary; its identity is in the token, and the transfer runs either
  way. *Why a review:* the copy cannot tell why a snapshot vanished from the
  working copy (retention, a mistaken `zfs destroy`, or worse); until it is
  confirmed, the copy is the last place it exists. These deletions and the
  renames by GUID run from native state before the operation record, so a cut
  leaves only finished steps.

### How a transfer runs

A transfer copies one leaf into one dataset through the host's own
`zfs send -w [-I BASE] SRC@BOUNDARY | zfs receive -u [-o K=V]...`. Without `-R`
or `-p` the stream carries no properties, so the receive changes no property
of an existing dataset: only the data, a volume's `volsize`, and for an
encrypted dataset its key material. zboot sets the copy's properties itself.
The receiver is always fenced: a pair's secondary, or a new copy.

The steps: fence the receiver, its placement saved with the frozen plan
(local `readonly=on`, a volume `volmode=none`, a filesystem `canmount=noauto`
with its mountpoint unchanged, since changing it could remount an unfenced
child; a new copy is received only inside an inert container
`POOL/zboot-receive-ID`, where a filesystem also has `mountpoint=none` and
`volmode=none`, so a volume created beneath it has no device from its first
txg); rename common snapshots by GUID, since a non-recursive receive fails on
one the receiver names differently; reconcile properties and prove the key
wrapping; stream one incremental to the boundary; verify; publish. Publishing
restores a new copy's mountpoint and drops its filesystems' `volmode` (a copy
made by an earlier build keeps a local `volmode=none` until its next
`primary`) and leaves the copy fenced at rest. A new copy saves the source's
placement, so activating it alone gives it the source's `volmode` set by
hand.

Every step before data runs again on every attempt. A retry recomputes the
stream from native state: OpenZFS discards a receive that a crash cut, and the
committed snapshots form a valid prefix of the source's history, so they are
not sent again. Nothing is forced, rolled back or destroyed.

**Copied properties.** The copy takes what `send -p` would carry: every
property the source sets locally or received, except placement keys, zboot's
own records and encryption keys. Copied values are local on the copy; a copied
key set by hand there is overwritten at the next sync, and a user property the
source lacks is removed. Write-time keys (`copies`, `compression`, ...) are set
before data, because only blocks written afterwards follow them. Space keys
(`quota`, `reservation`, ...) the source does not set become `none`; a
loosening change is made before data and a tightening one after, so no limit
can refuse a valid history, and a limit the copy cannot take is reported, not
a failure.

**Space review.** One rule finds every space key a copy does not hold
([CLI](CLI.md#pairs)), and three places report it: a sync's result, `status`
for each mutual pair whose sides are both imported, and the `primary` plan.
*Why before `primary`:* afterwards the activated side's limits are the
pair's, and the next sync gives them to the peer, so a limit the copy could
not take is then gone from both. The differences are shown, not bound into
the token. *Why:* they lose no data, and the token covers loss scope and
placement ([Consent](#consent)); binding them would also make a plan stale
for a quota set while it waits.

**Encryption.** A raw receive into a new dataset makes it its own encryption
root; zboot gives it the key location of the source's root, so each copied
leaf opens the same way. A raw receive into an existing dataset replaces its
wrapped key with the sender's, and OpenZFS checks only the master key. So when
the copy takes its key from a root on its own side (the sync back after
`primary` into an installer-made dataset), zboot refuses before any stream
unless the two roots' wrapping is provably equal, because otherwise the copy
opens with neither key. A passphrase is proved by equal `keyformat`, salt and
iterations; a key file by `zfs load-key -n` opening both roots. A prompted raw
or hex key cannot be proved and refuses.

A new root-shaped copy gets an explicit empty `zboot:cmdline` when its source
sets none.

## Trees

zboot's `tree` module implements `rollback`, `drop`, `rename` and `fork` with
one operation record on the surviving pool. Rollback fences its tree and
restores the recorded placement afterwards. Rename carries inherited placement
onto the root, preserves identities and clone origins, and moves a boot
default inside the tree. Drop admits leftover staging only when its operation
has no live record.

Fork first creates and verifies an empty staging container that keeps its
contents from mounting or exposing a volume. *Why:* stock OpenZFS creates a
clone containing data before writing its properties, and those writes can
fail, so clone arguments alone cannot make an interruption safe. The record
fixes the reviewed placement before the first effect; before publication zboot
checks the clone's origin, identity, role and lack of children. OpenZFS
refuses to rename an encrypted clone under a parent with another encryption
root, so fork refuses such a fork at plan time instead of changing any
properties to get round it.

A snapshot of the clone or the container, even another tool's
`zfs snapshot -r POOL@x`, never stops a fork, its resume or its abandon, and
zboot leaves it in place. *Why:* a snapshot changes none of the identities
fork binds, and refusing it held the pool's one record until someone destroyed
the snapshot by hand. Fork destroys its container only when it is empty;
otherwise the container stays as the fork's staging, for `drop`
([CLI](CLI.md#boot-environments-and-trees)).

A fork destination cannot be below a `zboot:staging` or `zboot:pending` mark,
set on its parent or inherited by it. Fork refuses one when it plans, when it
continues, before the rename and before it retires each of the clone's own
marks, and checks again after the last. *Why:* once its own marks are retired
the boot environment inherits its parent's, and it would look like that
operation's staging: the menu fences it and `drop` could take it. Until the
retirement is recorded, a fork that meets such a mark keeps its own marks,
setting back one it already retired, so it is never another operation's
staging; abandoning it fences it again as unpublished staging.

## Mounting

Debian's normal root-on-ZFS tools mount the system. zboot writes no mount cache
and no `org.openzfs.systemd:ignore`; it controls placement through ZFS
properties. A boot environment is normally one dataset, `POOL/ROOT/BE` with
`mountpoint=/ canmount=noauto`; shared data lives outside `ROOT` with
`canmount=on`.

- The initramfs mounts the booted boot environment and its descendants (it
  skips only `canmount=off`). Stock `zfs mount -a` mounts every `canmount=on`
  dataset and skips `noauto`, so other boot environments never mount.
- **A boot environment boots with its children.** Boot admission accepts a
  boot environment with ordinary child datasets, whatever their `canmount`;
  a `canmount=on` one blocks only the *other* boot environments (below).
  *Why:* the initramfs mounts them with it, so they are part of the system
  that boots; refusing would stop a working host for a layout only some verbs
  cannot handle. Those verbs refuse it instead: `fork` and `pair` need one
  dataset. `status` lists every dataset below a boot environment, so the
  operator sees what they refuse before running them.
- Every creator sets the role at creation (`deploy` and `fork` make a BE
  `noauto`), only for recorded operation members; unrelated datasets are never
  swept, no stream carries placement, and every final role is verified before
  publication. *Why `noauto`:* otherwise the stock initramfs would mount a
  former container over live root content.
- A new copy, or a restored tree's root, gets its intended placement as local
  values, because its former external ancestor is not recreated. Restore
  keeps a local mountpoint on members whose final role is `canmount=on`,
  because OpenZFS has no `inherit -u` and an ordinary inherit would mount
  them; other restored descendants inherit from their new parents where that
  gives the intended value.
- A receive or fork destination cannot be strictly below another root-shaped
  or pool-default boot environment. *Why:* Debian's initramfs mounts
  descendants of the booted root even when they are `noauto`, and can fall
  back to `org.zol:mountpoint` for `none` or `legacy` mountpoints, so neither
  fence makes that placement safe.
- zboot never sweeps properties, so it has to notice a dataset someone made or
  received by hand. A `canmount=on` dataset in any boot environment would be
  mounted by `zfs mount -a` over whichever *other* boot environment is
  running. So the check is host-wide: `fork` and `default` refuse and name the
  dataset; the UKI refuses to boot another boot environment (the owner still
  boots, so the operator can fix it there); `status` lists it with the boot
  environment it is in.

## Kernel updates and other distributions

- Kernel updates need no zboot step: DKMS, the initramfs hook and Debian's
  `/vmlinuz` pointers update the boot environment, and the menu reads `/boot`
  at every boot. If DKMS fails for a new kernel, the previous one stays listed.
- No pool `compatibility=` restriction. If a newer OpenZFS enables a feature
  the UKI cannot import, the fix is a newer `zboot.efi`. An older OpenZFS
  elsewhere on the host (another boot environment) can still write a pool
  whose newer features are only enabled; it is shut out only once the newer
  one has used one. `restore` writes through `zfs receive` and
  `deploy --empty` writes no file, so both leave them unused, as does a
  later `sync` into the empty pool; a `deploy --tar` from a newer system
  can make one active (block cloning was, on hardware). Then the older boot
  environment imports its pool only read-only until its OpenZFS is updated
  ([RECOVERY](RECOVERY.md#a-boot-environment-on-an-older-openzfs)).
- New code avoids Debian-only assumptions where that costs nothing.

## The zboot UKI and its menu

The UKI runs entirely from RAM and checks that it depends on no disk before
starting `zboot menu`. The menu lists numbered boot environments and counts
down five seconds to one eligible default; any key pauses the countdown for
the session. Numbers keep the native identities shown, so a replaced dataset
invalidates an earlier number. The UKI is recognized by `zboot.recovery=` on
its command line, which the handoff strips, and native effects there are
admitted only after checking the actual command line, mount table and
executable. A rescue stick is listed and booted like any boot environment.

**Host identity.** The UKI starts with hostid 0 and adopts one coherent host
from active pool labels; exported pools join when their labels name that host
or record none. With no active pool it considers the default BE's
`/etc/hostid`, provided its pool labels record no other host. Missing,
malformed or conflicting identity is left for attended recovery. Handoff checks
all imported pools against the adoption. A writable import rewrites the vdev
labels' hostid (from `/etc/hostid`) and hostname (from the init UTS namespace,
which `unshare --uts` does not isolate); a `readonly=on` import writes
nothing, which is why the labels still name the last writer.

**Kernel command line.** Every handoff composes its command line in one place.
The saved line admits neither a hostid override nor a force alias
(`spl.spl_hostid`, `spl_hostid`, `zfs.force`, `zfs_force`, `zfsforce`); the
composer appends exactly one `spl.spl_hostid` with the adopted hostid, and none
when there is none. The kernel and initrd are staged and hashed in RAM before
the BE is unmounted; a failed unmount or export stops the handoff.

**Hazards.** A hibernation image is libblkid's `swsuspend`: a swap header
whose signature a hibernating kernel rewrote. Only that is evidence; a
filesystem that could hold a swapfile and a volume the menu cannot open are
not. A `swsuspend` counts wherever it is, a whole disk that carries a
partition table included. An image blocks hostid adoption, every writable
action and the countdown until it is resolved. The countdown also stays off
when a member is outside local NVMe/SATA storage under an adopted hostid.
The menu prints `Automatic boot is off: REASON` once per reason.

### One-time boots

From the running OS, `fork NAME --boot` creates an ordinary fork and
selects it for the next boot. Reboot is explicit. Once discovery admits
the selected BE, the menu marks it `[once]`, keeps `[default]` on the
persistent selection, and names the one-time target in the usual
interruptible boot countdown. A visible ineligible target, invalid request or conflicting local requests
stop automatic boot. An absent disk cannot advertise its marker. The
persistent default applies until the target is visible again. Display and handoff use the same bound identity. Consume the one-time
request durably before handoff; if consumption fails, stop at the menu.
A failed handoff must not silently boot the default or start a
one-time boot loop. An ordinary fork remains available after use.

The local `zboot:once` property binds pool and dataset GUIDs. Inherited and
received properties do not select anything. `default BE --once` arms an
existing BE; `default BE --clear-once` withdraws its local request.
A successful alternate BE launch spends the visible request as well.

### Temporary trials (design, not shipped)

From the menu, a temporary-fork action on an eligible BE creates a named
snapshot and fork automatically. It shows the fork as the one-time target
before the countdown. If the operator selects an existing snapshot, that
snapshot remains theirs. Trial writes to separate mounted datasets survive
cleanup. Ordinary numbered boot selection continues to boot the chosen BE
without creating a fork.

On the next distinct menu startup after the trial launch attempt, show
the pending cleanup before starting any countdown. **Drop** removes the
identified fork, then its trial-created origin snapshot if unused.
**Keep** clears the request and keeps both. **Later** preserves the request
for another boot. All choices leave the menu at its prompt. Expiry of a
timer never authorizes cleanup. A pause or failed launch on the creating
menu visit cannot trigger deletion there.

Boot selection and cleanup must bind native identities. Recheck the target,
eligibility, origin and dependencies before acting. Refuse cleanup if the
fork has become the default or joined a pair. A renamed or replaced
name must never redirect a boot or deletion. Cancellation from the running
OS or menu withdraws pending instructions and preserves datasets. A crash
after deletion starts uses resumable operation state. Acceptance requires
separate boots covering countdown and pause, return to the original default,
all three cleanup choices, a failed launch, and interruption between fork
and snapshot removal.

### Trial boots of a pair's fenced copy (design, not shipped)

The aim is to learn that a pair's fenced copy boots without running
`primary`. Today `fork` refuses a fenced copy, because a clone of its
snapshots stops every sync into it, and the menu does not list the copy. A
role switch is therefore the only way to find out whether the other disk
boots.

**Shape.** `fork COPY@SNAP DEST --boot`, where COPY is a pair's fenced copy,
makes a trial instead of refusing. SNAP defaults to the pair's newest common
snapshot. The trial is an ordinary fork in the copy's pool: the same staging,
operation record, placement (`mountpoint=/`, `canmount=noauto`) and saved
kernel arguments, armed for one launch through `zboot:once`. A local
`zboot:trial` mark binds the pair id, the copy's dataset GUID and the origin
snapshot's GUID. Nothing on the copy itself changes: it gets no property, no
hold and no snapshot. The clone takes no `readonly` from its origin, because
a clone inherits from its parent, not from its origin. *Why a clone rather
than booting the copy:* importing the copy writable to boot it would change
it after its last snapshot, so the next sync would refuse it until it was
rolled back. The copy would also have to be unfenced and fenced again. A
clone leaves the copy byte for byte as the last sync left it.

**What it pins.** OpenZFS will not destroy a snapshot that has a clone, so
the origin snapshot stays on the copy until the trial is dropped. The copy's
data is held at that snapshot, because every sync into a copy that has a
clone already refuses. This is the cost of a trial: for as long as it exists,
the working copy's changes are not backed up. Nothing on the working copy is
pinned.

**What it blocks.**
- `sync` into the copy refuses, as it does today. The message names
  `zboot drop TRIAL` instead of only "drop them first". `sync --all` gives
  the pair's failure and goes on with the other pairs.
- `primary` between two present sides refuses, as for any clone-connected
  tree today, and names the same `drop`.
- A takeover (`primary COPY` when the peer's pool is not imported, the peer
  is gone or it has been replaced) is not blocked. The takeover path already
  skips the clone check, and that must stay true and be tested. *Why:* if the
  working disk dies, the copy is the only copy of the data. A trial must never
  stand between the operator and it, and a takeover changes nothing the trial
  depends on.
- `default TRIAL` refuses; a trial boots only through a one-time request.
  *Why:* a trial as the persistent default would keep the backup frozen and
  boot a disposable root every time. `pair` with a trial as a member and
  `fork` of a trial also refuse, so that dropping it never waits on a second
  clone.

**How it is removed.** `zboot drop TRIAL` first checks again the mark, the
GUIDs it binds, the origin and that the trial has no children or clones of
its own. It then destroys the trial, and nothing on the copy. The next sync
runs normally. If the working copy has meanwhile pruned the origin snapshot,
that snapshot is then a pending deletion on the copy and is reviewed as
usual. A crash during the drop resumes through the copy pool's operation
record, as `drop` does today. A failed or cancelled fork leaves no trial
mark on anything the menu would boot: the trial is published only once it is
complete.

**What the menu shows.** It lists the trial like any boot environment,
marked `[trial of COPY, sync stopped]`, and `[once]` while armed. The
countdown starts a trial only through its one-time request, and only while
both sides of its pair are imported. After a launch has been attempted, each
menu startup prints one line until the trial is dropped: `Trial TRIAL of
COPY: COPY has had no sync since SNAP; zboot drop TRIAL ends it.` The
countdown to the persistent default still runs. *Why not stop at the prompt
as the general trial design does:* an unattended reboot after a trial would
then leave the host down, which is the failure fixed for the hibernation
check. A timeout never drops anything.

**If the working disk dies while a trial exists.**
- The persistent default was on the lost pool, so it no longer exists. A
  one-time request for the trial no longer qualifies, because its pair is no
  longer whole. The countdown is off, and the menu prints `Automatic boot is
  off: the working copy of COPY is missing; zboot primary COPY makes it the
  working copy.`
- `primary COPY` takes over with the trial still in place. The copy becomes
  a standalone working copy holding the data of its last sync, which is the
  trial's origin. The trial stays a clone of it, still marked, still not
  eligible as a persistent default, and `drop` removes it. A working copy may
  carry clones, so a later `pair` with a new disk is not blocked by it.
- Whatever the trial wrote to its own root is on the copy's disk and
  survives. Whatever it wrote to the working pool's data died with that
  disk, like any write there.

**What a trial does and does not prove.** A trial OS is a full copy of the
working OS. It imports the working pool writable, mounts its `canmount=on`
data leaves read-write and runs its timers. The data copies on the fenced
side are `canmount=noauto` and read-only, so they are not mounted. A trial
therefore proves that the copy's root, kernel and initramfs boot under this
host's identity. It does not prove that the copy's data leaves serve the
system; only a takeover or `primary` does. Its `sync --all` fails for the
boot environment pair and goes on with the data pairs.

**Encrypted copies.** A clone shares its origin's encryption root, and
OpenZFS refuses to rename such a clone under a parent with another encryption
root (`dsl_dir_rename_crypt_check`, `EACCES`). A copy made by a raw receive
is its own encryption root, so its clone cannot be published in `POOL/ROOT`.
`fork` already refuses that case when it plans, and a trial would inherit the
refusal.

**Why it is not shipped.** It is not small. It needs:
- the mark and its fork admission
- the menu's marker, eligibility and notice
- refusals in `default`, `pair` and `fork`
- the `drop` named in two existing messages
- a test that a takeover is never blocked
- acceptance cases: a QEMU pair with a trial booted once, `sync` and
  `primary` refused, a drop followed by a sync that runs, and the working
  disk removed with a trial present, where the countdown is off and the
  takeover succeeds

Open questions:
1. Should a sync go on during a trial, with the origin snapshot kept, as the
   working copy already keeps a snapshot one of its clones depends on? An
   incremental receive does not touch that snapshot, so the backup would stay
   current. It would also loosen the rule that a receiving copy has no
   clones, which `pair`, `sync` and `status` share. That is a safety-relevant
   change and needs its own review.
2. What may a trial OS write outside its own root? It writes the working
   pool's data, and it could reach the ESP through package hooks, EFI
   variables and scripts that run `zboot default`. Should the handoff tell
   the trial OS that it is a trial, so that its zboot refuses writable verbs?
3. Encrypted copies: keep the refusal, or place the trial elsewhere? A trial
   below the copy would be a child of a leaf, which pairs forbid.
4. After a takeover, should the trial mark be cleared, and by which
   operation, so that the trial becomes an ordinary fork the operator may
   keep?
5. Should the menu have its own action for this, or is the shell's
   `zboot fork COPY@SNAP DEST --boot` enough?
6. A trial always boots through a one-time request, and consuming one is
   the one place the menu itself reopens a pool writable on the automatic
   path (`boot_support/once.rs`, before the handoff). That write is guarded
   only against a hibernation image the menu can see: one in a swapfile or
   inside an encrypted or LVM volume it has not opened does not stop it.
   The countdown starting trials through their one-time request would make
   that unattended write routine rather than rare. Should an automatic
   consumption need an attended boot when a place that could hide an image
   is present, or is the risk accepted as for any direct boot?

## Menu discovery

- No `zboot:be` marker. A boot environment is any filesystem with
  `mountpoint=/` and a kernel and initrd under `/boot`, unless a zboot role
  (`zboot:pair` secondary, `zboot:staging`, `zboot:pending`, unknown zboot
  state) fences it. The countdown follows a valid local one-time request, otherwise `bootfs`, so a received copy of
  a root is listed but never booted by it.
- One pool observation per listing. Each boot environment is mounted read-only
  to read its `/boot` and unmounted again; the chosen one is mounted once more
  at the handoff and must match what was listed. *Why not keep the mounts:*
  another zboot process in the UKI (the shell, SSH) must be able to reopen or
  export a pool, and a mount held by the menu would block it.
- Every pool is imported read-only in the background, and the listing never
  waits for a slow one (USB, emulated). The countdown starts once the local
  NVMe and SATA pools are in; a default that arrives during it cancels it. A
  handoff or any change of pool access first waits for or stops the imports
  in flight, so a late import cannot race an export or an erase.
- Labels copied onto separate devices are refused before import. A pool that
  cannot be imported is listed with the reason (name taken, another host's,
  damaged), so two copies of one stick show up instead of failing silently.
- If a refresh fails, the menu keeps its last validated state, disables the
  countdown and retries. A busy writer leaves the menu and SSH usable.
- The console is append-only: no cursor control, so serial consoles, the
  simulator and transcripts see what a screen sees. The first listing waits
  until discovery is quiet for one second, at most three seconds from the
  start; a countdown that becomes due earlier lists first and keeps its own
  timing. After the first listing a pool event prints one line, and the whole
  listing returns only on request (Enter, `list`, `rescan`, a command) or when
  the numbered boot environments, their kernels or the adopted identity
  change. Background listings print their mount steps only with `-v`. *Why:*
  a full reprint per import event, three in a second on a laptop, scrolled
  the SSH host key off a console without scrollback; the live SSH lines are
  now printed again after every listing and discovery line, so they stay last.

## Remote access

The menu supports wired networking only, and SSH is off unless one-boot keys
on the ESP, `zboot.ssh_key=` or `connect` turn it on
([RECOVERY.md](RECOVERY.md#getting-in-remotely) gives the procedure).

- **One write, one ESP.** The menu deletes `zboot/authorized_keys` and syncs
  before the network starts, and only from the ESP it started from, so
  `reboot --menu` writes exactly that one ESP. *Why:* a copy on any other ESP
  would stay live for a later boot.
- **The wait.** Unless a console key or a successful login holds the menu,
  SSH stops after ten minutes and the ordinary countdown runs. *Why:* a
  machine nobody can reach must not sit in the menu until someone walks to
  it.
- **The password** (12 characters, 60 random bits) exists for someone at the
  console; SSH that started by itself never offers it.
- **One key option.** A key line is a plain public key, or a FIDO key
  (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`)
  preceded by exactly `no-touch-required`, which reaches the menu's
  `authorized_keys`; the menu's sshd sets no `PubkeyAuthOptions`, so OpenSSH
  honours it per key. Anything else refuses the request. *Why only this
  one:* a request grants root for one menu run. Other options widen what a
  key admits (`cert-authority`) or shape the session in ways the menu
  neither shows nor tests (`command=`, `from=`, `environment=`), while
  `no-touch-required` changes only how the listed key proves itself, and a
  FIDO key made without a touch requirement cannot log in without it.
- **Host key words.** The host key is made in RAM at each boot; the console
  prints its `SHA256:` fingerprint and six words, the digest's first 66 bits
  as 11-bit indexes into the published BIP-39 English list (pinned by
  SHA-256 in a test). *Why:* people misread base64 case and 0/O, 1/l/I;
  the fingerprint line keeps its 0.4.0 form for tools.
- **Trust.** Whoever can write the ESP or run the boot server can already
  replace the UKI, so a key they place adds no authority. Deleting the file is
  the one write a boot makes, to the ESP it started from; no boot writes to a
  pool.
- A DHCP lease with no router is accepted, with no default route. *Why:* an
  isolated wired segment is a normal place to repair a machine.
- SSH and its DHCP client run in their own cgroup, so stopping access ends
  every descendant, even reparented ones. Cleanup failure keeps the countdown
  off. When access ends, the menu observes ZFS again before counting down,
  because a repair may have changed the default.

## Provisioning: one flow for hosts, rescue sticks and images

zboot ships as the Debian package `zboot`: the `zboot` and `zsnap` binaries,
the two helpers and the UKI. The binary embeds two overlays, `builtin:rescue`
and the portable overlay that only `--portable` applies. [CLI.md](CLI.md#install)
gives each verb's behavior; the rules and why:

### factory

`factory` builds an ordinary root tar with `mmdebstrap --mode=unshare`, without
root or a VM, with the `zboot` package built from the installation it runs
from.

- The build machine's identity (hostid, hostname, pool cache, machine ids,
  SSH host keys and more) is removed before any initrd is made, because the
  ZFS hook copies `/etc/hostid` and the pool cache. Every installed kernel,
  never the builder's own, gets its DKMS module and a checked initrd. All
  OpenZFS packages use one version.
- Root's password is locked and nothing listens. With `openssh-server`,
  factory installs a unit that makes missing host keys at any boot. *Why not
  Debian's `sshd-keygen.service`:* it has `ConditionFirstBoot=yes`, and a
  deployed root with an empty machine-id does not count as a first boot.
- No `--rescue` preset and no mmdebstrap pass-through. *Why:* mmdebstrap's
  options can change the mode, the output format and which hooks run, so the
  finish step could not guarantee what it promises. Any other root goes to
  `deploy --tar`, which checks containment, member kinds and each kernel's
  initrd and ZFS module, and keeps owners, modes, xattrs and ACLs.

### Overlays

| Channel | Carries | Test |
|---|---|---|
| tar (`factory --packages`) | what dpkg, DKMS and initramfs produce | needs apt or an initrd rebuild |
| overlay `rootfs/` | a role (`builtin:rescue`) or a machine: console login, SSH keys and policy, network, services, host keys | a file copy expresses it |
| overlay `post-install` | what files cannot express | `deploy` only |
| `deploy` options | disk, pool, BE, ESP, swap, hostid, hostname, portable | zboot itself uses the value |

Writes never follow a symlink already in the root. `builtin:` overlays are
files only, so `boot --tar` applies them as deploy does. **`builtin:rescue`**
has **no default password**. *Why:* it would be the same published password
on every rescue, while sshd answers on whatever network the machine is
plugged into, with every disk attached. *Why no generated password printed at
boot:* `passwd` at the autologin shell already does it, and consoles are often
logged. Its DHCP client id comes from the MAC, since the machine-id is new at
every rescue boot.

### deploy

A host deploy writes `/etc/hostid` and rebuilds no initrd, because the UKI
passes the hostid at every kexec. `deploy` sets only the new pool's `bootfs`;
`deploy into` sets none.

- **Deploy keeps no record and has no resume.** The token binds the erase
  (disk, method, scope) and the selection (root tar, overlay and EFI digests,
  external ESP, geometry, hostid and hostname). After the erase, deploy plans
  again on the erased disk, which must still be bare and pass every usage
  guard, and proceeds only if the binding is unchanged. After a failure it is
  rerun with a fresh plan and confirmation.
- **One zap before partitioning.** Deploy runs `sgdisk --zap-all` on the erased
  disk. *Why:* after an NVMe sanitize, LBA 0 holds whatever the controller
  returns, and a stray MBR boot signature (0x55AA) there is no partition table
  to the probe but makes sgdisk refuse to write a GPT.
- **Order.** Extract the tar and snapshot `BE@factory`; apply the identity and
  overlays; check the boot files, snapshot `BE@deployed` and set `bootfs`
  last. A hook runs in a chroot in its own PID namespace, with service starts
  refused and its output in a 0600 log. A failed overlay or hook rolls the
  unpublished BE back to `@factory`; hooks are never replayed.
- `--image` creates its file exclusively and holds it throughout; on failure
  it removes the file only after proving its loop device detached.
- **The loader in the UKI.** The UKI ships no `zboot.efi`, so there
  `deploy DISK --empty` without `--efi` installs the loader the menu was
  booted from: the file systemd-stub recorded (`LoaderImageIdentifier`, set
  only by this boot) on the ESP it recorded (`LoaderDevicePartUUID`). It is
  checked as `--efi` is and copied into RAM under its SHA-256 before
  anything is planned; the token binds that copy as it binds any `--efi`.
  A boot that recorded no file or ESP (a network boot) is refused, naming
  `--efi FILE`; so is a boot manager's own file, which it records in place
  of the UKI's. *Why reuse it:* whoever could write that ESP already chose
  what runs here (as for [remote access](#remote-access)), and it is the
  loader that just started this machine. *Why a RAM copy:* the preview and
  the confirmation are separate runs, and DISK may hold that ESP; the
  content-named copy is the same file for both exactly when the bytes are.

### deploy --portable

`deploy --portable` makes a system that boots on different machines without
writing to its pool; changes live in RAM until the next boot.

- *The constraint.* A pool opened for writing records the host that opened it
  and stays marked in use (a root pool is never exported at shutdown), so a
  stick booted the plain way on one machine would need a forced import on the
  next. A portable pool is therefore never opened for writing.
- *What it does.* It creates the pool under no hostid, writes no
  `/etc/hostid`, swap or `bootfs`, applies the portable overlay and exports
  the pool, which zboot afterwards imports only read-only (a host that
  scan-imports pools at boot does not, and records its hostid:
  [CLI](CLI.md#deploy)). The one write a boot
  makes to a stick is the EFI stub's `loader/random-seed` on its ESP;
  RESCUE-STICK checks the pool partition byte for byte.
- *Why no hostid, and how.* The menu keeps another host's pools closed, so a
  stick that recorded the machine it was made on would be hidden everywhere
  else. OpenZFS takes a pool's hostid from the `spl_hostid` parameter, else
  `/etc/hostid`, and omits a zero one, so zboot creates, imports and exports
  the pool in a private mount namespace with `/etc/hostid` covered and
  `spl_hostid` set to 0 for that time.
- *The portable overlay* imports the root pool read-only and puts a tmpfs
  (half of RAM) over it in the initramfs; its hook regenerates the initrds.
  *Why an overlay and not the tar:* the initrd imports the pool and mounts the
  root, so the settings must be inside it, and the overlay hook already runs
  where an initrd is regenerated. Any root tar can then become a stick. If the
  layer cannot be set up, the boot stops in the initramfs shell.

### esp

zboot writes exactly two paths on an ESP, `EFI/zboot/zboot.efi` and the
firmware fallback `EFI/BOOT/BOOTX64.EFI`, and owns a file there only when it
is a UKI whose `.osrel` has `ID=zboot` ([CLI](CLI.md#esp)).

- **Refresh (`esp`)** takes the ESPs on disks that also hold an imported
  pool, which covers a pair's second disk and leaves a rescue stick alone, so
  the fallback medium is never updated in the same step. It also takes the
  ESP this boot came from when the root is on a writable pool and that ESP is
  on a fixed NVMe or SATA disk. *Why:* a host whose firmware starts the menu
  from another internal disk would otherwise keep booting the old menu, while
  a stick booted after a bad update is the fallback.
- **Fixed names.** zboot's own UKIs under other names directly in
  `EFI/zboot/` (earlier builds refreshed them in place, and older installs
  wrote `zboot-recovery.efi`) are stale and only reported. *Why not refresh or
  remove them:* refreshing every name took directory scanning, case matching
  and a bounded write set for little use, and removing one could take away
  the file firmware boots.
- One plan covers all the ESPs and binds every partition, path and finding.
  Each ESP is checked against the plan again as it is written, and each file
  is replaced atomically. `esp` keeps no record and is rerun.

### Building the UKI

`dist/dist.sh OUT` builds the UKI, the package and the matching source archive
([BUILD.md](BUILD.md)). The same binary goes into the initramfs and the
package, so `builtin:rescue` is byte-identical in both. The package refuses to
install while any zboot operation is pending, because a new zboot neither
resumes nor abandons an earlier one's record.

## Wiping a disk

`wipe` erases a whole disk; `deploy DISK` and `restore` use it. The plan states
which method will run, why, and which devices it covers, and the token binds
the method. Both methods and the signature probe stay. *Why:* NVMe alone does
not guarantee a usable sanitize, and metadata clearing also serves virtual
disks.

**NVMe sanitize** is the default where it is safe. A sanitize erases a whole
NVM subsystem, so it is chosen only when that subsystem is the disk: the
kernel shows one PCIe controller of it, the controller reports no
multi-controller capability (CMIC 0), its active namespace list is the disk's
namespace alone, the namespace is not shareable (NMIC 0), and the subsystem can
hold no other namespace (without namespace management the controller supports
one namespace; with it, the allocated list is the disk's namespace alone). The
controller's sanitize capabilities pick crypto erase, else block erase.

**Metadata clearing** is used for every other disk, and the plan names the
reason: not NVMe, a fabric transport, possibly other controllers or
namespaces, or no sanitize or overwrite-only sanitize. Each saved partition,
then the disk, gets `zpool labelclear` where a ZFS label is present and
`wipefs --all`; the disk then gets `sgdisk --zap-all`. The data between those
structures stays, and the plan says so. Metadata clearing is chosen only
during review: a failed discovery query, a rejected sanitize command, a
sanitize failure or an uncertain outcome refuses and never falls back.

- **Binding the controller.** The sanitize goes to the controller's character
  device only when its device number is the one sysfs shows and it reports the
  serial that sysfs and the disk show and the subsystem NQN sysfs shows. The
  serial alone binds where the kernel shows no NQN or made its own (the
  `IGNORE_DEV_SUBNQN` quirk, as on ADATA SX8200-class controllers). Device
  number and serial are checked again right before the submission.
- **The sanitize log decides.** A sanitize already running (one resumes after
  power loss) is waited out first; failure mode and an unknown status refuse.
  Completion counts only when the log records this action and the operation
  was seen running or the log changed after the submission. An unchanged
  success is an earlier one and refuses, except for a crypto erase whose log
  stays unchanged for five polls and shows a successful crypto erase with
  Global Data Erased set: the report then says no new sanitize was observed
  and the controller reports no user data written since. zboot polls every
  2 s for up to 12 h, and reports what the controller reported, not that the
  data is erased. A sanitize cannot be aborted; the plan says so.
- **Verification** reads signatures and metadata, not every byte: no
  partitions, no signature found by `zboot-probe-signatures`, no ZFS label in
  the disk or any saved partition, no GPT header and an unchanged identity.
  The probe does not prove secure erasure. A system without it refuses every
  erase plan. Every ZFS label and GPT header the wipe reads, to decide
  whether `zpool labelclear` is needed and to verify a clear or a sanitize,
  is read from the medium, in whole sectors with direct reads. *Why:* the disk and
  each partition have separate page caches, and the disk's keeps a page as
  it was read for as long as anything holds the disk or a partition open,
  so it can still show a label that was cleared through its partition.

QEMU has no NVMe Sanitize command, so the sanitize path is tested natively
against a fake `nvme` and on real controllers
([TESTING](TESTING.md#real-hardware)).

## Booting a root tar in RAM

`zboot boot --tar FILE|-` boots a full system in RAM from the UKI, which works
on a network-booted machine without a rescue stick. Any root tar works
unchanged, because zboot's own bootstrap replaces the tar's initrd: it unpacks
the tar and the overlays' files into a tmpfs and switches to the tar's init.

- An overlay's `post-install` has no step to run in, so zboot refuses it
  rather than silently skipping it.
- zboot passes only the UKI's consoles and the adopted hostid, no keys,
  passwords or network settings. *Why:* anything else ties zboot to how each
  root configures SSH and networking. The uploader is already root in the UKI,
  so booting the upload adds no authority.
- A `zfs send` stream cannot boot in RAM: the next kernel cannot see a pool
  made in the previous kernel's memory. The RAM check counts the larger of
  the booted system (the compressed tar plus the unpacked root) and the
  staging peak (three copies of the tar: the staged initramfs and what
  `kexec` holds while loading it; an upload is freed before the load).

## Network boot

A boot server serves only `zboot.efi`, one self-contained file, by UEFI HTTP
boot or a loader such as iPXE; it then boots as from a stick. Firmware HTTP
boot passes no arguments, so remote access is `connect`. A loader's arguments
replace the embedded line when Secure Boot is off, so they repeat
`zboot.recovery=1` and the consoles and may add `zboot.ssh_key=`, which has
unit tests only.

## Guided restore

Restore rebuilds disk A from a BE on surviving disk B while keeping selected
datasets of A. It saves the kept data on B, verifies it, erases A, then copies
the BE and the kept data back. Data moves one dataset at a time, parents
first, as raw streams without properties, `-R` or `-F`, so encrypted data
moves without keys. A saved *manifest* records the properties and key
information to check each copy against.

[RECOVERY.md](RECOVERY.md#restore-a-disk) lists the steps for the operator.
Staging stays on B until the operator drops it. Decryption is never
exercised, so a raw-send bug visible only in decrypted data's MAC would go
undetected.

The source is an explicit recursive `BE@SNAP` or the running BE, snapshotted
now; nothing chooses a snapshot for a bare BE, so the snapshot the disk's
serial is typed for is the one the operator named. A returns with the source
BE's own `/etc/hostid`, and every import of A runs under it.

State is one `zboot:operation` record on B. Staging is `B/zboot-restore-<id>`,
fenced and marked `zboot:staging=<id>`, with snapshots `@zboot-restore-<id>`
and holds `zboot:restore:<id>`. Keys are checked with `zfs load-key -n`,
which loads nothing, while nothing of A is mounted, so a key only A holds
fails. The token binds the disk, the source, the kept roots, everything of A
that is lost and every pair record restore ends.

- **The receipt** on B holds every source and kept dataset's placement,
  copied properties, encryption and pair role. Once A is erased it is the only
  record of these values: staged copies carry no property, and staging never
  gets one, such as `zsnap:policy`, that a timer could act on. It is captured
  from A once the kept trees are snapshotted and written once, as
  `zboot:attachment:<id>:receipt:` chunks on staging; the record advance that
  names its digest commits it, before any data moves. From then on every step
  reads it and refuses if it does not read exactly; it is never captured
  again. Completion removes it after the last step that reads it.
- **Destruction rule.** Restore destroys a dataset only when it lies in a
  scope this operation made and records (its staging, or the pool it deployed
  on A) and its content shows nothing was added since. Neither condition alone
  authorizes anything.
- **The erase gate.** Before the erase, the kept trees, staging, its key
  wrapping, every key file, the pair records to end, the key relink helper and
  A's identity and layout are all checked again; a resume with only the erase
  ahead repeats this. A kept tree whose key changed after staging stops the
  restore, because the new key may live only on A.
- **Keys.** On A, restore relinks each dataset to its copied encryption root
  through `zboot-change-key`. *Why a helper:* zboot is static, and glibc's
  static `dlopen` needs the build's own glibc at run time, so zboot never loads
  libzfs_core itself.
- **Pairs.** The restored BE is unpaired. A pair whose other side is on the
  erased pool ends one-sided, as `unpair` does for a gone peer; a kept paired
  dataset returns unpaired in its role with its anchor tag, so `pair` joins
  the two again without a full copy. A record whose peer's pool is not
  imported at plan time cannot be matched to the target disk and stays; the
  plan names the `unpair` that ends it.
- **Abandon** destroys nothing. From the erase until A is verified, staging
  may be the only good copy, so its holds and marker stay, with the original
  placement kept as `org.zfs-tools:restore-placement:<id>:` metadata on it:
  the receipt's chunks, then a manifest naming their digest. The receipt
  itself is removed only after that copy reads back. An abandon at the erase
  step, whose outcome no record tells, ends a pair whose other side was on A
  only when A's old pool is gone. An old pool that is still imported keeps
  the pair record, and the disk is not asked. Otherwise abandon reads that
  pool's saved label ranges from the medium, as the wipe's verification
  does: a label keeps the record; a range that cannot be read, or holds
  neither a label nor zeros, refuses the abandon before any effect. *Why not
  the page cache:* ZFS writes labels past it, so a range read through the
  disk before a pool was created there still reads clear while anything
  holds the disk or one of its partitions open, the imported pool included.
- **The loader.** Restore installs the `zboot.efi` that SOURCE ships, read
  from the held snapshot and bound into the token. *Why no `restore --efi
  FILE`:* the held snapshot still has the loader for a resume after a reboot,
  and a named file would need its own copy on B and its own check. Whoever can
  write SOURCE already controls the restored system.

### Stock receive properties

The receive rules depend on this stock OpenZFS behavior, checked natively on
Debian's OpenZFS 2.4.4 by STOCK-RECEIVE-PROBE and, for restore's own streams,
RESTORE-PROPERTIES-NATIVE.

- Without `-R` or `-p` the receive gets no received property list, and without
  `-o` or `-x` no local one, so it changes no property of an existing dataset
  and never clears its local values. A stream that carries properties into a
  dataset made by `zfs create` clears every local value at its first receive.
- `receive -o` stores a local value before data arrives: `-o copies=2`
  doubles the received blocks. Received blocks follow the receiving dataset's
  own write-time settings.
- A new dataset inside the staging container inherits `readonly`,
  `mountpoint` and `volmode`, but not `canmount`; inherited values end when it
  is renamed out, local ones stay.
- A raw receive into a new dataset makes it its own encryption root with a
  local `keylocation=prompt`. Into an existing dataset it replaces the wrapped
  key, `keyformat`, salt and iterations with the sender's and checks only the
  master key, so after a key change on the sender a dataset that inherits its
  key accepts the stream and then fails to mount: zboot's wrapping proof is
  the only guard.
- A non-recursive receive fails with "destination already exists" when a
  common snapshot has another name on the copy.
- A volume with `volmode=none` has no device, also across an import.
- A `-R -b` stream from a staged encryption root has no keylocation and
  cannot be received, so restore never uses `-b`.

## Consumers and compatibility

- **Rust applications** use the supported checkpoint API and keep their own
  lifecycle policy, guards and recovery paths.
- **Snapshot timers and backup jobs** use zsnap's policy and supervised reader
  contracts.
- **Loader paths and the kernel command line** keep zboot's ESP paths and the
  handoff tokens (`boot=zfs`, `root=ZFS=`, `spl.spl_hostid=`).

All active writers touching the same target must be tested together, stay
compatible when changing shared state, and leave interrupted work recoverable
by its owning application; matching version numbers alone do not establish
that. An upgrade stops incompatible loaded writers first and needs a host with
no open operation; no persistent writer epoch enforces this across builds.

## Known limitations and follow-up

- **Space limits across `primary`.** `status` and the `primary` plan list the
  space limits a copy does not hold, but a lossless `primary` prints its plan
  only with `--dry-run`. After the switch the next sync, an unattended
  `sync --all` included, removes from the old side a limit the new working
  copy does not set. Read `status` before that sync.
- **A volume's `volmode`.** A `volmode=none` set by hand is not saved across
  `primary`, because at rest it cannot be told from the fence's own; the new
  working copy inherits `volmode`. A switch abandoned after its records were
  reversed, then finished with `primary TARGET`, gives the target its own
  saved value, not the old working copy's.
- **Frozen source.** A transfer freezes its source's snapshots, placement
  (`volmode` included) and copied properties. Changing one before the
  transfer ends makes its resume refuse, and once the data is verified an
  abandon refuses too. The refusal names what changed; set it back and
  resume.
- **No verb for the rest** ([CLI](CLI.md)): keeping the working copy's side
  of a diverged pair (destroy the copy's newer snapshot by hand); a notice
  that a working copy's key change now applies to an own-root copy; removing
  a fork's staging container that holds something zboot did not make
  (`drop` it); and zboot UKIs elsewhere on an ESP, which are neither
  refreshed nor reported.
- **User property values in tab-separated output.** OpenZFS validates user
  property names, not values, and `zfs get -H` cannot delimit a value that
  holds a tab and a newline. A user property's value with tabs alone is read
  whole: no other column can hold one, so the library takes everything
  between a row's second tab and its last, and the source after it must be
  one of OpenZFS's forms. A native property's value with a tab is still
  refused as an extra column, so a `mountpoint` holding one (OpenZFS checks
  only its leading `/` and component lengths) stops every writer's
  admission. The library's inventory keeps user properties
  out of its identity listing, so they cannot forge a member, an identity or
  an absence; with properties requested, such a value can forge a row for a
  property its dataset lacks (a copy of one it has is refused as a
  duplicate). The admission checks that read `zfs get all` share this limit:
  their writers are assumed to be root or delegated `userprop` holders the
  host trusts. JSON output (`-j`) would remove it, but it needs OpenZFS 2.3,
  and the package depends on an unversioned `zfsutils-linux` (Debian 12
  ships 2.1) and is qualified only on 2.4.4.
- **Caller-owned effects.** Between the last observation and the exec the
  argv names its operands by name: a writer outside the lock (a raw `zfs`
  command) that destroys a target and creates another at its name in that
  window gets the effect applied to the replacement; cooperating writers
  cannot, because they wait for the lock. The thread-local custody zboot's
  own engine uses still runs a writer without the lock on a thread that holds
  none.
- **Observation deadlines.** Signal safety rests on a stable SIGCHLD
  disposition and exclusive reaping of the library's children, which it
  checks only at the start of each query and dispatch. A disposition changed
  to ignored, or a competing reaper (`waitpid(-1)`, a reaping SIGCHLD
  handler), during the run can release the leader's PID between the
  `WNOWAIT` check and the kill, so the kill could reach a reused PID's group.
  An unreaped leader is reaped only by a later bounded query: a caller that
  makes none keeps the zombie until it exits. No test holds a query or an
  effect child in uninterruptible sleep; an unreaped child is simulated only.
- **Abandon at the erase step.** Unless A's old pool is imported, whether
  it is gone is read from the label ranges it had at the plan
  ([Guided restore](#guided-restore)). A pool moved off them since (`zpool
  replace`, or attach and detach) keeps a label there, and its pair; if that
  partition is then cleared by hand and the pool exported, the ranges read
  as erased and abandon ends the pair of a pool that still exists. The
  ranges are the partitions `lsblk` types `zfs_member` at the plan; with
  none the plan refuses. *Why not leave every such pair to `zboot
  unpair`:* after a real wipe that would leave a dead pair record behind
  each interrupted restore, and the failure needs two deliberate manual
  steps during one.
- **Test coverage.** Results qualify only the exact source, runtime and
  application combination tested ([TESTING](TESTING.md#qualification)).
  Engine tests alone, with no acceptance case, cover `primary` and an
  incremental sync on a volume, a `canmount=off` leaf in a pair, a power cut
  in the middle of a sync, and a restore whose boot environment is encrypted
  or holds a volume. No case pairs a mounted receiver or resumes an
  interrupted pair. Not yet run on hardware: `chroot`'s resolver copy,
  `deploy` without root, and RECOVERY's shell recipes for an older OpenZFS
  and for an unread property. The direct label reads have run on 512-byte
  sectors only (4096 is unit-tested), and never on a range that fails to
  read. A sanitize is verified at the disk's own label and GPT positions,
  not at its former partitions'.

### Open questions and follow-ups

- Show a lossless `primary` the space limits it leaves behind without
  `--dry-run`. Let `sync` offer a copy-only snapshot newer than the anchor
  for review, as it does older ones.
- Implement and verify the temporary trial described
  in the menu design above.
- zsnap's scheduled snapshots of a working copy still need the peer's pool
  imported. Whether they should follow the rule for `snapshot` and `fork`
  ([Pairs](#pairs)) is open.
- Should a working copy boot unattended when its peer is gone? Today the
  Menu refuses it while the peer's pool cannot be read, until a typed
  `primary` or `unpair`, as the survivor rule above says
  ([RECOVERY](RECOVERY.md#a-pairs-other-disk-away)), so a dead second disk
  stops every unattended reboot. The refusal guards against split brain;
  the choice is the operator's.
- A published fork that gained a child or was promoted refuses resume and
  abandon alike (`clone_at`). Abandon writes its staging marks right after
  that check, before its other refusals, and checks no `bootfs` first.
- In catch-up and takeover, `primary` records no activation approval when
  it starts: step 6 recomputes it from native state and does not compare it
  with the plan's. The text preview does not print `volmode`.
- No acceptance case clears a space limit (`quota=none`, `refquota=none`);
  STOCK-SYNC-NATIVE only sets one.
- Not designed yet: non-Debian roots (kernel naming, `root=zfs:`, one QEMU case on a
  dracut root); reading boot environments without importing (`zdb -e`); signed
  UKIs under Secure Boot, where a key file on the ESP would need the same
  protection.
