# Recovery

Use this guide to reach a failed system's boot menu, boot another boot
environment or a rescue system, restore a disk from its pair, or install
afresh. [CLI.md](CLI.md) lists every command and option.

The examples call the disk to rebuild **A**, the surviving disk that holds
the source boot environment **B**, and a rescue stick **C**. Every name,
device path, operation id and token you use must come from the machine in
front of you. Never type a copied device path or a sample token as consent.

## The menu

The boot menu runs from zboot's unified kernel image (UKI). It starts the
same way from the host's ESP (`EFI/zboot/zboot.efi`, or the firmware's
fallback `EFI/BOOT/BOOTX64.EFI`), from a rescue stick or from a boot server.
It imports every pool it can read-only, without force and without mounting
anything, then lists the boot environments it found, numbered, with their
kernels; interrupted operations; and pools it could not import, with the
reason (another host's, a name already taken, damaged).

Below the listing one line says where this UKI was loaded from, as
systemd-stub recorded it in `LoaderDevicePartUUID`: `Loaded from ESP
/dev/nvme1n1p9 (PARTUUID …) on MODEL, serial SERIAL.`, or `Loaded from the
USB stick MODEL, serial SERIAL: ESP …` when that disk is on USB. When the
stub recorded no partition the line says only that (`The EFI stub recorded
no loader partition for this boot`); a network boot and media without a
partition table both look like this. Without UEFI variables it says the
loader is unknown. The partition is looked up again at every listing, so a
recorded partition no attached disk carries yet, or a second disk carrying
the same PARTUUID that appears later, shows at the next listing.

The console only appends lines, so a serial console or a screen without
scrollback reads the same. The menu waits to list until pool discovery has
been quiet for a second, at most three seconds after it starts, then lists
once. After that a pool that arrives prints one line, `found pool NAME on
DEVICE` (or the reason it was refused); the whole listing comes back when you
press Enter or type `list`, after a command, or when what you can select
changes. While SSH runs, its lines (address, host key words and fingerprint)
are printed again after each of these, so they stay at the bottom.

It prints `ZBOOT_MENU_READY`, and the prompt is `zboot> `. With exactly one
boot default on the host it counts down five seconds and boots it; a key
cancels the countdown for good. With no default or more than one it waits.
When something makes automatic boot unsafe it prints
`Automatic boot is off: REASON` and waits: a `canmount=on` dataset inside a
boot environment, a hibernation image, devices it cannot read, or an adopted
host's active pool that is not entirely on local NVMe or SATA disks (so a
host whose pool is on USB, SAS or virtio never counts down).

A hibernation image here means any device whose swap signature a
hibernating kernel rewrote (`blkid` shows `swsuspend`), a whole disk that
carries a partition table included. Nothing else counts: not a filesystem
that could hold a swapfile, and not an encrypted or LVM volume the menu
cannot open.
An image in a swapfile or inside an encrypted volume is therefore invisible
to the menu, and the countdown runs as a direct boot would. A visible image
makes every writable command refuse. If the host's pools record no hostid,
its boot environments are listed, and booting one by number lets its
initramfs resume the image. Otherwise the image also stops the menu from
adopting the host's hostid (`menu hostid: a hibernation image is present on
DEVICE …`), so the host's active pools stay closed and are not listed; from
the shell, discard the image with `mkswap DEVICE` (the hibernated session is
lost), then `rescan`.

A `canmount=on` dataset inside one boot
environment also makes the menu refuse every other boot environment: boot
the one that owns it and run the `zfs set canmount=noauto` command the
refusal prints.

`N` boots boot environment N, `N.M` its M-th kernel; `boot N -v` prints each
stage of the handoff. The menu takes the same verbs as the command line, plus
its own commands ([CLI.md](CLI.md#in-the-menu)). Every zboot command in the
UKI plans on the read-only pools and reopens the pools it needs writable only
after your answer; a pool it exported stays exported until `rescan`, and
`wipe` and `deploy DISK` export the pools on their disk after the answer.
The UKI has no hostid of its own: it adopts the one host
whose active pool labels agree and imports that host's pools and pools that
record no host; another host's pools stay closed and are listed. The menu runs
on the screen. Firmware must allow an unsigned loader.

`shell` opens a root shell; `exit` returns to the menu. The shell and zboot
run from RAM: do not mount disk-backed filesystems over `/usr`, `/bin`,
`/sbin`, `/lib`, `/lib64` or `/etc`. zboot does not manage pool changes you
make by hand in this shell. To inspect the disks and pools before changing
anything:

```sh
lsblk -b -o NAME,PATH,SIZE,MODEL,SERIAL,TYPE,FSTYPE,MOUNTPOINTS
zboot status --devices --snapshots
zpool list -H -o name,guid,health
```

Identify A and B by pool GUID and physical disk before any restore or wipe.

A completed `primary` can leave an activated filesystem mounted in the UKI.
If zboot reports that this blocked pool cleanup, the role change already
took effect. Use `shell` and check `zpool list -o name,guid,readonly` against
the pool name and GUID in the error. Inspect `zfs mount`. Once every mount
on that pool is identified and unused, unmount each dataset with
`zfs unmount DATASET`. Run the export and read-only import shown in the
error, then check that the same GUID has `readonly=on` before returning to
the menu with `exit`.

## Getting in remotely

The menu accepts SSH connections over wired Ethernet only, as `root`. It
uses the one wired interface that has a link. With two or more linked it
refuses to choose, and with none after ten seconds it gives up; either way
no SSH starts and the reason shows only on the console. On a host with
several cabled interfaces, leave one connected. It then waits for a DHCP
lease: up to a minute when it starts SSH for one-boot keys (also when
`connect` retries that start), nine seconds for a password `connect`, and
it refuses a lease it cannot use.

SSH for one-boot keys starts before the menu looks for pools. Until it has
a lease or gives up, which with a link but no DHCP answer is up to about 71
seconds (the minute and udhcpc's margin), the console reads no keys and no
pool is imported; one line says `Menu SSH: waiting up to 60 seconds for a
wired DHCP lease`. A `connect` that retries with the keys holds the console
as long.

When SSH for one-boot keys does not start (no link, no lease), the console
says why and that `connect` retries it. The keys stay in RAM for the rest
of that menu run, so after fixing the cause (reseating a plug, say),
`connect` starts key-only SSH again for the same keys, with a new host key
as every start makes. `connect --new` gives password access instead; from
then on, as after a key-only session has run, `connect` says that key-only
access is spent and gives a password. The keys are spent when key-only SSH
starts, not when someone logs in: if it starts and then stops before the
controller logs in (its lease ends, say), `connect` gives only a password.

| Situation | What to do |
|---|---|
| The host still runs | `zboot reboot --menu --key FILE` writes the keys in FILE to `zboot/authorized_keys` on the ESP the next boot loads and reboots ([CLI](CLI.md#menu-and-remote-access) says which ESP, and when to add `--esp PART`). The menu then waits ten minutes instead of counting down, and starts wired DHCP and SSH for those keys only, never a password. It deletes the file before anything starts, so this happens once (`connect` can retry a failed start in the same menu run, above); if the file cannot be deleted, SSH does not start. |
| A stick | Write OpenSSH public keys (no key options but `no-touch-required`, below) to `zboot/authorized_keys` on the stick's ESP. The next boot from it behaves as above. |
| Network boot | Have the loader (iPXE, say) pass `zboot.ssh_key=TYPE:BASE64` (repeatable). Its arguments replace the UKI's embedded command line, so repeat that line too: `zboot.recovery=1` and the consoles ([BUILD](BUILD.md)). Firmware HTTP boot passes no arguments, and under Secure Boot the stub ignores them; use `connect` then. |
| Someone at the console | With SSH inactive they type `connect`, which prints the address, the host key fingerprint and a one-time password. Check the fingerprint before you accept the key. The password is valid until its first login or the end of that session. |

Enter, `list`, or another `connect` redisplays public connection details.
The password appears only when issued. If it was missed, `connect --new`
disconnects any clients and starts a new password window. Check the fresh
host fingerprint before connecting.

Whichever way SSH starts, the console shows

```
Menu SSH enabled on ADDRESS (IFACE). Host key fingerprint: SHA256:...
Host key words: 1 WORD 2 WORD 3 WORD 4 WORD 5 WORD 6 WORD
```

The host key is made in RAM each time SSH starts. The six words are the first 66
bits of its SHA-256 fingerprint, 11 bits per word, from the BIP-39 English
list: word N is bits 11(N-1) to 11N of the digest. They are easier to read
out and type than base64. A tool can still read the `SHA256:` line. Fleet's
deploy controller shows words 1-5 of the key it scanned and asks you to type
word 6: compare all five with this screen, since only the typed word is
checked by machine (11 bits; all six would be 66).

A key pressed at the console cancels automatic boot for the rest of that menu
run, and a successful SSH login pauses it until its session ends. Otherwise,
after ten minutes, or when that session ends with nobody at the console, the
menu stops SSH and counts down under its usual conditions. A session ends
before half the DHCP lease has passed, at most six hours. Over SSH, run zboot
verbs directly (`zboot status`, `zboot restore ...`); they follow the same
rules as menu lines. The menu allows one session per connection and stops
SSH for good once the last one closes, so `ssh HOST COMMAND` runs exactly one
command: keep an interactive shell open for the whole visit.

The menu takes plain public keys, with one option: a FIDO key created with
`no-touch-required` (`ssh-keygen -t ed25519-sk -O no-touch-required`) may
carry it, as `no-touch-required sk-ssh-ed25519@openssh.com AAAA...`, and
logs in without a touch. The option applies only to
`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` keys;
any other option, or this one on another key, refuses the whole request and
SSH does not start. The console lists such a key's fingerprint followed by
`(no-touch-required)`. `zboot.ssh_key=` takes plain keys only.

## Rescue sticks

To make a rescue stick, build a root tar with the tools you need, then
install it with `--portable` and the rescue overlay:

```sh
zboot factory rescue.tar --packages openssh-server,systemd-resolved,ca-certificates,curl,rsync,less,vim-tiny,pciutils,usbutils,smartmontools,cryptsetup,jq
zboot deploy /dev/disk/by-id/usb-C --tar rescue.tar --portable --overlay builtin:rescue --overlay ./access
```

`./access/rootfs/root/.ssh/authorized_keys` lets your key in; leave
`--overlay ./access` out for console-only access. `deploy` asks for C's
serial. With `--image stick.img` in place of the disk it writes an image to
copy with `dd`; sticks copied from one image share a pool identity, so plug
in one at a time.

Firmware starts the zboot UKI from C's ESP. Choose `stick/ROOT/default`
from the menu to start the rescue system. The menu never boots it
on a countdown; it may count down to the host's own default, so press a key.
The rescue system provides:

- root logged in automatically on the console and serial consoles; root has
  no password;
- DHCP on every ethernet link, and its IPv4 address on the console banner;
- SSH for a key an overlay brought, or with a password once someone at the
  console has set one with `passwd`;
- a read-only pool: writes go to RAM and are gone at the next boot, and so
  are SSH host keys unless an overlay supplies them;
- no other pool imported. It is handed the adopted hostid, so importing the
  host's pools needs no force.

Boot C once and reach the menu before you rely on it to erase anything.
`zboot esp` on the host leaves a stick alone, since the stick's pool is not
imported there; to give C a newer UKI, name its ESP with `zboot esp PART`,
or make the stick again.

## A rescue in RAM

On a machine with no stick (network-booted, or reached over SSH), the UKI
boots the same rescue tar in RAM and writes nothing to a disk:

```sh
zboot boot --tar FILE --overlay builtin:rescue --overlay ./access
```

FILE is the tar on a plugged-in medium or copied into the UKI's RAM; `-`
reads it from standard input. zboot passes no keys, passwords or network
settings; access is what the tar and overlays set up. Overlays are files
only, and RAM must hold the tar and its unpacked root;
[CLI.md](CLI.md#menu-and-remote-access) lists what `boot --tar` refuses.

## Boot the other side of a pair

When A has failed and B holds the fenced copy of its boot environment, make
B's copy the working one and the boot default, then boot it:

```text
zboot> primary bpool/ROOT/default
zboot> default bpool/ROOT/default
zboot> boot bpool/ROOT/default
```

With A's pool gone, `primary` asks you to type `bpool/ROOT/default`: you are
stating that the peer is offline. It removes B's pair record, keeps its holds
and activates it. With A reachable and B level with it or behind, `primary`
fences A, transfers its last changes and swaps the roles, losing nothing.
Rebuild A later with `restore`, or with `deploy --empty`, `zpool import` and
`sync` as in [CLI.md](CLI.md#everyday-use).

## A pair's other disk away

While the fenced copy's pool is not imported, because its disk is detached or
the pool is exported, the working copy keeps running. `zboot snapshot` still
takes it. It says on stderr that the peer's pool is not imported, so the pair
was not checked; the snapshot is of this side only. `snapshot` refuses while
the working copy's pool records an unfinished operation, or while the working
copy keeps the saved placement of a `primary` under way. `zboot status` names
the operation. A `fork` interrupted while the peer was away is resumed or
abandoned as it is. A `fork NAME` started with the peer present and cut
before its capture was recorded cannot resume while the peer is away;
abandon it, or import the peer's pool first. Any other operation needs the peer's pool
imported first ([Interrupted operations](#interrupted-operations)).

`zboot fork ROOT@SNAP NAME` makes a boot environment of such a snapshot,
under the same conditions and with the same kind of line. The fork is not
paired, so the Menu boots it without the peer; `--boot` selects it for the
next boot. `zboot fork NAME` on the running working copy takes the
snapshot first and then forks it; interrupted or refused between the two,
it leaves only that snapshot, and says how to fork it. In the zboot UKI no
root is running, so there take the snapshot, then fork it, with full dataset
names. If a Change goes wrong while the copy's disk is away, this is the way
back:

```sh
zboot snapshot rpool/ROOT/default@before   # before the Change, as Fleet does
zboot fork rpool/ROOT/default@before rpool/ROOT/before --boot
# reboot; once rpool/ROOT/before is running, stay on it:
zboot default rpool/ROOT/before
```

Without `default`, the boot after that returns to the pool's default, the
root the Change broke. While the peer's pool is still away the Menu refuses
that root and waits at its prompt; once the peer is back, it boots it.

You are then running an unpaired root. The pair still joins the old root and
its copy, and `zboot sync` keeps sending the old root: nothing written in the
fork reaches the copy until the pair is rebuilt around it (unpair,
`zfs promote` the fork, drop the old root, pair again;
[Pairs](CLI.md#pairs)).

Everything else that needs the pair refuses until the peer's pool is back:

- `sync`;
- `default`, `cmdline` and `chroot` on that working copy;
- zsnap's scheduled snapshots and pruning of that root: each run reports the
  root as failed and exits non-zero, so a timer's service unit fails each
  time, and nothing else alerts;
- the Menu, which will not boot that working copy at the next boot without
  its peer.

The way on is to import the peer's pool with `zpool import POOL`. Then
`zboot sync` sends every snapshot taken meanwhile if the pair still stands,
and refuses if the peer was taken over elsewhere. With the disk gone for
good, end the pair with a typed `zboot unpair DATASET`; the working copy then
stands on its own. A fork made meanwhile is an ordinary fork of the working
copy. `sync` runs with it in place, but `primary` refuses, naming it, until
it is dropped with `zboot drop NAME`, or until the pair is ended before the
fork is promoted.

## Restore a disk

`restore` rebuilds A from a boot environment on B and keeps the datasets of A
you select. The boot environment is copied from a snapshot on B; the kept
datasets are staged on B first and return to their own names on A.
Everything else on A, its ESP included, is erased. The rules are in
[DESIGN.md](DESIGN.md#guided-restore).

`status --devices --snapshots` lists the boot environments on B with their
snapshots, and the disks with model, serial and size. Device names change
between boots: identify A by model, serial and size. Then, in the menu, the
shell or over SSH:

```sh
zboot restore bpool/ROOT/be1@SNAP /dev/disk/by-id/nvme-A --keep rpool/home
```

Leave out the disk (`zboot restore bpool/ROOT/be1@SNAP --keep rpool/home`)
to choose A from a numbered list of the disks, which shows what each holds
and why restore cannot take one ([CLI](CLI.md#choosing-the-disk)); the plan
and the typed serial follow as before.

Each `--keep` names a dataset of A to keep, with its descendants; without one
nothing is kept. The new pool keeps A's pool name, else `rpool`; `--pool NAME`
sets it.

The plan shows the source snapshot, A's identity and everything it erases,
the new layout (pool name, ESP and swap sizes, and the hostid A gets: the
source's own `/etc/hostid`), the SHA-256 of the `zboot.efi` the source ships,
which goes on A's ESP, each kept dataset with its staging path on B, the space
needed on both disks, and the token. Type A's serial (its WWN when it has no
serial). The menu then reopens B and A's old pool writable, plans again and
goes on only if nothing changed. It:

1. snapshots the source on B, or takes the snapshot you named, and holds it;
2. snapshots each kept tree on A, records every kept dataset's properties,
   keys and placement on B, and sends each dataset raw into
   `B/zboot-restore-ID`, where it has no property of its own;
3. verifies the staging against that record, proves the staged keys match
   A's without asking for any, and runs a scrub of B, accepting only a clean,
   finished one;
4. checks A and the keys once more, erases A as `wipe` does and makes an
   empty pool under the source's hostid and an ESP with the source's
   `zboot.efi`;
5. sends the boot environment and the staged trees to A dataset by dataset,
   links each encrypted dataset to its encryption root again, and restores
   their properties and placement from the record;
6. makes A's boot environment the host's one boot default, exports A and
   clears the operation record.

It ends with `Restored BE on pool POOL; it is the boot default.` If A does
not boot, choose B's boot environment in the menu, or run `default`, to undo
that. The staging stays on B; once A boots and the kept data is usable, remove
it with `drop B/zboot-restore-ID`.

Restore refuses without changing anything, and explains why, if:

- A shares a device with B, A's pool spans other disks, or anything on A is
  mounted, in use or the running root;
- B lacks room for staging, or A lacks room for the result;
- a kept tree has a clone, an encryption root outside it, an unencrypted
  dataset under an encrypted one, or a partial receive;
- a kept tree overlaps the boot environment;
- B or A's pool already has an operation in progress;
- the source has no usable `/etc/hostid` or no `usr/lib/zboot/zboot.efi`;
- the running hostid belongs to another host, or any disk has a
  hibernation image.

For a source without a loader, use `deploy A --empty` (in the menu it
installs the loader the menu was booted from; elsewhere add `--efi FILE`),
import the new pool (`zpool import`, or `rescan` in the menu), then `sync`,
`primary` and `default`.

- **Encryption.** Kept trees move as raw streams; no key is loaded, and
  restore never asks for one. A raw or hex key of a kept encryption root must
  be in a file (`keylocation=file://...`) that unlocks it from off A (the
  plan checks with `zfs load-key -n`), so a key held only on A, or entered
  at a prompt, is refused. A passphrase is checked by its salt. Before the
  erase restore checks again that every key file is still where it was
  staged from and opens from off A. If you change a kept tree's key after it
  was staged, restore stops before erasing anything: change it back, or
  abandon and plan again (a changed passphrase cannot be changed back).
  Datasets that take their key from a kept encryption root are linked to it
  again. Booting A needs an encrypted source's key as booting B does.
- **Pairs.** A paired secondary must be named with a snapshot. The restored
  boot environment is unpaired. When the source's peer was on A, restore
  ends the source's side of that pair as `unpair` does for a gone peer: it
  stays read-only with its holds; `primary` makes it writable and
  `unpair --release-anchors` releases the holds. A kept dataset that is
  paired comes back unpaired, a fenced copy still fenced and a working copy
  active, its pair's anchor held as on its peer, and restore ends its peer's
  record on B the same way; `pair` joins them again without a full copy. A
  peer missing when A is about to be erased stops the restore before the
  erase; one that goes missing after it is reported.
- **New datasets under the source.** A dataset made under the source boot
  environment after restore snapshotted it is not copied; restore says so
  when it ends.
- **Hostid.** Every import of A runs under the source's hostid, so A's pools
  record it. The menu never force-imports and returns the pools it opened to
  read-only.

On a running system booted from B the same restore is:

```sh
zboot restore bpool/ROOT/be1 /dev/disk/by-id/nvme-A --keep rpool/home --dry-run
zboot restore bpool/ROOT/be1 /dev/disk/by-id/nvme-A --keep rpool/home --confirm TOKEN
```

There a bare boot environment must be the running one, and it is snapshotted
now; any other source is `BE@SNAP`. The pool name, ESP and swap sizes default
to A's, else `rpool`, 1G and no swap. On a terminal it asks for A's serial
instead of a token.

**A damaged receipt.** Restore records every copied dataset's properties,
keys and placement in a receipt on B: the `zboot:attachment:ID:receipt:NNNN`
properties of `B/zboot-restore-ID`. zboot never discards it unread. If it
does not read back exactly, `resume`, `abandon` and the last step refuse and
name those properties and the dataset.

- Before A is erased, once A's properties are restored, and whenever restore
  keeps nothing of A, the receipt is not the only copy of what it records.
  Check its properties with `zfs get -H -s local all B/zboot-restore-ID`,
  remove each with `zfs inherit PROPERTY B/zboot-restore-ID`, and run the
  command the refusal names: `zboot abandon ID`, or `zboot resume ID` at the
  last step.
- From the erase until A's properties are restored, it is the only record of
  A's original properties: never remove its chunks. If an abandon stopped
  while removing it, after copying it to `org.zfs-tools:restore-placement:ID:`,
  run `zboot abandon ID` again; it finishes from that copy. Otherwise zboot
  neither continues nor abandons the restore: end it by hand, below.
- A record that names no receipt from staging on was not left by zboot.
  Where the receipt would not be the only copy, as above, `zboot abandon ID`
  ends it. Otherwise staging may be the only copy of the kept data: end it
  by hand, below.

**Ending a restore by hand.** Where zboot neither continues nor abandons a
restore, the staging may hold the only copy of the kept data and the
receipt the only record of A's original properties. In this order:

1. Save what is left of the receipt on a disk other than A and B, not in
   RAM, where the zboot menu and a rescue shell run:
   `zfs get -H -s local all B/zboot-restore-ID >
   /PATH/ON/ANOTHER/DISK/restore-ID.properties`.
   Each `zboot:attachment:ID:receipt:NNNN` value there is a part of its
   hex-encoded JSON, in order.
2. Copy the kept data from `B/zboot-restore-ID` elsewhere, and check the
   copy.
3. Only then end the operation: `zfs inherit zboot:operation B`,
   `zfs release zboot:restore:ID` on each source snapshot that `zfs holds`
   shows it on, `zfs inherit` each `zboot:attachment:ID:` property left on
   the staging, then `zboot drop B/zboot-restore-ID`.

## Interrupted operations

`zboot status` and the menu list each interrupted operation with the command
that continues it. `zboot resume [ID]` continues it; without ID it takes the
only one. Before repeating a step, zboot checks what ZFS and the disks
show: the step may have succeeded even if its result was lost. Continuing
within what you confirmed needs no new answer; an erase still ahead, or a
loss that changed, asks again.

`zboot abandon [ID]` ends an operation without finishing it. It prints what
it leaves and destroys nothing. For a restore, from the erase until the kept
trees are back on A and verified, the staging may be the only copy, so it
keeps its holds. A restore abandoned at its erase step ends the pairs whose
other side was on A only if A's old pool is gone: neither imported nor still
on the disk. Otherwise they stay, and `zboot unpair` ends one.
For a sync whose data is not yet verified, the copy stays fenced with the
snapshots it received and the next `sync` continues from them; a new copy
stays fenced in its receive container, which the message names. Abandoning
one stuck sync frees its pool for the other pairs there; a sync whose data
was verified is resumed instead: a copy renamed since is renamed back first,
and a copy whose pool is not imported is imported. If that copy is gone, was
replaced or was released from the sync by hand, or its pool is lost for
good, there is nothing to resume: `abandon` refuses and prints the commands
that end the sync on the source alone. Each runs only if the one before
succeeded: they release its `zboot:transfer:ID` holds, remove its
`zboot:pending` marker (for a new copy, its nested pair's) and its
`zboot:attachment:ID` properties there, and last the pool's
`zboot:operation` record while it still names the sync. They touch
neither the copy nor the pair's anchors. A source left naming that copy as
its peer is then unpaired on its own with `zboot unpair SRC`. A sync whose
source is gone is abandoned once its destination's pool is imported and no
dataset carries a marker of it.

A `primary` catch-up interrupted while its transfer from the old primary is
part way is resumed, never abandoned, and its resume needs that peer: a peer
renamed since is renamed back, and a peer whose pool is not imported is
imported. If the peer is gone or its pool is lost for good, `abandon` refuses
and prints the commands that end the catch-up on the target alone, while the
target is still the pair's fenced secondary: they remove its `zboot:pending`
and `zboot:staging` markers and its `zboot:attachment:ID` properties there,
and last the pool's `zboot:operation` record while it still names the
catch-up. The target keeps what it received: until the transfer verified
its data, without the catch-up's final capture of the peer, which the
message says. It stays fenced and still names its lost peer;
`zboot primary TARGET` then activates it without that peer. A peer declared
lost that comes back later is still fenced and may keep the catch-up's
`zboot:pending=ID` marker and `zboot:transfer:ID` holds: remove them with
`zfs inherit zboot:pending PEER` and `zfs list -H -t snapshot -o name PEER |
xargs zfs holds -H | awk '$2 == "zboot:transfer:ID" {print $1}' | xargs -rn1
zfs release zboot:transfer:ID`, then unpair it on its own with
`zboot unpair PEER`.

An interrupted fork resumes or is abandoned whatever snapshots other tools
took of it meanwhile. Abandoned before it is published, its clone stays
fenced and marked as staging, with those snapshots; `zboot drop` lists them
and removes it. A staging container `POOL/zboot-fork-ID` that a fork names
when it completes holds something zboot did not make: inspect it, then drop
it. If the destination's parent has meanwhile gained another operation's
`zboot:staging` or `zboot:pending` mark, `resume` refuses and names it:
finish or abandon that operation, then resume, or abandon the fork. A pool
records one operation at a time, so a `drop` of leftover staging on the
fork's pool is refused until the fork is abandoned. A fork whose published
clone was destroyed or renamed by hand is ended by abandoning it.

Both take only operations this zboot started. One started by an earlier zboot
is refused ("ID is a KIND record from an earlier zboot; finish or abandon it
with the build that started it"): boot or install that build and resume or
abandon it there. The package refuses to install over a zboot while any
operation is pending on an imported pool, and lists them, so an upgrade
never strands one.

`wipe`, `deploy` and `esp` keep no operation record and are not resumed: run
them again; they plan and confirm afresh. A `wipe` run again waits out a
sanitize the controller is still running, then sanitizes and checks the disk.

`status` may also list an orphaned attachment: `zboot:attachment:ID:SLOT`
chunks of an operation that no longer has a record, left when a write cut
before its commit is followed by an abandon from elsewhere or a record
cleared by hand. Until they go, that dataset and every one below it refuse
every operation. zboot never continues them, and gives the `zfs inherit`
command that removes them only while their pool records no operation. An
attachment on a pool whose record this zboot cannot read, such as one a
later zboot wrote, is listed as belonging to that record: it may be the
only record of a restore's original properties, so leave it to the build
that wrote it.

## Install afresh

To replace A without keeping any of its data, deploy a root tar (normally
one made by `zboot factory`) to A. The tar and any host overlay come from
another medium or the network. Boot C's rescue system, mount that medium read-only,
and run:

```sh
zboot deploy /dev/disk/by-id/nvme-A --tar /mnt/host.tar.zst --overlay /mnt/host-overlay --hostname box
```

It erases A as `wipe` does, creates the ESP, the pool (`rpool` unless
`--pool`) and the boot environment, and makes it the pool's boot default,
after the same typed serial. It keeps nothing of A; use `restore` for that.
The rescue system's zboot installs its own `zboot.efi`. In the UKI instead,
add `--efi FILE`, a `zboot.efi` from a medium: the UKI ships none.

The host overlay (`rootfs/` and an optional `post-install`, a directory or a
tar) carries the host's identity, services and logins; the plan lists every
entry and digest. The boot environment keeps `@factory` (the bare root) and
`@deployed`, so `rollback` to either undoes later changes.

## A boot environment on an older OpenZFS

A pool is created with every feature of the OpenZFS that makes it. If a newer
one (a rescue, the UKI) also used a new feature while deploying, a boot
environment whose OpenZFS predates that feature can import the pool only
read-only, and `zpool import` says which feature it lacks. Update that boot
environment's OpenZFS from the newer system, which can write the pool:

```sh
zboot chroot rpool/ROOT/old -- /usr/bin/apt install zfs-dkms zfsutils-linux
zboot chroot rpool/ROOT/old -- /usr/sbin/update-initramfs -u -k all
```

Its apt sources must offer that OpenZFS (for Debian stable, backports or the
next release). Then boot it. `restore` and `deploy --empty` leave new
features unused, so this follows only a `deploy --tar` from a newer system.

## A boot environment blocked by a property zboot does not read

The menu shows a boot environment as `blocked: unsupported management
property KEY on DATASET` when it, a dataset above or below it, or its pair
peer carries a `zboot:` property this zboot does not read: a later zboot's,
or one left by a build from before the first release (`zboot:be`, say). The
menu does not boot it and does not count down; on a running system every
zboot verb on it is refused the same way. The message names the
`zfs inherit KEY HOLDER` that removes the property. Run it only when you know
the state is obsolete; a later zboot's mark is there for a reason.

On a running system that command works as printed. In the menu the pools are
read-only, so reopen the pool in `shell` first:

```sh
zpool export POOL
zpool import -N POOL
zfs inherit KEY HOLDER
zpool export POOL
```

Then `exit` and `rescan`.

## Import a pool another host left active

The menu imports without force a pool its own host left active: it adopts
that host's hostid. When it reports a foreign or ambiguous pool instead, make
sure the previous writer is stopped for good (powered off, its disk attached
to no other machine), then in `shell`:

```sh
zpool import -f -o readonly=on -N POOL     # inspect first
zpool export POOL
zpool import -f POOL                       # take it over
```

Forcing an import is your decision; zboot never does it.
