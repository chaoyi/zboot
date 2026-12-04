# REBUILD-COPY-BY-HAND: a pair's copy disk rebuilt by hand with the CLI, the
# sequence an operator runs on a host with two disks: `unpair`, `zpool
# export` of the copy's pool, `zboot wipe B`, `zboot deploy B --empty`,
# `zpool import`, and `zboot sync`, which creates the copy and pairs it.
# Stage 2 (cases/rebuild_copy_by_hand.py) boots B's new ESP; stage 3 runs in
# the boot environment the menu hands over to.
. /acceptance/lifecycle.sh
BE=e2ea/ROOT/os COPY=e2eb/ROOT/os
UKI=/fixtures/e2e-esp-artifacts/zboot-recovery.efi
B_ID=/dev/disk/by-id/virtio-ZFS-E2E-B

stage_1() {
    fixture_hostid
    must versions sh -c 'uname -a; zfs version'
    A=$(disk A) B=$(disk B)
    # A: one pool whose boot environment is the host's boot default. Its
    # saved command line hands the menu's boot back to stage 3.
    must a-layout sh -e -c 'sgdisk -n 1:0:0 -t 1:BF01 "$1"; partprobe "$1"; mdev -s
        zpool create -f -o cachefile=none -O mountpoint=none e2ea "${1}1"
        zfs create -o canmount=off -o mountpoint=none e2ea/ROOT' a "$A"
    must be-create zfs create -o canmount=noauto -o mountpoint=/ \
        -o "zboot:cmdline=console=ttyS0,115200 zt.case=REBUILD-COPY-BY-HAND zt.stage=3" "$BE"
    must be-mkdir mkdir -p /mnt/zfs-e2e/be
    must be-mount mount -t zfs -o zfsutil "$BE" /mnt/zfs-e2e/be
    must be-files sh -e -c 'mkdir -p "$1/boot" "$1/etc"
        cp /fixtures/vmlinuz "$1/boot/vmlinuz-proof"
        cp /fixtures/initrd.img "$1/boot/initrd.img-proof"
        cp /etc/hostid "$1/etc/hostid"
        printf ZFS-E2E-REBUILD-TOKEN > "$1/rebuild-token"
        sync' be /mnt/zfs-e2e/be
    must be-umount umount /mnt/zfs-e2e/be
    must bootfs zpool set bootfs="$BE" e2ea
    # B: the copy disk as it was, an ESP and a pool holding the copy.
    must b-layout sh -e -c 'sgdisk -n 1:2048:+256M -t 1:EF00 -n 2:0:0 -t 2:BF01 "$1"
        partprobe "$1"; mdev -s
        mkfs.vfat -F 32 -n OLDCOPY "${1}1" > /dev/null
        zpool create -f -o cachefile=none -O mountpoint=none e2eb "${1}2"
        zfs create -o canmount=off -o mountpoint=none e2eb/ROOT' b "$B"
    must pair-sync zboot sync "$BE" "$COPY" --json
    observe paired

    # The rebuild, step by step.
    must unpair zboot unpair "$BE" --json
    observe unpaired
    must export-old zpool export e2eb
    must wipe-preview zboot wipe "$B_ID" --dry-run --json
    token=$(json .token) || fail 'wipe preview carries no token'
    must wipe zboot wipe "$B_ID" --confirm "$token" --json
    # deploy's default loader is ../lib/zboot/zboot.efi from zboot's
    # directory, where the package installs it; this RAM root has none.
    must shipped-mkdir mkdir -p /usr/lib/zboot
    must shipped-copy cp "$UKI" /usr/lib/zboot/zboot.efi
    must shipped-sha256 sha256sum /usr/lib/zboot/zboot.efi
    must deploy-preview zboot deploy "$B_ID" --empty --pool e2eb --esp 512M --dry-run --json
    token=$(json .token) || fail 'deploy preview carries no token'
    must deploy zboot deploy "$B_ID" --empty --pool e2eb --esp 512M --confirm "$token" --json
    must deployed-pools zpool list -H -o name
    must gpt sfdisk --json "$B"
    must import zpool import e2eb
    observe imported
    must sync zboot sync "$BE" "$COPY" --json
    observe synced
    must status zboot status --devices --json
    must copy-mkdir mkdir -p /mnt/zfs-e2e/copy
    must copy-mount mount -t zfs -o ro,zfsutil "$COPY" /mnt/zfs-e2e/copy
    must copy-token cat /mnt/zfs-e2e/copy/rebuild-token
    must copy-umount umount /mnt/zfs-e2e/copy
    must export-b zpool export e2eb
    must export-a zpool export e2ea
}

# The boot environment the menu on B's ESP handed over to: its command line,
# and both pools read-only as the menu left them.
stage_3() {
    must cmdline cat /proc/cmdline
    must import-a zpool import -N -o readonly=on -o cachefile=none -d /dev e2ea
    must import-b zpool import -N -o readonly=on -o cachefile=none -d /dev e2eb
    observe target
    must export-b zpool export e2eb
    must export-a zpool export e2ea
}
