# Abandoning a restore stopped at step 7 (erasing) ends the pair whose other
# side was on A only when A's old pool is gone from the disk. Each boot stops
# the restore with a returned error, never a power cut, and has its own disks.
#
# The whole-disk node and each partition node have separate page caches, and
# ZFS writes its labels past both. In boots 1 and 2 the label ranges were read
# through the whole-disk node while they were clear, and the pool was created
# afterwards: those cached pages stay zero for as long as anything holds the
# disk or a partition open. A restart would empty the cache.
#
# Boot 1 stops before anything is exported or erased: the old pool is intact
# and imported, and it alone keeps the stale pages alive. Its peer's pair
# record on B must stay.
#
# Boot 2 stops after the export, with nothing erased; a reader keeps the disk
# open, as the pool no longer does. A partial clear then leaves the pool its
# last label only. The record must stay, on that one label read from the
# medium, and the pool imports afterwards.
#
# Boot 3 stops after the wipe, before the pair record is ended: the old pool
# is gone, and the abandon ends the record.
. /acceptance/restore.sh

# headers DISK START BYTES [iflag=direct]: the 12-byte config header of each
# of the extent's four ZFS labels, as zboot reads them: one hex line each.
HEADERS='aligned=$(($3 / 262144 * 262144))
for off in 0 262144 $((aligned - 524288)) $((aligned - 262144)); do
    dd if="$1" $4 bs=4096 skip=$((($2 + off + 16384) / 4096)) count=1 2>/dev/null | busybox xxd -p -l 12
done'

# label_extent: A, its pool partition AP, and that partition's START and BYTES.
label_extent() {
    A=$(disk A)
    AP=${A}1
    must a-extent sh -c 'echo "$(($(cat "/sys/class/block/$1/start") * 512)) $(($(cat "/sys/class/block/$1/size") * 512))"' e "${AP##*/}"
    read -r START BYTES < "$ZT_LAST.out"
}

# label_pair: the BE starts on A and is mirrored to B as a fenced secondary;
# RESTORE_FROM is the mirror's boundary snapshot.
label_pair() {
    must a-root zfs create -o canmount=off -o mountpoint=none e2ea/ROOT
    must be zfs create -o "mountpoint=$SETUP_MOUNT/be1" e2ea/ROOT/be1
    put "$SETUP_MOUNT/be1/etc/hostid" "$(printf 'zbt\001')"
    restore_boot "$SETUP_MOUNT/be1"
    put "$SETUP_MOUNT/be1/restore-token" ZFS-E2E-RESTORE-ROOT
    restore_placement be e2ea/ROOT/be1 /
    must b-root zfs create -o canmount=off -o mountpoint=none e2eb/ROOT
    previewed sync-preview zb sync-preview sync e2ea/ROOT/be1 e2eb/ROOT/be1
    zb sync sync e2ea/ROOT/be1 e2eb/ROOT/be1 --confirm "$TOKEN"
    must boundary zfs list -H -t snapshot -o name -s createtxg e2eb/ROOT/be1
    RESTORE_FROM=$(tail -n 1 "$ZT_LAST.out")
    [ -n "$RESTORE_FROM" ] || fail 'the mirror has no snapshot'
    must pair-before zfs get -H -o value,source zboot:pair e2eb/ROOT/be1
}

# label_stopped: the armed restore returned its error with step 7 recorded.
label_stopped() {
    zr restore-apply --confirm "$TOKEN"
    [ "$(cat "$ZT_LAST.rc")" = 4 ] || fail "the stopped restore has rc $(cat "$ZT_LAST.rc"), not partial 4"
    restore_record stopped-record
    [ -n "$RECORD_ID" ] || fail 'the stopped restore left no record'
    observe stopped
}

# label_abandon: abandon the stopped restore and record what it left on B.
label_abandon() {
    previewed abandon-preview zb abandon-preview abandon "$RECORD_ID"
    zb abandon-apply abandon "$RECORD_ID" --confirm "$TOKEN"
    restore_record abandoned-record
    must pair-after zfs get -H -o value,source zboot:pair e2eb/ROOT/be1
    observe abandoned
}

# label_stale: A's first pool goes, labels included, and nothing holds the
# disk. Descriptor 9 then keeps the disk open and the cleared label ranges are
# read through it, as a buffered verification of that clear would. A new pool
# follows at the same extent: its labels are on the medium, not in that cache.
label_stale() {
    must a-destroy zpool destroy e2ea
    must a-labelclear zpool labelclear -f "$AP"
    must a-cleared-direct sh -c "$HEADERS" h "$A" "$START" "$BYTES" iflag=direct
    exec 9< "$A"
    must a-cleared-cached sh -c "$HEADERS" h "$A" "$START" "$BYTES"
    must a-recreate zpool create -f -o cachefile=none -O mountpoint=none e2ea "$AP"
    must a-created-direct sh -c "$HEADERS" h "$A" "$START" "$BYTES" iflag=direct
    must a-created-cached sh -c "$HEADERS" h "$A" "$START" "$BYTES"
}

# label_export_error WHEN: the restore's export of A's pool returns an error,
# before the export or after it. A PATH shim puts the one call under fault.sh.
label_export_error() {
    mkdir -p /run/abandon-label-bin
    put /run/abandon-label-bin/zpool '#!/bin/sh
exec /bin/sh /acceptance/fault.sh zpool /sbin/zpool "$@"
'
    must export-shim-mode chmod 700 /run/abandon-label-bin/zpool
    PATH=/run/abandon-label-bin:$PATH
    export PATH
    arm export-a zpool '[ "$#" -eq 2 ] && [ "$1" = export ] && [ "$2" = e2ea ]' "$1"
}

stage_1() {
    restore_base
    label_extent
    # From its import on, the new pool holds the partition, and with it the
    # disk's page cache; the reader leaves.
    label_stale
    exec 9<&-
    label_pair

    # The restore stops at A's export: step 7 is recorded, nothing is erased.
    observe before
    previewed restore-preview zr restore-preview
    label_export_error error-before
    label_stopped
    must a-label-stopped zdb -l "$AP"
    must a-stopped-direct sh -c "$HEADERS" h "$A" "$START" "$BYTES" iflag=direct
    must a-stopped-cached sh -c "$HEADERS" h "$A" "$START" "$BYTES"
    label_abandon
    must a-label-after zdb -l "$AP"
    scrub scrub-a e2ea
}

stage_2() {
    restore_base
    label_extent
    # The reader stays to the end: after the export nothing else holds A.
    label_stale
    label_pair

    # The restore stops once A's pool is exported; nothing is erased.
    observe before
    previewed restore-preview zr restore-preview
    label_export_error error-after
    label_stopped
    # A partial clear, on the medium: the config headers of the first three
    # labels go, through the partition. The pool keeps its last label.
    must a-partial-clear sh -c 'aligned=$(($2 / 262144 * 262144))
for off in 0 262144 $((aligned - 524288)); do
    dd if=/dev/zero of="$1" oflag=direct bs=4096 seek=$(((off + 16384) / 4096)) count=1 2>/dev/null || exit 1
done' c "$AP" "$BYTES"
    must a-stopped-direct sh -c "$HEADERS" h "$A" "$START" "$BYTES" iflag=direct
    must a-stopped-cached sh -c "$HEADERS" h "$A" "$START" "$BYTES"
    label_abandon
    exec 9<&-
    # What the kept record names is still a pool.
    must a-import zpool import -N -o cachefile=none -d "$AP" e2ea
    observe imported
    scrub scrub-a e2ea
}

stage_3() {
    restore_base
    label_extent
    must a-original-direct sh -c "$HEADERS" h "$A" "$START" "$BYTES" iflag=direct
    label_pair
    # The restore wipes A and stops where it would end B's pair record.
    observe before
    previewed restore-preview zr restore-preview
    arm end-pair zfs '[ "$#" -eq 3 ] && [ "$1" = inherit ] && [ "$2" = zboot:pair ] && [ "$3" = e2eb/ROOT/be1 ]' error-before
    label_stopped
    must a-erased-layout lsblk --json --bytes --output PATH,TYPE,FSTYPE "$A"
    must a-erased-direct sh -c "$HEADERS" h "$A" "$START" "$BYTES" iflag=direct
    label_abandon
}
