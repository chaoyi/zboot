"""`zboot chroot`: private writable maintenance chroot of the selected BE, and
the paired-secondary refusal; with the secondary's pool exported, a snapshot
and a fork of the working copy, the fork bootable, then a sync."""
from host.case import Boot
from host.lifecycle import envelope, no_operation, prop

ID = 'MAINTENANCE-NATIVE'
GROUP = 'small'
SECONDS = 900
DISKS = {'A': 2, 'B': 2, 'D': 2}
BOOTS = [Boot(1, udev=True)]


def verdict(ev, check):
    s = ev.stage(1)
    chroot = s.step('chroot')
    check.equal(chroot.argv[:5], ['zboot', 'chroot', 'e2ea/maintenance', '--', '/bin/sh'], 'chroot argv')
    # 90 = the child lacked /proc, /sys, /dev/null or /dev/pts.
    check.equal(chroot.rc, 7, f'child exit status propagated (stderr {chroot.err[-300:]!r})')
    check.equal(s.step('mountinfo-after').out, s.step('mountinfo-before').out,
                'no mount leaked into the invoking namespace')
    check.equal(s.step('token').out, 'MAINTENANCE-WRITE', 'the chroot wrote the selected BE')
    check.equal(s.step('cache').out, 'ORIGINAL-CACHE-BYTES', 'temporary pool cache not persisted')
    check.equal(s.step('inode-after').out, s.step('inode-before').out, 'pool cache inode unchanged')
    run_token = s.step('run-token')
    check(run_token.rc != 0 and 'No such file' in run_token.err,
          f'/run was private: rc {run_token.rc} {run_token.err!r}')
    check.equal(s.step('mounted').out.strip(), 'no', 'e2ea/maintenance unmounted after maintenance')

    replicate = s.step('replicate')
    check(replicate.rc == 0 and 'send=0 receive=0' in replicate.err,
          f'secondary fixture stream: {replicate.err[-300:]!r}')
    pair = s.step('pair').json
    check.equal((pair['schema_version'], pair['mode']), (1, 'applied'), 'pair applied envelope')
    refused = s.step('secondary')
    check(refused.rc != 0, 'chroot of a paired secondary refused')
    check.contains(refused.err, 'secondary', 'secondary refusal cause')
    before, after = s.observe('before-refusal'), s.observe('after-refusal')
    check.equal(after.datasets, before.datasets, 'refusal left datasets unchanged')
    check.equal(after.pools, before.pools, 'refusal left pools unchanged')
    for name in ('e2ea/maintenance', 'e2eb/maintenance'):
        check.equal(after.properties(name), before.properties(name), f'refusal left {name} properties unchanged')
    check.equal(after.mounts, before.mounts, 'refusal left mounts unchanged')
    check(s.step('secondary-ran').rc != 0, 'the refused command never ran on the secondary')
    check.contains(s.step('secondary-root').out, 'etc', 'secondary BE content mounted for the check')

    # The secondary's pool exported: a snapshot, then a fork of it, each
    # saying once that the pair was not checked. The fork is not paired and
    # is a boot candidate, the working copy is not; the next sync runs with
    # the fork in place and sends the snapshot it was made from.
    working, copy, fork = 'e2ea/maintenance', 'e2eb/maintenance', 'e2ea/away'
    note = (f'zboot: the peer {copy} of {working} was not seen: its pool is not imported, '
            'so the pair was not checked')
    envelope(check, s.step('snapshot-away'), 'applied', 'snapshot without the peer')
    check.equal(s.step('snapshot-away').err.splitlines().count(note + '; the snapshot is of this side only.'), 1,
                'snapshot-away: says once that the pair was not checked')
    preview = envelope(check, s.step('fork-away-preview'), 'preview', 'fork dry run without the peer', token=False)
    check.equal((preview.get('result') or {}).get('peer_not_seen'), {'working_copy': working, 'peer': copy},
                'the fork preview names the peer it did not see')
    envelope(check, s.step('fork-away'), 'applied', 'fork without the peer')
    for name in ('fork-away-preview', 'fork-away'):
        check.equal(s.step(name).err.splitlines().count(note + '.'), 1,
                    f'{name}: says once that the pair was not checked')
    status = envelope(check, s.step('status-away'), 'applied', 'status without the peer').get('result') or {}
    check(fork in status.get('boot_environments', []), f'{fork} is a boot environment')
    attention = status.get('attention', [])
    check(not any(line.startswith(fork + ':') for line in attention), f'the fork is not blocked: {attention}')
    check(any(line.startswith(working + ': boot candidate blocked')
              and 'peer unavailable for ownership validation' in line for line in attention),
          f'the paired working copy is blocked without its peer: {attention}')
    envelope(check, s.step('sync-away'), 'applied', 'sync with the fork in place')
    after = s.observe('away-after')
    check.equal(prop(after, fork, 'origin'), working + '@away', 'the fork is a clone of the snapshot')
    check.equal(prop(after, fork, 'zboot:pair'), '-', 'the fork is not paired')
    check.equal((after.datasets.get(copy + '@away') or {}).get('guid'),
                (after.datasets.get(working + '@away') or {}).get('guid'),
                'the next sync sent the snapshot the fork was made from')
    no_operation(check, after, 'after the fork and the sync')
