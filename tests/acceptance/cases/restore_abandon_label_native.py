"""Abandon at step 7 ends the pair whose other side was on A only when A's old
pool is gone from the disk. The record is kept while that pool is there,
although the disk's page cache still shows its label ranges as read before the
pool was created: imported and intact, or exported with one label left on the
medium. It is ended once the wipe has cleared them."""
from host.case import Boot
from host import restore as r

ID = 'RESTORE-ABANDON-LABEL-NATIVE'
GROUP = 'restore'
SECONDS = 3600
DISKS = {'A': 4, 'B': 4, 'D': 8}
# No power cut: a boot's page cache has to survive to its abandon. Each boot
# is an independent fixture on its own disks.
BOOTS = [Boot(1), Boot(2, fresh_disks=True), Boot(3, fresh_disks=True)]
SECONDARY, PEER = 'e2eb/ROOT/be1', 'e2ea/ROOT/be1'
ZERO = '00' * 12


def label(header):
    """zboot's test of a label's packed config header (XDR nvlist, version 0)."""
    return header[:2] == '01' and header[2:4] in ('00', '01') and header[4:16] == '00' * 6 \
        and header[16:] == '00000001'


def headers(stage, name):
    return stage.step(name).out.split()


def labelled(check, stage, name, what):
    found = headers(stage, name)
    check(len(found) == 4 and all(label(h) for h in found), f'{what}: {found}')


def stale(stage, check, boot):
    """The fixture of boots 1 and 2: a new pool's labels are on the medium,
    and the disk node still reads their ranges as the cleared ones it cached."""
    check.equal(headers(stage, 'a-cleared-direct'), [ZERO] * 4,
                f'boot {boot}: the first pool left no label on the medium')
    check.equal(headers(stage, 'a-cleared-cached'), [ZERO] * 4,
                f'boot {boot}: the disk node read the cleared label ranges')
    labelled(check, stage, 'a-created-direct', f'boot {boot}: all four labels of the new pool are on the medium')
    check.equal(headers(stage, 'a-created-cached'), [ZERO] * 4,
                f'boot {boot}: the disk node still reads the ranges as cleared')


def kept(stage, check, boot, left):
    check(not any('was erased' in note or 'no longer paired' in note for note in left),
          f'boot {boot}: abandon does not report a surviving peer as erased: {left}')
    check.equal(stage.step('pair-after').out, stage.step('pair-before').out,
                f'boot {boot}: B keeps its pair record: its peer on A was never erased')
    check.contains(stage.step('scrub-a').out, 'with 0 errors', f'boot {boot}: A scrubs clean after the abandon')


def paired_restore(stage, check, boot, fault, argv, when='error-before'):
    """The fixture pair, the plan that ends it and the restore that stopped
    at step 7 with FAULT returned; the abandon's result."""
    r.base(stage, check)
    r.placed(stage, check, 'be')
    sync_token = r.previewed(stage.step('sync-preview'), check, f'boot {boot}: sync --dry-run')
    r.applied(stage.step('sync'), check, sync_token, f'boot {boot}: sync --confirm')
    paired = stage.step('pair-before').out.strip().split('\t')
    check(len(paired) == 2 and paired[0] != '-' and paired[1] == 'local',
          f'boot {boot}: B secondary carries its own pair record after the sync: {paired}')
    token = r.previewed(stage.step('restore-preview'), check, f'boot {boot}: restore --dry-run')
    r.loader(stage, check)
    plan = r.envelope(stage.step('restore-preview'))['result']['state']
    check.equal([e['owner']['name'] for e in plan['ended_pairs']], [SECONDARY],
                f'boot {boot}: the plan ends the pair whose other side is on A')
    start, size = (int(n) for n in stage.step('a-extent').out.split())
    check.equal([(e['start'], e['bytes']) for e in plan['label_extents']], [(start, size)],
                f'boot {boot}: the plan saved A1 as the old pool\'s one label range')
    apply = stage.step('restore-apply')
    check(token in apply.argv, f'boot {boot}: the restore consumed the reviewed token')
    check.equal(stage.cut(fault), argv, f'boot {boot}: where the restore stopped')
    check.contains(apply.err, f'acceptance injected {when}: {fault}', f'boot {boot}: the error was returned')
    record = r.record(stage.step('stopped-record'))
    check.equal((record['kind'], record['step']), ('restore', 7), f'boot {boot}: the record stays at step 7, erasing')
    abandon = r.previewed(stage.step('abandon-preview'), check, f'boot {boot}: abandon --dry-run')
    done = r.applied(stage.step('abandon-apply'), check, abandon, f'boot {boot}: abandon --confirm')
    check.equal(r.record(stage.step('abandoned-record')), None, f'boot {boot}: abandon removed the record')
    abandoned = stage.observe('abandoned')
    check.equal(abandoned.properties(SECONDARY)['readonly']['value'], 'on', f'boot {boot}: B secondary stays fenced')
    check(any(name.startswith(SECONDARY + '@') and tag.startswith('zboot:anchor:') for name, tag in abandoned.holds),
          f'boot {boot}: B keeps its anchor holds: {sorted(abandoned.holds)}')
    return [str(note) for note in done.get('left') or []]


def verdict(ev, check):
    # Boot 1: the old pool is imported and intact, and the page cache says otherwise.
    s = ev.stage(1)
    stale(s, check, 1)
    left = paired_restore(s, check, 1, 'export-a', ['export', 'e2ea'])
    before, stopped, abandoned = s.observe('before'), s.observe('stopped'), s.observe('abandoned')
    labelled(check, s, 'a-stopped-direct', 'boot 1: stopped: all four labels are on the medium')
    check.equal(headers(s, 'a-stopped-cached'), [ZERO] * 4,
                'boot 1: stopped: the disk node still reads the ranges as cleared')
    for name, what in (('a-label-stopped', 'stopped'), ('a-label-after', 'abandoned')):
        check.contains(s.step(name).out, "name: 'e2ea'", f'boot 1: {what}: zdb reads the old pool\'s label on A1')
        check.contains(s.step(name).out, f"pool_guid: {before.pools['e2ea']['guid']}",
                       f'boot 1: {what}: it is the same pool')
    check.equal(stopped.pools.get('e2ea'), before.pools['e2ea'], 'boot 1: A\'s old pool is still imported, as planned')
    kept(s, check, 1, left)
    check.equal(abandoned.pools.get('e2ea'), before.pools['e2ea'], 'boot 1: A\'s old pool is untouched by the abandon')
    check(any(name.startswith(PEER + '@') and tag.startswith('zboot:anchor:') for name, tag in abandoned.holds),
          'boot 1: A keeps its anchor holds')

    # Boot 2: the old pool is exported, with its last label only; nothing but
    # a read of the medium finds it.
    s = ev.stage(2)
    stale(s, check, 2)
    left = paired_restore(s, check, 2, 'export-a', ['export', 'e2ea'], 'error-after')
    before = s.observe('before')
    check('e2ea' not in s.observe('stopped').pools, 'boot 2: the restore exported A before it stopped')
    found = headers(s, 'a-stopped-direct')
    check(len(found) == 4 and found[:3] == [ZERO] * 3 and label(found[3]),
          f'boot 2: stopped: only the last label is left on the medium: {found}')
    check.equal(headers(s, 'a-stopped-cached'), [ZERO] * 4,
                'boot 2: stopped: the disk node reads all four ranges as cleared')
    check('e2ea' not in s.observe('abandoned').pools, 'boot 2: A stays exported through the abandon')
    kept(s, check, 2, left)
    check.equal(s.observe('imported').pools.get('e2ea'), before.pools['e2ea'],
                'boot 2: the pool the kept record names imports again, the same pool')

    # Boot 3: the wipe cleared the old pool, and only the pair record is left.
    s = ev.stage(3)
    labelled(check, s, 'a-original-direct', 'boot 3: the old pool\'s four labels are on the medium')
    left = paired_restore(s, check, 3, 'end-pair', ['inherit', 'zboot:pair', SECONDARY])
    check('e2ea' not in s.observe('stopped').pools, 'boot 3: the restore exported A before the wipe')
    layout = s.step('a-erased-layout').json['blockdevices']
    check(len(layout) == 1 and not layout[0].get('children') and layout[0].get('fstype') is None,
          f'boot 3: the wipe left A bare: {layout}')
    check.equal(headers(s, 'a-erased-direct'), [ZERO] * 4, 'boot 3: the old label ranges are clear on the medium')
    check(any(f'{SECONDARY} is no longer paired (its peer {PEER} was erased)' in note for note in left),
          f'boot 3: abandon reports the pair it ended: {left}')
    check.equal(s.step('pair-after').out.strip().split('\t'), ['-', '-'],
                'boot 3: B\'s pair record is ended: its peer was erased')
