"""A pair's copy disk rebuilt by hand through the CLI, as an operator runs
it: with a paired BE on A and its copy on B, `unpair`, `zpool export` of B's
pool, `zboot wipe B` (preview, then the token), `zboot deploy B --empty
--pool e2eb --esp 512M` (preview, then the token), `zpool import e2eb` and
`zboot sync BE COPY`, which creates the copy and pairs it. `status --json
--devices` then shows the pair level and B's new ESP carrying the shipped
loader. Firmware then boots B's own ESP. There a bare `wipe` lists both disks with
what each holds and Enter cancels it; a `deploy --empty` preview without
`--efi` takes the loader the menu was booted from, B's, and the menu then
hands over to A's boot environment, the boot default."""
import json
import re

from host.case import Boot
from host.console import MENU_PROMPT, last_listing
from host.lifecycle import envelope, holds, no_operation, pair, prop, snapshots

ID = 'REBUILD-COPY-BY-HAND'
GROUP = 'deploy'
SECONDS = 1800
DISKS = {'A': 2, 'B': 4}  # deploy needs 2 GiB for the pool after B's 512 MiB ESP
BOOTS = [Boot(1, udev=True),
         Boot(2, efi=True, target=3, extra={'from': 'B'})]
BE, COPY = 'e2ea/ROOT/os', 'e2eb/ROOT/os'
HOSTID = '0174627a'
ESP_BYTES = 512 << 20


PICK_PROMPT = "Type the disk's number, or press Enter to cancel: "


def stage_2(console):
    console.ready()
    # A bare wipe at the menu lists the disks to choose from; Enter cancels.
    console.menu('pick-wipe', 'wipe', until=(PICK_PROMPT,), seconds=300)
    console.menu('pick-cancel', '', until=(MENU_PROMPT,), seconds=120)
    # In the UKI, deploy --empty without --efi installs the loader the menu
    # was booted from. A preview changes nothing.
    console.enter_shell()
    console.shell('booted-preview',
                  'zboot deploy /dev/disk/by-id/virtio-ZFS-E2E-B --empty --pool e2ez --dry-run --json'
                  ' > /run/booted-preview.json 2> /run/booted-preview.err; r=$?;'
                  ' cat /run/booted-preview.json; exit $r', seconds=300)
    console.shell('booted-preview-err', 'cat /run/booted-preview.err')
    console.leave_shell()
    # The menu boots the host's one boot default.
    console.menu('boot', 'boot -v', until=('ZBOOT_HANDOFF_LOAD',))


def pair_id(check, obs, what):
    try:
        left, right = pair(obs, BE), pair(obs, COPY)
    except (ValueError, KeyError):
        check(False, f'{what}: both sides carry a pair record')
        return None
    check.equal(left['pair_id'], right['pair_id'], f'{what}: both sides carry one pair id')
    check.equal((left['role'], right['role']), ('primary', 'secondary'), f'{what}: roles')
    check.equal(left['peer']['name'], COPY, f'{what}: the BE names the copy')
    check.equal(right['peer']['name'], BE, f'{what}: the copy names the BE')
    return left['pair_id']


def verdict(ev, check):
    s = ev.stage(1)
    first = envelope(check, s.step('pair-sync'), 'applied', 'the first pairing sync')['result']
    old = pair_id(check, s.observe('paired'), 'before the rebuild')
    check.equal(first.get('bootstrapped'), old, 'the first sync created and paired the copy')

    envelope(check, s.step('unpair'), 'applied', 'unpair')
    unpaired = s.observe('unpaired')
    for name in (BE, COPY):
        check.equal(prop(unpaired, name, 'zboot:pair'), '-', f'unpair removes the record on {name}')
    check.equal(s.step('export-old').rc, 0, "B's old pool exports")

    review = envelope(check, s.step('wipe-preview'), 'preview', 'wipe preview')
    plan = review.get('result', {})
    check.equal(plan.get('identity', {}).get('serial'), 'ZFS-E2E-B', 'the wipe plan names disk B')
    check.equal([p.get('filesystem') for p in plan.get('partitions', [])], ['vfat', 'zfs_member'],
                "the wipe plan lists B's old ESP and pool")
    check.equal(plan.get('method', {}).get('kind'), 'clear', 'a virtio disk gets metadata clearing')
    wipe = envelope(check, s.step('wipe'), 'applied', 'confirmed wipe')
    check.equal(wipe.get('token'), review.get('token'), 'the wipe ran the reviewed token')
    check.equal(wipe.get('result', {}).get('complete'), True, 'the wipe completed')

    shipped = s.step('shipped-sha256').out.split()[0]
    preview = envelope(check, s.step('deploy-preview'), 'preview', 'deploy --empty preview')
    planned = preview.get('result', {}).get('deploy', {})
    check.equal(planned.get('selection', {}).get('purpose'), {'kind': 'empty_root', 'container': 'e2eb/ROOT'},
                'deploy --empty plans only the pool and its ROOT container')
    check.equal(planned.get('artifacts', {}).get('sha256'), shipped,
                'without --efi deploy takes the shipped zboot.efi, and the plan shows its SHA-256')
    check.equal(planned.get('hostid'), HOSTID, "deploy takes the running host's hostid")
    layout, sector = planned.get('layout', {}), planned.get('disk', {}).get('logical_sector', 0)
    check.equal(layout.get('esp_sectors', 0) * sector, ESP_BYTES, 'the plan makes a 512 MiB ESP')
    check('swap' not in layout, 'the plan makes no swap')
    check.equal(preview.get('result', {}).get('wipe', {}).get('partitions'), [],
                'deploy plans the disk the wipe left bare')
    applied = envelope(check, s.step('deploy'), 'applied', 'confirmed deploy --empty')
    check.equal(applied.get('token'), preview.get('token'), 'deploy ran the reviewed token')
    outcome = applied.get('result', {}).get('outcome', {})
    check.equal((outcome.get('complete'), outcome.get('exported')), (True, True),
                'deploy completed and exported the new pool')
    check.equal(outcome.get('pool', {}).get('name'), 'e2eb', 'deploy made pool e2eb')
    check.equal(outcome.get('dataset'), None, 'deploy --empty makes no boot environment')
    check('e2eb' not in s.step('deployed-pools').out.split(), 'the new pool is exported after deploy')
    table = s.step('gpt').json['partitiontable']
    check.equal([p['type'].upper() for p in table['partitions']],
                ['C12A7328-F81F-11D2-BA4B-00A0C93EC93B', '6A898CC3-1DD2-11B2-99A6-080020736631'],
                'B holds an ESP and a pool partition')
    check.equal(table['partitions'][0]['size'] * table.get('sectorsize', 512), ESP_BYTES, 'the ESP is 512 MiB')

    imported = s.observe('imported')
    check.equal(imported.pools.get('e2eb', {}).get('guid'), outcome.get('pool', {}).get('identity', {}).get('pool_guid'),
                'zpool import found the deployed pool')
    check.equal(sorted(n for n in imported.datasets if n.startswith('e2eb')), ['e2eb', 'e2eb/ROOT'],
                'the new pool holds only its ROOT container')
    check.equal((prop(imported, 'e2eb/ROOT', 'canmount'), prop(imported, 'e2eb/ROOT', 'mountpoint')),
                ('off', 'none'), 'ROOT is an unmounted container')
    check.equal(prop(imported, 'e2eb', 'bootfs'), '-', 'deploy --empty sets no boot default')

    synced = envelope(check, s.step('sync'), 'applied', 'the sync that rebuilds the copy')['result']
    after = s.observe('synced')
    new = pair_id(check, after, 'after the rebuild')
    check.equal(synced.get('bootstrapped'), new, 'the sync created the copy and paired it')
    check(new != old, 'the rebuilt copy is a new pair')
    check.equal([prop(after, COPY, k) for k in ('readonly', 'canmount', 'mounted')], ['on', 'noauto', 'no'],
                'the copy is a fenced secondary')
    for name in snapshots(after, BE + '@'):
        mirrored = COPY + name[len(BE):]
        check.equal(after.datasets.get(mirrored, {}).get('guid'), after.datasets[name]['guid'],
                    f'{name} is on the copy with its GUID')
    check.equal(s.step('copy-token').out, 'ZFS-E2E-REBUILD-TOKEN', "the copy holds the BE's content")
    no_operation(check, after, 'after the rebuild')
    # The new pair holds its anchor on both sides; the plain unpair kept the
    # earlier pair's on A, and status names it.
    for name in (BE, COPY):
        held = [point for point in snapshots(after, name + '@') if f'zboot:anchor:{new}' in holds(after, point)]
        check(bool(held), f'the new pair holds an anchor on {name}')
    anchored = [name for name in snapshots(after, BE + '@') if f'zboot:anchor:{old}' in holds(after, name)]
    check(bool(anchored), f'the earlier pair {old} still holds an anchor on {BE}')

    status = envelope(check, s.step('status'), 'applied', 'status --devices', token=False).get('result', {})
    relation = status.get('relationships', {}).get(BE, {})
    check.equal((relation.get('role'), relation.get('peer')), ('primary', COPY), 'status shows the pair')
    check.equal(relation.get('history'), 'equal', 'status shows the pair level')
    check.equal(relation.get('blockers'), [], 'status shows nothing blocking the pair')
    b_esps = [esp for esp in status.get('esps') or []
              if (esp.get('target') or {}).get('disk', {}).get('serial') == 'ZFS-E2E-B']
    check.equal(len(b_esps), 1, f"status finds one ESP on B: {[e.get('path') for e in status.get('esps') or []]}")
    for esp in b_esps:
        found = {loader['path']: loader for loader in esp.get('loaders', [])}
        for path in ('EFI/zboot/zboot.efi', 'EFI/BOOT/BOOTX64.EFI'):
            loader = found.get(path, {})
            check.equal((loader.get('owner'), (loader.get('identity') or {}).get('sha256'),
                         loader.get('matches_installed')), ('zboot', shipped, True),
                        f"B's ESP carries the shipped loader at {path}")
    attention = '\n'.join(status.get('attention', []))
    check.contains(attention, f'keeps the anchor hold of earlier pair {old}',
                   "status names the earlier pair's anchor left on A")

    # Firmware boots B's ESP; its menu hands over to A's boot environment.
    menu = ev.stage(2)
    listing = last_listing(menu.step('ready').out)
    check(re.search(r'(?m)^Loaded from ESP \S+ \(PARTUUID [^)]+\) on .*serial ZFS-E2E-B\.', listing) is not None,
          "the menu was loaded from B's ESP")
    picked = menu.step('pick-wipe').out
    check.contains(picked, 'Disks for wipe', 'a bare wipe at the menu lists the disks')
    for serial in ('ZFS-E2E-A', 'ZFS-E2E-B'):
        check.contains(picked, f'serial {serial},', f'the list names disk {serial}')
    for line in (f'{COPY}: fenced copy of {BE}', f'{BE}: working copy of {COPY}'):
        check.contains(picked, line, 'the list names each side of the pair with its role')
    for pool in ('e2ea', 'e2eb'):
        check(re.search(rf'(?m)^\s+pool {pool} \(', picked) is not None, f'the list names pool {pool}')
    check.contains(menu.step('pick-cancel').out, 'Cancelled; nothing changed.', 'Enter cancels the wipe')
    booted = envelope(check, menu.step('booted-preview'), 'preview',
                      f"deploy --empty without --efi in the menu ({menu.step('booted-preview-err').out[-300:]})")
    origin = booted.get('result', {}).get('booted', {})
    b_partuuid = [((esp.get('target') or {}).get('partition') or {}).get('partition_uuid') for esp in b_esps]
    check.equal([origin.get('partition_uuid')], b_partuuid, "the loader comes from B's ESP, which the menu booted")
    check(origin.get('image', '').upper() in ('\\EFI\\BOOT\\BOOTX64.EFI', '\\EFI\\ZBOOT\\ZBOOT.EFI'),
          f"the loader is the file firmware loaded from B's ESP: {origin.get('image')!r}")
    artifacts = booted.get('result', {}).get('deploy', {}).get('artifacts', {})
    check.equal((artifacts.get('sha256'), artifacts.get('efi')), (shipped, f'/run/zboot/loader/{shipped}.efi'),
                'the plan installs a RAM copy of that loader, named and bound by its SHA-256')
    check(re.search(r'(?m)^\s*\d+: ' + re.escape(BE) + r' \[default\]', listing) is not None,
          f'the menu lists {BE} as the boot default')
    check.contains(menu.step('boot').out, 'ZBOOT_HANDOFF_LOAD', 'the menu loads the boot default')
    target = ev.stage(3)
    args = target.step('cmdline').out.split()
    check.equal([a for a in args if a.startswith('root=')], [f'root=ZFS={BE}'], "the menu hands over to A's BE")
    check(f'spl.spl_hostid=0x{HOSTID}' in args, f'the BE boots under the adopted hostid: {args}')
    handed = target.observe('target')
    check.equal(pair_id(check, handed, 'after the menu'), new, 'the menu leaves the pair as the sync made it')
    check.equal(sorted(handed.holds), sorted(after.holds), 'the menu changes no hold')
    for pool in ('e2ea', 'e2eb'):
        check.equal(handed.pools.get(pool, {}).get('readonly'), 'on', f'{pool} imported read-only in the target')
    check.equal(json.loads(prop(handed, COPY, 'zboot:pair')).get('role'), 'secondary', 'the copy stays fenced')
