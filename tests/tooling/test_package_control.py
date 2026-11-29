#!/usr/bin/env python3
"""The package's control fields that let it install over earlier shapes.

Hosts installed before the single `zboot` package carry four: zboot, zsnap,
zctl and zboot-probe-signatures. This package ships `/usr/bin/zsnap` and
`/usr/sbin/zboot-probe-signatures`, so without `Replaces` dpkg refuses to
overwrite them and rolls the upgrade back.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
CONTROL = ROOT / 'dist/deb/control'


def fields(text):
    found = {}
    for line in text.splitlines():
        if line[:1] in (' ', '\t'):
            continue
        key, _, value = line.partition(':')
        found[key] = value.strip()
    return found


def names(value):
    return [entry.split('(')[0].strip() for entry in value.split(',') if entry.strip()]


class Control(unittest.TestCase):
    def setUp(self):
        self.fields = fields(CONTROL.read_text())

    def test_it_replaces_the_earlier_per_tool_packages(self):
        self.assertEqual(names(self.fields.get('Replaces', '')),
                         ['zctl', 'zsnap', 'zboot-probe-signatures'])

    def test_it_neither_conflicts_with_nor_breaks_them(self):
        # zsnap and zboot-probe-signatures disappear once zboot owns all their
        # files; zctl stays installed for its own retirement step, which a
        # Conflicts would preempt by removing it during this install.
        for field in ('Conflicts', 'Breaks'):
            self.assertNotIn(field, self.fields)


if __name__ == '__main__':
    unittest.main()
