//! What a whole disk holds, in host terms: its pools and their boot
//! environments, the pairs with a side there, its ESPs with their loaders and
//! other filesystems. The disk choice lists it for every disk, and an erase
//! plan states it as what the erase loses. It is shown only; no token binds it.
use crate::device::{Block, Landscape};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use zfs_tools::engine::{
    escape_display as shown,
    management::{PAIR_PROPERTY, PairRecord, Role},
    state::NativeState,
};

/// The imported ZFS state, as far as the disk description needs it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Pools {
    /// Imported pools by GUID: name, read-only, dataset count and BEs.
    pub imported: BTreeMap<u64, Imported>,
    /// Every local pair record seen, once per pair id and side.
    pub pairs: Vec<PairRecord>,
    /// Why the imported state could not be read. No pool is then known to be
    /// imported or not, and no pair is known.
    pub unread: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Imported {
    pub name: String,
    pub readonly: bool,
    pub datasets: usize,
    pub boot_environments: Vec<String>,
}

impl Pools {
    pub(crate) fn from_state(state: &NativeState) -> Self {
        let roots = crate::boot_environment::roots(state);
        let imported = state
            .inspection
            .pools
            .iter()
            .map(|pool| {
                let within = |name: &str| {
                    name == pool.name
                        || name
                            .strip_prefix(pool.name.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                };
                let readonly = state
                    .pool_properties
                    .get(&pool.name)
                    .and_then(|properties| properties.get("readonly"))
                    .is_some_and(|property| property.value == "on");
                (
                    pool.guid.get(),
                    Imported {
                        name: pool.name.clone(),
                        readonly,
                        datasets: state
                            .inspection
                            .datasets
                            .iter()
                            .filter(|dataset| within(&dataset.name))
                            .count(),
                        boot_environments: roots
                            .iter()
                            .filter(|dataset| within(&dataset.name))
                            .map(|dataset| dataset.name.clone())
                            .collect(),
                    },
                )
            })
            .collect();
        let pairs = state
            .dataset_properties
            .values()
            .filter_map(|properties| properties.get(PAIR_PROPERTY))
            .filter(|property| property.source == "local")
            .filter_map(|property| PairRecord::parse(&property.value).ok())
            .collect();
        Self {
            imported,
            pairs,
            unread: None,
        }
    }
}

/// Whether a pool on the disk is imported, as far as could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PoolState {
    Imported(Imported),
    NotImported,
    /// The imported state could not be read.
    Unknown,
}

/// One thing on a disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item {
    /// A pool member: the pool's name, and the pool when imported.
    Pool {
        partition: String,
        name: String,
        state: PoolState,
    },
    /// The disk holds a pool, and the pairs could not be read.
    PairsUnread { reason: String },
    /// A pair with a side in a pool on this disk. `here` is that side; the
    /// other side is in a pool on this disk too only when `both`.
    Pair {
        here: String,
        role: Role,
        other: String,
        both: bool,
    },
    /// An ESP, with its loader when it was looked at.
    Esp {
        partition: String,
        loader: Option<String>,
    },
    /// Any other filesystem, or a partition with none.
    Other { partition: String, what: String },
    /// Something on the disk is mounted.
    Mounted { partition: String, at: Vec<String> },
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Primary => "working copy",
        Role::Secondary => "fenced copy",
    }
}

/// What `disk` holds. `loaders` names the loader on each ESP that was
/// looked at, by partition path.
pub(crate) fn items(disk: &Block, pools: &Pools, loaders: &BTreeMap<String, String>) -> Vec<Item> {
    let mut items = Vec::new();
    let mut guids = BTreeSet::new();
    let members: Vec<&Block> = if disk.children.is_empty() && disk.fstype.is_some() {
        vec![disk]
    } else {
        disk.children.iter().collect()
    };
    for part in members {
        let mounted: Vec<String> = part.mountpoints.iter().flatten().cloned().collect();
        if part.fstype.as_deref() == Some("zfs_member") {
            let guid = part
                .uuid
                .as_deref()
                .and_then(|uuid| uuid.parse::<u64>().ok());
            if let Some(guid) = guid {
                guids.insert(guid);
            }
            let state = match guid.and_then(|guid| pools.imported.get(&guid)) {
                Some(pool) => PoolState::Imported(pool.clone()),
                None if pools.unread.is_some() => PoolState::Unknown,
                None => PoolState::NotImported,
            };
            items.push(Item::Pool {
                partition: part.path.clone(),
                name: match &state {
                    PoolState::Imported(pool) => pool.name.clone(),
                    _ => part.label.clone().unwrap_or_else(|| "with no name".into()),
                },
                state,
            });
        } else if part
            .parttype
            .as_deref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case(crate::deploy::layout::ESP_TYPE))
        {
            items.push(Item::Esp {
                partition: part.path.clone(),
                loader: loaders.get(&part.path).cloned(),
            });
        } else {
            let what = match (&part.fstype, &part.label) {
                (Some(kind), Some(label)) => format!("{kind} labelled {label}"),
                (Some(kind), None) => kind.clone(),
                (None, _) => "no filesystem".into(),
            };
            items.push(Item::Other {
                partition: part.path.clone(),
                what,
            });
        }
        if !mounted.is_empty() {
            items.push(Item::Mounted {
                partition: part.path.clone(),
                at: mounted,
            });
        }
    }
    if let Some(reason) = &pools.unread
        && items.iter().any(|item| matches!(item, Item::Pool { .. }))
    {
        items.push(Item::PairsUnread {
            reason: reason.clone(),
        });
    }
    let mut seen = BTreeSet::new();
    let on_disk = |side: &zfs_tools::engine::management::Endpoint| {
        guids.contains(&side.identity.pool_guid.get())
    };
    for record in &pools.pairs {
        let (here, other, role) = if on_disk(&record.endpoint) {
            (&record.endpoint, &record.peer, record.role)
        } else if on_disk(&record.peer) {
            (&record.peer, &record.endpoint, record.role.opposite())
        } else {
            continue;
        };
        if !seen.insert((record.pair_id.clone(), here.name.clone())) {
            continue;
        }
        items.push(Item::Pair {
            here: here.name.clone(),
            role,
            other: other.name.clone(),
            both: on_disk(other),
        });
    }
    items
}

fn pool_line(name: &str, state: &PoolState) -> String {
    match state {
        PoolState::NotImported => format!(
            "pool {} (not imported: only pairs recorded in an imported pool are shown)",
            shown(name)
        ),
        PoolState::Unknown => format!("pool {} (pool state could not be read)", shown(name)),
        PoolState::Imported(pool) => {
            let mut line = format!(
                "pool {} ({}): {} dataset{}",
                shown(name),
                if pool.readonly {
                    "imported read-only"
                } else {
                    "imported"
                },
                pool.datasets,
                if pool.datasets == 1 { "" } else { "s" }
            );
            match pool.boot_environments.as_slice() {
                [] => {}
                [one] => line.push_str(&format!("; boot environment {}", shown(one))),
                many => line.push_str(&format!(
                    "; boot environments {}",
                    many.iter()
                        .map(|be| shown(be))
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
            }
            line
        }
    }
}

fn pairs_unread_line(reason: &str) -> String {
    format!(
        "any pair with a side on this disk is not shown: the pool state could not be read ({})",
        shown(reason)
    )
}

fn esp_line(partition: &str, loader: &Option<String>) -> String {
    match loader {
        Some(loader) => format!("ESP {}: {}", shown(partition), shown(loader)),
        None => format!("ESP {}", shown(partition)),
    }
}

/// The lines the disk choice shows under a disk.
pub(crate) fn describe(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            Item::Pool { name, state, .. } => pool_line(name, state),
            Item::PairsUnread { reason } => pairs_unread_line(reason),
            Item::Pair {
                here, role, other, ..
            } => format!("{}: {} of {}", shown(here), role_name(*role), shown(other)),
            Item::Esp { partition, loader } => esp_line(partition, loader),
            Item::Other { partition, what } => format!("{} {}", shown(partition), shown(what)),
            Item::Mounted { partition, at } => format!(
                "{} is mounted at {}",
                shown(partition),
                at.iter()
                    .map(|path| shown(path))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })
        .collect()
}

/// The lines an erase plan shows: what is lost with the disk, and what
/// becomes of each pair with a side on it, once per pair whichever of its
/// records were seen.
pub(crate) fn losses(items: &[Item]) -> Vec<String> {
    let mut pairs = BTreeSet::new();
    items
        .iter()
        .filter(|item| match item {
            Item::Pair { here, other, .. } => pairs.insert((here.min(other), here.max(other))),
            _ => true,
        })
        .filter_map(|item| match item {
            Item::Pool { name, state, .. } => Some(pool_line(name, state)),
            Item::PairsUnread { reason } => Some(pairs_unread_line(reason)),
            Item::Pair {
                here,
                role,
                other,
                both: false,
            } => Some(format!(
                "the pair of {} ({}, erased) and {} ends; {} keeps its pair record until `zboot unpair {}`",
                shown(here),
                role_name(*role),
                shown(other),
                shown(other),
                shown(other)
            )),
            Item::Pair {
                here, other, both: true, ..
            } => Some(format!(
                "the pair of {} and {}, both on this disk",
                shown(here.min(other)),
                shown(here.max(other))
            )),
            Item::Mounted { .. } => None,
            Item::Esp { partition, loader } => Some(esp_line(partition, loader)),
            Item::Other { partition, what } => Some(format!("{} {}", shown(partition), shown(what))),
        })
        .collect()
}

/// The loader on an ESP, in words.
pub(crate) fn loader_words(loaders: &[crate::esp::Loader]) -> String {
    use crate::esp::LoaderOwner;
    let owners: Vec<_> = loaders.iter().filter_map(|loader| loader.owner).collect();
    if owners.contains(&LoaderOwner::Zboot) {
        "zboot's loader".into()
    } else if owners.contains(&LoaderOwner::Other) {
        "another system's loader".into()
    } else {
        "no loader".into()
    }
}

/// The imported state now. When it cannot be read, the description names
/// pools without saying whether they are imported, and says pairs are not
/// shown.
pub(crate) fn observe_pools() -> Pools {
    match zfs_tools::engine::state::observe() {
        Ok(state) => Pools::from_state(&state),
        Err(error) => Pools {
            unread: Some(error.to_string()),
            ..Pools::default()
        },
    }
}

/// An ESP's loader in words, marked when it is the ESP `booted_from` (this
/// boot's LoaderDevicePartUUID, in the boot menu).
fn esp_loader(words: String, partuuid: Option<&str>, booted_from: Option<&str>) -> String {
    match (partuuid, booted_from) {
        (Some(esp), Some(booted)) if esp.eq_ignore_ascii_case(booted) => {
            format!("{words}; this menu was booted from it")
        }
        _ => words,
    }
}

/// The ESPs among `disk`'s partitions.
fn esp_partitions(disk: &Block) -> impl Iterator<Item = &Block> {
    disk.children.iter().filter(|part| {
        part.parttype
            .as_deref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case(crate::deploy::layout::ESP_TYPE))
    })
}

/// In the boot menu, the PARTUUID of the ESP this boot came from, as this
/// boot recorded it; elsewhere, or when it cannot be read, none.
fn booted_from() -> Option<String> {
    if crate::cli::access::Env::detect() == crate::cli::access::Env::Uki {
        crate::remote_access::loader_partuuid().ok().flatten()
    } else {
        None
    }
}

/// The loader on each ESP of `disks`, in words, by partition path, for the
/// disk choice. Each ESP is mounted read-only to look. In the boot menu, the
/// ESP it was booted from says so.
pub(crate) fn observe_loaders<'a>(
    disks: impl IntoIterator<Item = &'a Block>,
) -> BTreeMap<String, String> {
    let booted_from = booted_from();
    let mut loaders = BTreeMap::new();
    for disk in disks {
        for part in esp_partitions(disk) {
            let words = match crate::esp::inspect_loaders(&part.path, None) {
                Ok(found) => loader_words(&found.loaders),
                Err(error) => format!("loader unreadable ({error})"),
            };
            loaders.insert(
                part.path.clone(),
                esp_loader(words, part.partuuid.as_deref(), booted_from.as_deref()),
            );
        }
    }
    loaders
}

/// For an erase plan: the ESP of `disk` this menu was booted from, by
/// partition path. No ESP is mounted. A plan runs without the writer lock,
/// and a mount made between another zboot's erase steps would stop that
/// erase part-way.
fn booted_marks(disk: &Block, booted_from: Option<&str>) -> BTreeMap<String, String> {
    esp_partitions(disk)
        .filter(|part| {
            matches!(
                (part.partuuid.as_deref(), booted_from),
                (Some(esp), Some(booted)) if esp.eq_ignore_ascii_case(booted)
            )
        })
        .map(|part| {
            (
                part.path.clone(),
                "this menu was booted from it".to_string(),
            )
        })
        .collect()
}

/// The whole disk at `target`, a canonical path, in `landscape`.
fn find_disk(landscape: Landscape, target: &Path) -> Result<Block, String> {
    landscape
        .blockdevices
        .into_iter()
        .find(|block| block.kind == "disk" && Path::new(&block.path) == target)
        .ok_or_else(|| format!("lsblk lists no whole disk at {}", target.display()))
}

/// The one loss line when the disk could not be looked at.
fn undetermined(reason: &str) -> String {
    format!("could not be determined ({})", shown(reason))
}

/// What the disk at `path` holds now, for an erase plan. ESPs are named, not
/// mounted; in the boot menu the one it was booted from says so. When the
/// disk cannot be looked at, one line says so.
pub(crate) fn observe_losses(path: &str) -> Vec<String> {
    let disk = crate::device::observe_landscape()
        .map_err(|error| error.to_string())
        .and_then(|landscape| {
            let target = std::fs::canonicalize(path).map_err(|error| format!("{path}: {error}"))?;
            find_disk(landscape, &target)
        });
    match disk {
        Ok(disk) => losses(&items(
            &disk,
            &observe_pools(),
            &booted_marks(&disk, booted_from().as_deref()),
        )),
        Err(reason) => vec![undetermined(&reason)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zfs_tools::engine::management::{Endpoint, PairRecord};

    fn endpoint(name: &str, pool: u64) -> Endpoint {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "identity": {"pool_guid": pool.to_string(), "guid": "7", "createtxg": "1", "objsetid": "3"}
        }))
        .unwrap()
    }
    fn record(
        endpoint_name: &str,
        pool: u64,
        peer: &str,
        peer_pool: u64,
        role: Role,
    ) -> PairRecord {
        PairRecord {
            schema_version: 1,
            pair_id: "p1".into(),
            endpoint: endpoint(endpoint_name, pool),
            peer: endpoint(peer, peer_pool),
            role,
        }
    }
    fn disk(children: serde_json::Value) -> Block {
        crate::device::parse_landscape(
            &serde_json::json!({"blockdevices": [{
                "path": "/dev/vdb", "maj:min": "252:16", "type": "disk", "size": 4294967296u64,
                "log-sec": 512, "phy-sec": 512, "ro": false, "serial": "B", "wwn": null,
                "model": "disk", "fstype": null, "label": null, "uuid": null, "partuuid": null,
                "parttype": null, "ptuuid": "x", "mountpoints": [null], "children": children
            }]})
            .to_string(),
        )
        .unwrap()
        .blockdevices
        .remove(0)
    }
    fn part(
        path: &str,
        fstype: Option<&str>,
        label: Option<&str>,
        uuid: Option<&str>,
        parttype: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "path": path, "maj:min": "252:17", "type": "part", "size": 1048576u64,
            "log-sec": 512, "phy-sec": 512, "ro": false, "serial": null, "wwn": null,
            "model": null, "fstype": fstype, "label": label, "uuid": uuid, "partuuid": "p",
            "parttype": parttype, "ptuuid": "x", "mountpoints": [null]
        })
    }

    #[test]
    fn a_copy_disk_names_its_pool_boot_environment_pair_and_loader() {
        let b = disk(serde_json::json!([
            part(
                "/dev/vdb1",
                Some("vfat"),
                Some("ESP"),
                Some("ABCD-0001"),
                crate::deploy::layout::ESP_TYPE
            ),
            part(
                "/dev/vdb2",
                Some("zfs_member"),
                Some("e2eb"),
                Some("22"),
                "6a898cc3-1dd2-11b2-99a6-080020c9a6e2"
            ),
        ]));
        let mut pools = Pools::default();
        pools.imported.insert(
            22,
            Imported {
                name: "e2eb".into(),
                readonly: true,
                datasets: 3,
                boot_environments: vec!["e2eb/ROOT/os".into()],
            },
        );
        // Both records are seen; the pair is listed once for the side here.
        pools.pairs.push(record(
            "e2ea/ROOT/os",
            11,
            "e2eb/ROOT/os",
            22,
            Role::Primary,
        ));
        pools.pairs.push(record(
            "e2eb/ROOT/os",
            22,
            "e2ea/ROOT/os",
            11,
            Role::Secondary,
        ));
        let loaders = BTreeMap::from([("/dev/vdb1".to_owned(), "zboot's loader".to_owned())]);
        let found = items(&b, &pools, &loaders);
        assert_eq!(
            describe(&found),
            [
                "ESP /dev/vdb1: zboot's loader",
                "pool e2eb (imported read-only): 3 datasets; boot environment e2eb/ROOT/os",
                "e2eb/ROOT/os: fenced copy of e2ea/ROOT/os",
            ]
        );
        assert_eq!(
            losses(&found),
            [
                "ESP /dev/vdb1: zboot's loader",
                "pool e2eb (imported read-only): 3 datasets; boot environment e2eb/ROOT/os",
                "the pair of e2eb/ROOT/os (fenced copy, erased) and e2ea/ROOT/os ends; e2ea/ROOT/os keeps its pair record until `zboot unpair e2ea/ROOT/os`",
            ]
        );
    }

    #[test]
    fn an_exported_pool_is_named_and_its_pairs_found_from_the_other_side() {
        let b = disk(serde_json::json!([
            part(
                "/dev/vdb1",
                Some("zfs_member"),
                Some("e2eb"),
                Some("22"),
                "6a898cc3-1dd2-11b2-99a6-080020c9a6e2"
            ),
            part(
                "/dev/vdb2",
                None,
                None,
                None,
                "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f"
            ),
        ]));
        let mut pools = Pools::default();
        pools.pairs.push(record(
            "e2ea/ROOT/os",
            11,
            "e2eb/ROOT/os",
            22,
            Role::Primary,
        ));
        let found = items(&b, &pools, &BTreeMap::new());
        assert_eq!(
            describe(&found),
            [
                "pool e2eb (not imported: only pairs recorded in an imported pool are shown)",
                "/dev/vdb2 no filesystem",
                "e2eb/ROOT/os: fenced copy of e2ea/ROOT/os",
            ]
        );
        assert_eq!(
            losses(&found)[2],
            "the pair of e2eb/ROOT/os (fenced copy, erased) and e2ea/ROOT/os ends; e2ea/ROOT/os keeps its pair record until `zboot unpair e2ea/ROOT/os`"
        );
        // A disk with neither side of a pair lists none.
        let other = disk(serde_json::json!([part(
            "/dev/vdc1",
            Some("ext4"),
            Some("data"),
            Some("u"),
            "0fc63daf-8483-4772-8e79-3d69d8477de4"
        )]));
        assert_eq!(
            describe(&items(&other, &pools, &BTreeMap::new())),
            ["/dev/vdc1 ext4 labelled data"]
        );
    }

    fn two_pools() -> Block {
        disk(serde_json::json!([
            part(
                "/dev/vdb1",
                Some("zfs_member"),
                Some("e2ea"),
                Some("11"),
                "6a898cc3-1dd2-11b2-99a6-080020c9a6e2"
            ),
            part(
                "/dev/vdb2",
                Some("zfs_member"),
                Some("e2eb"),
                Some("22"),
                "6a898cc3-1dd2-11b2-99a6-080020c9a6e2"
            ),
        ]))
    }

    #[test]
    fn a_pair_on_the_disk_is_lost_once_whichever_records_were_seen() {
        let b = two_pools();
        let both = "the pair of e2ea/ROOT/os and e2eb/ROOT/os, both on this disk";
        let a_side = record("e2ea/ROOT/os", 11, "e2eb/ROOT/os", 22, Role::Primary);
        let b_side = record("e2eb/ROOT/os", 22, "e2ea/ROOT/os", 11, Role::Secondary);
        for seen in [
            vec![a_side.clone(), b_side.clone()],
            vec![b_side.clone(), a_side.clone()],
            // Only e2eb is imported: its record alone is seen.
            vec![b_side.clone()],
            vec![a_side.clone()],
        ] {
            let mut pools = Pools::default();
            pools.imported.insert(
                22,
                Imported {
                    name: "e2eb".into(),
                    ..Imported::default()
                },
            );
            pools.pairs = seen;
            let lost = losses(&items(&b, &pools, &BTreeMap::new()));
            assert_eq!(
                lost.iter()
                    .filter(|line| line.contains("the pair of"))
                    .collect::<Vec<_>>(),
                [both],
                "{lost:?}"
            );
        }
        // One side here, its pool not imported: the other side's record
        // still names the pair, once.
        let one = disk(serde_json::json!([part(
            "/dev/vdb1",
            Some("zfs_member"),
            Some("e2eb"),
            Some("22"),
            "6a898cc3-1dd2-11b2-99a6-080020c9a6e2"
        )]));
        let pools = Pools {
            pairs: vec![a_side.clone(), a_side],
            ..Pools::default()
        };
        let lost = losses(&items(&one, &pools, &BTreeMap::new()));
        assert_eq!(
            lost,
            [
                "pool e2eb (not imported: only pairs recorded in an imported pool are shown)",
                "the pair of e2eb/ROOT/os (fenced copy, erased) and e2ea/ROOT/os ends; e2ea/ROOT/os keeps its pair record until `zboot unpair e2ea/ROOT/os`",
            ]
        );
    }

    #[test]
    fn what_could_not_be_read_is_said_not_left_out() {
        // The pool state: no pool is called not imported, and pairs are
        // said to be unknown.
        let pools = Pools {
            unread: Some("zfs list failed".into()),
            ..Pools::default()
        };
        let found = items(&two_pools(), &pools, &BTreeMap::new());
        let expected = [
            "pool e2ea (pool state could not be read)",
            "pool e2eb (pool state could not be read)",
            "any pair with a side on this disk is not shown: the pool state could not be read (zfs list failed)",
        ];
        assert_eq!(losses(&found), expected);
        assert_eq!(describe(&found), expected);
        // A disk with no pool has no pair to miss.
        let plain = disk(serde_json::json!([part(
            "/dev/vdb1",
            Some("ext4"),
            None,
            Some("u"),
            "0fc63daf-8483-4772-8e79-3d69d8477de4"
        )]));
        assert_eq!(
            losses(&items(&plain, &pools, &BTreeMap::new())),
            ["/dev/vdb1 ext4"]
        );
        // The disk itself: one line, so the heading stays.
        let landscape = crate::device::Landscape {
            blockdevices: vec![two_pools()],
        };
        let reason = find_disk(landscape.clone(), Path::new("/dev/sdz")).unwrap_err();
        assert_eq!(reason, "lsblk lists no whole disk at /dev/sdz");
        assert_eq!(
            crate::device::describe_losses(&[undetermined(&reason)]),
            "  Loses:  could not be determined (lsblk lists no whole disk at /dev/sdz)\n"
        );
        assert_eq!(
            find_disk(landscape, Path::new("/dev/vdb")).unwrap().path,
            "/dev/vdb"
        );
    }

    #[test]
    fn an_esp_says_its_loader_and_whether_the_menu_came_from_it() {
        let b = disk(serde_json::json!([part(
            "/dev/vdb1",
            Some("vfat"),
            None,
            Some("ABCD-0001"),
            crate::deploy::layout::ESP_TYPE
        )]));
        let uuid = "12345678-1234-1234-1234-123456789abc";
        let words = esp_loader(
            "zboot's loader".into(),
            Some(uuid),
            Some(&uuid.to_uppercase()),
        );
        assert_eq!(words, "zboot's loader; this menu was booted from it");
        for (partuuid, booted) in [
            (Some(uuid), None),
            (Some(uuid), Some("other")),
            (None, Some(uuid)),
        ] {
            assert_eq!(
                esp_loader("no loader".into(), partuuid, booted),
                "no loader"
            );
        }
        let loaders = BTreeMap::from([("/dev/vdb1".to_owned(), words)]);
        assert_eq!(
            losses(&items(&b, &Pools::default(), &loaders)),
            ["ESP /dev/vdb1: zboot's loader; this menu was booted from it"]
        );
        let unreadable = BTreeMap::from([(
            "/dev/vdb1".to_owned(),
            "loader unreadable (mount failed)".to_owned(),
        )]);
        assert_eq!(
            losses(&items(&b, &Pools::default(), &unreadable)),
            ["ESP /dev/vdb1: loader unreadable (mount failed)"]
        );
    }

    #[test]
    fn a_plan_names_its_esps_without_reading_them() {
        let b = disk(serde_json::json!([
            part(
                "/dev/vdb1",
                Some("vfat"),
                None,
                Some("ABCD-0001"),
                crate::deploy::layout::ESP_TYPE
            ),
            part(
                "/dev/vdb2",
                Some("zfs_member"),
                Some("e2eb"),
                Some("22"),
                "6a898cc3-1dd2-11b2-99a6-080020c9a6e2"
            ),
        ]));
        assert_eq!(
            losses(&items(&b, &Pools::default(), &booted_marks(&b, None))),
            [
                "ESP /dev/vdb1",
                "pool e2eb (not imported: only pairs recorded in an imported pool are shown)",
            ]
        );
        assert_eq!(
            losses(&items(&b, &Pools::default(), &booted_marks(&b, Some("P"))))[0],
            "ESP /dev/vdb1: this menu was booted from it"
        );
        assert!(booted_marks(&b, Some("other")).is_empty());
    }
}
