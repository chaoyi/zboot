use super::{
    grammar::Consent,
    run::{
        Incomplete, Invocation, applied_operation, consent_to, dialogue, json_response, lossless,
    },
};

pub(super) fn rollback_command(
    target: String,
    consent: Consent,
    inv: &mut Invocation,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tree::rollback;
    let Some((plan, token)) = consent_to(
        inv,
        consent,
        || Ok(rollback::plan(&target)?),
        rollback::consent,
        rollback::describe,
        rollback::typed,
    )?
    else {
        return Ok(());
    };
    let outcome = rollback::execute(&plan, &token, &mut dialogue(inv.json))?;
    if !inv.json {
        println!(
            "Rolled back {} to @{}; destroyed {} newer snapshot(s).",
            zfs_tools::engine::escape_display(&outcome.root.name),
            zfs_tools::engine::escape_display(&outcome.snapshot),
            outcome.destroyed.len()
        );
    }
    let id = outcome.operation_id.clone();
    applied_operation(inv, Some(token), Some(&id), outcome.complete, outcome)
}
pub(super) fn drop_command(
    targets: Vec<String>,
    consent: Consent,
    inv: &mut Invocation,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tree::discard;
    let Some((plan, token)) = consent_to(
        inv,
        consent,
        || Ok(discard::plan(&targets)?),
        discard::consent,
        discard::describe,
        discard::typed,
    )?
    else {
        return Ok(());
    };
    let outcome = discard::execute(&plan, &token, &mut dialogue(inv.json))?;
    if !inv.json {
        println!(
            "Dropped {}; destroyed {} dataset(s) and snapshot(s).",
            plan.summary,
            outcome.destroyed.len()
        );
    }
    let id = outcome.operation_id.clone();
    applied_operation(inv, Some(token), Some(&id), outcome.complete, outcome)
}
pub(super) fn rename_command(
    source: String,
    destination: String,
    dry_run: bool,
    inv: &mut Invocation,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tree::rename;
    let Some(plan) = lossless(
        inv,
        dry_run,
        || Ok(rename::plan(&source, &destination)?),
        rename::describe,
    )?
    else {
        return Ok(());
    };
    let outcome = rename::execute(&plan, &mut dialogue(inv.json))?;
    if !inv.json {
        println!(
            "Renamed {} to {}.",
            zfs_tools::engine::escape_display(&source),
            zfs_tools::engine::escape_display(&destination)
        );
    }
    let id = outcome.operation_id.clone();
    applied_operation(inv, None, Some(&id), outcome.complete, outcome)
}
pub(super) fn fork_command(
    source: String,
    destination: String,
    boot: bool,
    dry_run: bool,
    inv: &mut Invocation,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::tree::fork;
    // As for `snapshot`: the dry run and the fork say alike, once, that the
    // source's peer was not seen.
    let noted = std::cell::Cell::new(false);
    let Some(plan) = lossless(
        inv,
        dry_run,
        || {
            let plan = if source.contains('@') {
                fork::plan(&source, &destination)?
            } else {
                fork::plan_running(&source, &destination)?
            };
            let plan = fork::with_boot(&mut crate::tree::Native, plan, boot)?;
            if let Some(line) = fork_note_once(&noted, &plan) {
                eprintln!("zboot: {line}");
            }
            Ok(plan)
        },
        fork::describe,
    )?
    else {
        return Ok(());
    };
    let outcome = fork::execute(&plan, &mut dialogue(inv.json))?;
    if !inv.json {
        println!(
            "Forked {} as {}.",
            zfs_tools::engine::escape_display(&outcome.source_snapshot),
            zfs_tools::engine::escape_display(&destination)
        );
    }
    if !inv.json && outcome.boot_once {
        println!(
            "Selected {} for the next automatic boot.",
            zfs_tools::engine::escape_display(&destination)
        );
    }
    let id = outcome.operation_id.clone();
    applied_operation(inv, None, Some(&id), outcome.complete, outcome)
}
fn default_snapshot_name(now: std::time::SystemTime) -> String {
    crate::tree::snapshot_name("zboot", now)
}

pub(super) fn default(
    dataset: Option<String>,
    once: bool,
    clear_once: bool,
    dry_run: bool,
    inv: &mut Invocation,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(dataset) = dataset else {
        let state = zfs_tools::engine::state::observe()?;
        let defaults: Vec<_> = state
            .pool_properties
            .values()
            .filter_map(|properties| properties.get("bootfs"))
            .filter(|property| !property.value.is_empty() && property.value != "-")
            .map(|property| property.value.clone())
            .collect();
        if inv.json {
            return json_response(
                inv,
                crate::consent::Envelope::new(crate::consent::Outcome::Applied, None, defaults),
            );
        }
        match defaults.as_slice() {
            [] => println!("No boot default."),
            [dataset] => println!("{}", zfs_tools::engine::escape_display(dataset)),
            _ => {
                println!("More than one boot default.");
                for dataset in defaults {
                    println!("  {}", zfs_tools::engine::escape_display(&dataset));
                }
            }
        }
        return Ok(());
    };
    if once || clear_once {
        use crate::boot_support::once;
        let Some(plan) = lossless(
            inv,
            dry_run,
            || Ok(once::plan(&dataset, clear_once)?),
            once::describe,
        )?
        else {
            return Ok(());
        };
        once::execute(&plan)?;
        if !inv.json {
            print!("{}", once::describe(&plan));
        }
        return applied_operation(inv, None, None, true, plan);
    }
    let Some(plan) = lossless(
        inv,
        dry_run,
        || Ok(crate::boot_support::default::plan(&dataset)?),
        |_| {
            format!(
                "Select {} as the host boot default.\n",
                zfs_tools::engine::escape_display(&dataset)
            )
        },
    )?
    else {
        return Ok(());
    };
    let result = crate::boot_support::default::execute(&plan)?;
    if !inv.json {
        println!(
            "Default selection {} {}.",
            zfs_tools::engine::escape_display(&dataset),
            if result.complete {
                "verified"
            } else {
                "incomplete"
            }
        );
        if let Some(detail) = &result.detail {
            println!("{}", zfs_tools::engine::escape_display(detail));
        }
    }
    applied_operation(inv, None, None, result.complete, result)
}

pub(super) fn cmdline(
    dataset: String,
    set: Option<String>,
    clear: bool,
    dry_run: bool,
    inv: &mut Invocation,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(value) = set.or(clear.then(String::new)) {
        let Some(plan) = lossless(
            inv,
            dry_run,
            || Ok(crate::boot_support::cmdline_plan(&dataset, &value)?),
            |_| {
                format!(
                    "Set kernel additions for {} to {:?}.\n",
                    zfs_tools::engine::escape_display(&dataset),
                    zfs_tools::engine::escape_display(&value)
                )
            },
        )?
        else {
            return Ok(());
        };
        let result = crate::boot_support::apply_cmdline(&plan)?;
        if !inv.json {
            println!(
                "Kernel argument update for {} {}.",
                zfs_tools::engine::escape_display(&dataset),
                if result.complete {
                    "verified"
                } else {
                    "incomplete"
                }
            );
            if let Some(detail) = &result.detail {
                println!("{}", zfs_tools::engine::escape_display(detail));
            }
        }
        applied_operation(inv, None, None, result.complete, result)
    } else {
        let result = crate::boot_support::saved_cmdline(&dataset)?;
        if inv.json {
            json_response(
                inv,
                crate::consent::Envelope::new(crate::consent::Outcome::Applied, None, result),
            )
        } else {
            println!(
                "{}",
                zfs_tools::engine::escape_display(
                    result
                        .as_ref()
                        .map_or("", |property| property.value.as_str())
                )
            );
            Ok(())
        }
    }
}

pub(super) fn chroot(
    dataset: String,
    command: Vec<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let code = crate::maintenance::chroot(&dataset, &command)?;
    if code != 0 {
        return Err(Box::new(crate::maintenance::CommandExit(code)));
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct SnapshotGroup {
    name: Option<String>,
    scope: zfs_tools::engine::operation::SnapshotScope,
}
pub(super) fn snapshot_plan(
    state: &zfs_tools::engine::state::NativeState,
    targets: &[String],
) -> Result<Vec<SnapshotGroup>, zfs_tools::engine::Error> {
    let mut groups = std::collections::BTreeMap::<Option<String>, Vec<String>>::new();
    for target in targets {
        let (dataset, name) = match target.split_once('@') {
            Some((dataset, name)) => (dataset, Some(name.to_owned())),
            None => (target.as_str(), None),
        };
        groups.entry(name).or_default().push(dataset.to_owned());
    }
    groups
        .into_iter()
        .map(|(name, roots)| {
            // A pair's working copy is snapshotted with its peer's pool not
            // imported, on its own side's evidence ([why](DESIGN.md#pairs)).
            let scope = zfs_tools::engine::operation::SnapshotScope::plan_allowing_absent_peers(
                &state.inspection,
                &state.dataset_properties,
                &state.pool_properties,
                &roots,
            )?;
            if let Some(name) = &name {
                zfs_tools::engine::validate_snapshot_name(&format!("validation/point@{name}"))?;
                if scope.datasets().iter().any(|dataset| {
                    state
                        .inspection
                        .snapshots
                        .as_ref()
                        .is_some_and(|snapshots| {
                            snapshots
                                .iter()
                                .any(|snapshot| snapshot.name == format!("{}@{name}", dataset.name))
                        })
                }) {
                    return Err(zfs_tools::engine::Error::Refused(format!(
                        "capture name already exists in the selected scope: @{name}"
                    )));
                }
            }
            Ok(SnapshotGroup { name, scope })
        })
        .collect()
}

/// One line per pair whose working copy the plan snapshots without its peer.
/// It says only what was seen: whether the pair still stands is unknown
/// until the peer's pool is imported (it may have been taken over there).
fn peers_not_seen(groups: &[SnapshotGroup]) -> Vec<String> {
    let pairs: std::collections::BTreeSet<_> = groups
        .iter()
        .flat_map(|group| group.scope.peers_not_seen())
        .collect();
    pairs
        .into_iter()
        .map(|pair| format!("{}; the snapshot is of this side only.", not_checked(pair)))
        .collect()
}

/// What `snapshot` and `fork` say of a pair whose peer they did not see.
fn not_checked(pair: &zfs_tools::engine::operation::PeerNotSeen) -> String {
    format!(
        "the peer {} of {} was not seen: its pool is not imported, so the pair was not checked",
        zfs_tools::engine::escape_display(&pair.peer),
        zfs_tools::engine::escape_display(&pair.working_copy)
    )
}

/// The line `fork` says when its source's peer was not seen, the first time
/// only: `lossless` may plan twice.
fn fork_note_once(
    noted: &std::cell::Cell<bool>,
    plan: &crate::tree::fork::ForkPlan,
) -> Option<String> {
    let pair = plan.peer_not_seen.as_ref()?;
    (!noted.replace(true)).then(|| format!("{}.", not_checked(pair)))
}

/// [`peers_not_seen`] the first time it has lines: `lossless` may plan
/// twice, and the run says it once.
fn note_once(noted: &std::cell::Cell<bool>, groups: &[SnapshotGroup]) -> Vec<String> {
    if noted.get() {
        return Vec::new();
    }
    let lines = peers_not_seen(groups);
    noted.set(!lines.is_empty());
    lines
}

pub(super) fn snapshot(
    datasets: Vec<String>,
    dry_run: bool,
    inv: &mut Invocation,
) -> Result<(), Box<dyn std::error::Error>> {
    // The dry run and the snapshot plan alike, and say alike on stderr what
    // they could not see; a run that plans more than once says it once.
    let noted = std::cell::Cell::new(false);
    let Some(groups) = lossless(
        inv,
        dry_run,
        || {
            let groups = snapshot_plan(&zfs_tools::engine::state::observe()?, &datasets)?;
            for line in note_once(&noted, &groups) {
                eprintln!("zboot: {line}");
            }
            Ok(groups)
        },
        |groups| {
            let mut text = String::new();
            for group in groups {
                text.push_str(&format!(
                    "Capture {} as {}.\n",
                    group.scope.roots().join(", "),
                    group.name.as_deref().unwrap_or("a generated snapshot name")
                ));
            }
            text
        },
    )?
    else {
        return Ok(());
    };
    let generated = default_snapshot_name(std::time::SystemTime::now());
    let mut outcomes = Vec::new();
    for group in groups {
        let name = group.name.as_deref().unwrap_or(&generated);
        let id = uuid::Uuid::new_v4().to_string();
        let outcome = match zfs_tools::engine::capture::capture_prepared(&group.scope, name, &id) {
            Ok(outcome) => outcome,
            Err(error) => {
                if inv.json && !outcomes.is_empty() {
                    json_response(
                        inv,
                        crate::consent::Envelope::new(
                            crate::consent::Outcome::Partial,
                            None,
                            &outcomes,
                        ),
                    )?;
                }
                return Err(error.into());
            }
        };
        let complete = outcome.status() == zfs_tools::CaptureStatus::Complete;
        if !inv.json {
            for point in outcome.points() {
                println!(
                    "Captured {}  guid={}",
                    zfs_tools::engine::escape_display(&point.name),
                    point.identity.guid
                );
            }
            for name in outcome.missing() {
                println!("Unverified {}", zfs_tools::engine::escape_display(name));
            }
        }
        let detail = outcome.detail().map(str::to_owned);
        outcomes.push(outcome);
        if !complete {
            if inv.json {
                json_response(
                    inv,
                    crate::consent::Envelope::new(
                        crate::consent::Outcome::Partial,
                        None,
                        &outcomes,
                    ),
                )?;
            }
            return Err(Incomplete(format!(
                "capture {id} needs inspection. {}",
                detail
                    .as_deref()
                    .unwrap_or("one or more points are missing")
            ))
            .into());
        }
    }
    if inv.json {
        json_response(
            inv,
            crate::consent::Envelope::new(crate::consent::Outcome::Applied, None, outcomes),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_groups_bind_explicit_names_and_generate_nothing_in_preview() {
        let mut fake = crate::tree::fake::Fake::new();
        fake.create("a/data");
        fake.create("a/data/child");
        fake.create("a/other");
        let state = crate::tree::Backend::observe(&mut fake).unwrap();
        let targets = vec!["a/data@before".into(), "a/other@after".into()];
        let first = snapshot_plan(&state, &targets).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].name.as_deref(), Some("after"));
        assert_eq!(first[1].scope.datasets().len(), 2);
        let generated = snapshot_plan(&state, &["a/data".into()]).unwrap();
        assert!(generated[0].name.is_none());
        assert_eq!(
            generated,
            snapshot_plan(&state, &["a/data".into()]).unwrap()
        );
        assert_eq!(fake.writes, 0);
        fake.snap("a/data@before");
        let state = crate::tree::Backend::observe(&mut fake).unwrap();
        assert!(snapshot_plan(&state, &targets).is_err());
    }

    /// With the copy's pool exported, `snapshot` of the working copy plans,
    /// and its dry run (`--json` included) and its run say which peer they
    /// did not see; with the pool imported, nothing is said.
    #[test]
    fn snapshot_of_a_working_copy_whose_peer_pool_is_exported_is_planned_and_noted() {
        use zfs_tools::engine::management::{Endpoint, PAIR_PROPERTY, PairRecord, Role};
        let mut fake = crate::tree::fake::Fake::new();
        for name in ["a/data", "a/data/child", "b/data"] {
            fake.create(name);
        }
        let endpoint = |name: &str| Endpoint {
            name: name.into(),
            identity: fake.identity(name),
        };
        let record = PairRecord {
            schema_version: 1,
            pair_id: "11111111-1111-4111-8111-111111111111".into(),
            endpoint: endpoint("a/data"),
            peer: endpoint("b/data"),
            role: Role::Primary,
        };
        fake.set("a/data", PAIR_PROPERTY, &record.encode().unwrap());
        fake.set(
            "b/data",
            PAIR_PROPERTY,
            &record.counterpart().encode().unwrap(),
        );
        fake.set("b/data", "readonly", "on");
        fake.set("b/data", "canmount", "noauto");
        let state = crate::tree::Backend::observe(&mut fake).unwrap();
        let targets = ["a/data@before-change".to_owned()];
        assert!(peers_not_seen(&snapshot_plan(&state, &targets).unwrap()).is_empty());
        let mut away = state.clone();
        let on_b = |name: &str| zfs_tools::engine::pool_of(name) == "b";
        away.inspection.pools.retain(|pool| pool.name != "b");
        away.inspection.datasets.retain(|d| !on_b(&d.name));
        away.dataset_properties.retain(|name, _| !on_b(name));
        away.pool_properties.remove("b");
        let groups = snapshot_plan(&away, &targets).unwrap();
        assert_eq!(groups[0].scope.datasets().len(), 2);
        assert_eq!(
            peers_not_seen(&groups),
            [
                "the peer b/data of a/data was not seen: its pool is not imported, so the pair \
                 was not checked; the snapshot is of this side only."
            ]
        );
        // A run that plans twice says it once.
        let noted = std::cell::Cell::new(false);
        assert!(note_once(&noted, &snapshot_plan(&state, &targets).unwrap()).is_empty());
        assert_eq!(note_once(&noted, &groups).len(), 1);
        assert!(note_once(&noted, &groups).is_empty());
        let preview = serde_json::to_value(&groups).unwrap();
        assert_eq!(
            preview[0]["scope"]["peers_not_seen"],
            serde_json::json!([{"working_copy": "a/data", "peer": "b/data"}])
        );
        // The copy itself is still refused, as read-only.
        assert!(
            snapshot_plan(&state, &["b/data@x".into()])
                .unwrap_err()
                .to_string()
                .contains("b/data is read-only")
        );
    }

    #[test]
    fn fork_says_once_that_its_sources_peer_was_not_seen() {
        let mut fake = crate::tree::fake::Fake::new();
        fake.create("a/ROOT");
        fake.create("a/ROOT/be");
        fake.set("a/ROOT/be", "mountpoint", "/");
        fake.set("a/ROOT/be", "canmount", "noauto");
        fake.snap("a/ROOT/be@base");
        let mut plan =
            crate::tree::fork::plan_with(&mut fake, "a/ROOT/be@base", "a/ROOT/new").unwrap();
        let noted = std::cell::Cell::new(false);
        assert_eq!(fork_note_once(&noted, &plan), None);
        plan.peer_not_seen = Some(zfs_tools::engine::operation::PeerNotSeen {
            working_copy: "a/ROOT/be".into(),
            peer: "b/ROOT/be".into(),
        });
        assert_eq!(
            fork_note_once(&noted, &plan).as_deref(),
            Some(
                "the peer b/ROOT/be of a/ROOT/be was not seen: its pool is not imported, so the \
                 pair was not checked."
            )
        );
        assert_eq!(fork_note_once(&noted, &plan), None);
        assert_eq!(
            serde_json::to_value(&plan).unwrap()["peer_not_seen"],
            serde_json::json!({"working_copy": "a/ROOT/be", "peer": "b/ROOT/be"})
        );
    }

    #[test]
    fn default_snapshot_names_are_utc_and_sort_in_time_order() {
        let at = |seconds| std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds);
        assert_eq!(default_snapshot_name(at(0)), "zboot-19700101T000000Z");
        assert_eq!(
            default_snapshot_name(at(951_782_400)),
            "zboot-20000229T000000Z"
        );
        assert_eq!(
            default_snapshot_name(at(1_794_123_045)),
            "zboot-20261108T073045Z"
        );
        assert!(
            default_snapshot_name(at(1_794_123_045)) < default_snapshot_name(at(1_794_123_046))
        );
    }
}
