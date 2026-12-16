//! Identify callers by process lifetime and reject descendants of active runs.

use crate::{PeerIdentity, PlatformError};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::sync::{Arc, RwLock};

pub const MAX_ANCESTRY_HOPS: usize = 64;

/// Start times are local to the OS and boot. Only compare identities from the same host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time_us: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    pub identity: ProcessIdentity,
    pub ppid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "deny indeterminate callers as well as tainted ones"]
pub enum TaintDecision {
    Allowed,
    Tainted {
        root: ProcessIdentity,
        run_id: String,
    },
    Indeterminate(String),
}

// Concurrent runs can share a root. Ending one must not clear the others.
type Roots = HashMap<ProcessIdentity, BTreeSet<String>>;

#[derive(Default)]
pub struct TaintTable {
    by_uid: RwLock<HashMap<u32, Arc<Roots>>>,
}

impl TaintTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, uid: u32, run_id: String, root: ProcessIdentity) {
        let mut table = self
            .by_uid
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let roots = Arc::make_mut(table.entry(uid).or_default());
        roots.entry(root).or_default().insert(run_id);
    }

    pub fn unregister(&self, run_id: &str) -> bool {
        let mut table = self
            .by_uid
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut removed = false;
        table.retain(|_, roots| {
            Arc::make_mut(roots).retain(|_, runs| {
                removed |= runs.remove(run_id);
                !runs.is_empty()
            });
            !roots.is_empty()
        });
        removed
    }

    pub fn has_active_for_uid(&self, uid: u32) -> bool {
        self.by_uid
            .read()
            .map_or(true, |table| table.contains_key(&uid))
    }

    pub fn check_peer(&self, peer: &PeerIdentity) -> TaintDecision {
        self.check_caller(peer.uid, peer.pid, &process_info)
    }

    /// Take one snapshot for the caller's UID. Never hold the table lock during OS lookups.
    pub fn check_caller(
        &self,
        uid: u32,
        peer_pid: Option<u32>,
        lookup: &dyn Fn(u32) -> Result<ProcessInfo, PlatformError>,
    ) -> TaintDecision {
        let roots = match self.by_uid.read() {
            Ok(table) => table.get(&uid).cloned(),
            Err(_) => return TaintDecision::Indeterminate("taint table poisoned".into()),
        };
        let Some(roots) = roots else {
            return TaintDecision::Allowed;
        };
        let Some(mut pid) = peer_pid else {
            return TaintDecision::Indeterminate("peer PID unavailable".into());
        };
        let mut previous: Option<ProcessIdentity> = None;
        let mut budget = 0..MAX_ANCESTRY_HOPS;
        while budget.next().is_some() {
            let info = match lookup(pid) {
                Ok(info) if info.identity.pid == pid => info,
                Ok(_) => {
                    return TaintDecision::Indeterminate("inconsistent process identity".into());
                }
                Err(err) => {
                    let Some(child) = previous.filter(|_| process_gone(&err)) else {
                        return TaintDecision::Indeterminate(format!("PID {pid}: {err}"));
                    };
                    // A subreaper may have adopted the child. Spend one lookup to
                    // verify its lifetime and follow the new parent, even on repeated exits.
                    if budget.next().is_none() {
                        break;
                    }
                    match lookup(child.pid) {
                        Ok(current)
                            if current.identity == child
                                && current.ppid != pid
                                && current.ppid != child.pid
                                && current.ppid != 0 =>
                        {
                            current
                        }
                        Ok(_) | Err(_) => {
                            return TaintDecision::Indeterminate(format!(
                                "cannot verify parent of PID {} after PID {pid} exited",
                                child.pid
                            ));
                        }
                    }
                }
            };
            if let Some(run_id) = roots.get(&info.identity).and_then(BTreeSet::first) {
                return TaintDecision::Tainted {
                    root: info.identity,
                    run_id: run_id.clone(),
                };
            }
            if info.ppid <= 1 || info.ppid == info.identity.pid {
                return TaintDecision::Allowed;
            }
            previous = Some(info.identity);
            pid = info.ppid;
        }
        TaintDecision::Indeterminate("process ancestry exceeds lookup limit".into())
    }

    /// Remove exited or recycled roots. Permission and transient errors retain the taint.
    pub fn prune_dead(&self) -> usize {
        self.prune_dead_with(&process_info)
    }

    fn prune_dead_with(&self, lookup: &dyn Fn(u32) -> Result<ProcessInfo, PlatformError>) -> usize {
        let roots: HashSet<_> = self
            .by_uid
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .flat_map(|roots| roots.keys().copied())
            .collect();
        let dead: HashSet<_> = roots
            .into_iter()
            .filter(|root| match lookup(root.pid) {
                Ok(info) => info.identity != *root,
                Err(err) => process_gone(&err),
            })
            .collect();

        let mut count = 0;
        if !dead.is_empty() {
            let mut table = self
                .by_uid
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            table.retain(|_, roots| {
                Arc::make_mut(roots).retain(|root, runs| {
                    if dead.contains(root) {
                        count += runs.len();
                        return false;
                    }
                    true
                });
                !roots.is_empty()
            });
        }
        count
    }
}

fn process_gone(err: &PlatformError) -> bool {
    if let PlatformError::Io(source) | PlatformError::OsCall { source, .. } = err {
        return source.kind() == io::ErrorKind::NotFound
            || source.raw_os_error() == Some(libc::ESRCH);
    }
    false
}

#[cfg(target_os = "macos")]
pub fn process_info(pid: u32) -> Result<ProcessInfo, PlatformError> {
    let c_pid =
        libc::c_int::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let mut buffer = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    #[expect(
        unsafe_code,
        reason = "proc_pidinfo writes one proc_bsdinfo to an aligned buffer, read only on a full result"
    )]
    let info = unsafe {
        let rc = libc::proc_pidinfo(
            c_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            buffer.as_mut_ptr().cast(),
            size,
        );
        if rc != size {
            return Err(PlatformError::OsCall {
                op: "proc_pidinfo(PROC_PIDTBSDINFO)",
                source: if rc <= 0 {
                    io::Error::last_os_error()
                } else {
                    io::ErrorKind::UnexpectedEof.into()
                },
            });
        }
        buffer.assume_init()
    };
    if info.pbi_pid != pid {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    Ok(ProcessInfo {
        identity: ProcessIdentity {
            pid,
            start_time_us: info
                .pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        },
        ppid: info.pbi_ppid,
    })
}

#[cfg(target_os = "linux")]
pub fn process_info(pid: u32) -> Result<ProcessInfo, PlatformError> {
    // comm can contain arbitrary bytes. Only the numeric fields have to be ASCII.
    let stat = std::fs::read(format!("/proc/{pid}/stat"))?;
    parse_proc_stat(
        pid,
        &String::from_utf8_lossy(&stat),
        rustix::param::clock_ticks_per_second(),
    )
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat(
    pid: u32,
    stat: &str,
    ticks_per_second: u64,
) -> Result<ProcessInfo, PlatformError> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid /proc stat");
    let (id, comm) = stat.split_once(" (").ok_or_else(invalid)?;
    if id.parse::<u32>().ok() != Some(pid) {
        return Err(invalid().into());
    }
    let end = comm.rfind(')').ok_or_else(invalid)?;
    let fields = comm
        .get(end..)
        .and_then(|s| s.strip_prefix(") "))
        .ok_or_else(invalid)?;
    let mut fields = fields.split_ascii_whitespace();
    // Field 3 is the state, field 4 the parent PID, and field 22 the start tick.
    fields.next().filter(|s| s.len() == 1).ok_or_else(invalid)?;
    let ppid = fields
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(invalid)?;
    let ticks = fields
        .nth(17)
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(invalid)?;
    let micros = (u128::from(ticks) * 1_000_000)
        .checked_div(u128::from(ticks_per_second))
        .ok_or_else(invalid)?;
    let start_time_us = u64::try_from(micros).map_err(|_| invalid())?;
    Ok(ProcessInfo {
        identity: ProcessIdentity { pid, start_time_us },
        ppid,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn process_info(_pid: u32) -> Result<ProcessInfo, PlatformError> {
    Err(io::Error::from(io::ErrorKind::Unsupported).into())
}

/// Adopt orphaned descendants on Linux. The caller is responsible for reaping them.
pub fn enable_child_subreaper() -> Result<(), PlatformError> {
    #[cfg(target_os = "linux")]
    {
        #[expect(
            unsafe_code,
            reason = "PR_SET_CHILD_SUBREAPER takes only scalar arguments and no pointers"
        )]
        let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(PlatformError::OsCall {
                op: "prctl(PR_SET_CHILD_SUBREAPER)",
                source: io::Error::last_os_error(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::current_uid;
    use std::cell::Cell;
    use std::process::{Command, Stdio};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn info(pid: u32, ppid: u32) -> ProcessInfo {
        ProcessInfo {
            identity: ProcessIdentity {
                pid,
                start_time_us: 123,
            },
            ppid,
        }
    }

    fn active() -> TaintTable {
        let table = TaintTable::new();
        table.register(7, "run".into(), info(4, 1).identity);
        table
    }

    #[test]
    fn current_process_and_child_are_tainted_until_unregistered() -> TestResult {
        let uid = current_uid();
        let process = process_info(std::process::id())?;
        let root = process.identity;
        assert_eq!(root.pid, std::process::id());
        assert!(root.start_time_us > 0);
        let table = TaintTable::new();
        table.register(uid, "a".into(), root);
        table.register(uid, "b".into(), root);
        assert!(table.unregister("a"));
        assert!(!table.unregister("a"));
        assert!(table.has_active_for_uid(uid));
        let peer = PeerIdentity {
            uid,
            gid: crate::current_gid(),
            pid: Some(root.pid),
            audit_token_bytes: None,
        };
        let expected = TaintDecision::Tainted {
            root,
            run_id: "b".into(),
        };
        assert_eq!(table.check_peer(&peer), expected);

        // A pipe keeps the child alive until wait closes its stdin.
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let child_info = process_info(child.id());
        let decision = table.check_caller(uid, Some(child.id()), &process_info);
        assert!(child.wait()?.success());
        let child_info = child_info?;
        assert_eq!(child_info.ppid, root.pid);
        assert_eq!(decision, expected);
        table.register(uid, "exited".into(), child_info.identity);
        assert_eq!(table.prune_dead(), 1);
        assert_eq!(table.prune_dead(), 0);
        assert_eq!(table.check_peer(&peer), expected);
        assert!(table.unregister("b"));
        assert!(!table.has_active_for_uid(uid));
        assert_eq!(table.check_peer(&peer), TaintDecision::Allowed);
        Ok(())
    }

    #[test]
    fn run_ending_during_lookup_does_not_change_the_current_decision() {
        let table = active();
        let decision = table.check_caller(7, Some(5), &|pid| {
            if pid == 5 {
                assert!(table.unregister("run"));
            }
            Ok(info(pid, pid - 1))
        });
        assert!(matches!(decision, TaintDecision::Tainted { .. }));
        assert!(!table.has_active_for_uid(7));
    }

    #[test]
    fn no_lookup_for_untainted_uid_even_without_pid() {
        let table = active();
        let calls = Cell::new(0);
        for pid in [Some(4), None] {
            let decision = table.check_caller(8, pid, &|pid| {
                calls.set(calls.get() + 1);
                Ok(info(pid, 1))
            });
            assert_eq!(decision, TaintDecision::Allowed);
        }
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn walks_to_nearest_root_and_rejects_recycled_identity() {
        let table = active();
        assert_eq!(
            table.check_caller(7, Some(9), &|pid| Ok(info(pid, pid - 1))),
            TaintDecision::Tainted {
                root: info(4, 1).identity,
                run_id: "run".into()
            }
        );
        let reused = |pid| {
            let mut process = info(pid, 1);
            process.identity.start_time_us += 1;
            Ok(process)
        };
        assert_eq!(
            table.check_caller(7, Some(4), &reused),
            TaintDecision::Allowed
        );
        assert_eq!(table.prune_dead_with(&reused), 1);
        assert!(!table.has_active_for_uid(7));
    }

    #[test]
    fn missing_pid_failed_first_lookup_and_inaccessible_parents_fail_closed() {
        let table = active();
        assert!(matches!(
            table.check_caller(7, None, &process_info),
            TaintDecision::Indeterminate(_)
        ));
        for errno in [
            libc::ESRCH,
            libc::ENOENT,
            libc::EPERM,
            libc::EACCES,
            libc::EIO,
        ] {
            let lookup = |pid| {
                if pid == 6 {
                    return Ok(info(6, 5));
                }
                Err(PlatformError::OsCall {
                    op: "lookup",
                    source: io::Error::from_raw_os_error(errno),
                })
            };
            assert!(matches!(
                table.check_caller(7, Some(5), &lookup),
                TaintDecision::Indeterminate(_)
            ));
            assert!(matches!(
                table.check_caller(7, Some(6), &lookup),
                TaintDecision::Indeterminate(_)
            ));
            if !matches!(errno, libc::ESRCH | libc::ENOENT) {
                assert_eq!(table.prune_dead_with(&lookup), 0);
            }
        }
        assert_eq!(
            table.prune_dead_with(&|_| Err(io::Error::from(io::ErrorKind::NotFound).into())),
            1
        );
        assert!(!table.has_active_for_uid(7));
    }

    fn parent_disappears(recheck: Option<ProcessInfo>, errno: i32) -> TaintDecision {
        let calls = Cell::new(0);
        let decision = active().check_caller(7, Some(6), &|pid| {
            let step = calls.replace(calls.get() + 1);
            let gone = || PlatformError::Io(io::Error::from_raw_os_error(errno));
            match (step, pid) {
                (0, 6) => Ok(info(6, 5)),
                (1, 5) => Err(gone()),
                (2, 6) => recheck.ok_or_else(gone),
                (3, 4) => Ok(info(4, 1)),
                _ => Err(io::Error::from(io::ErrorKind::InvalidInput).into()),
            }
        });
        assert_eq!(calls.get(), if recheck == Some(info(6, 4)) { 4 } else { 3 });
        decision
    }

    #[test]
    fn follows_reparented_child_to_tainted_subreaper() {
        assert_eq!(
            parent_disappears(Some(info(6, 4)), libc::ENOENT),
            TaintDecision::Tainted {
                root: info(4, 1).identity,
                run_id: "run".into(),
            }
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_subreaper_adopts_and_taints_an_orphaned_grandchild() -> TestResult {
        use rustix::process::{Pid, WaitOptions, waitpid};

        crate::in_subprocess(|| {
            enable_child_subreaper()?;
            let root = process_info(std::process::id())?.identity;
            let uid = current_uid();
            let table = TaintTable::new();
            table.register(uid, "run".into(), root);

            // The shell exits after reporting its child's PID. Save stdin on fd 3
            // because a shell may redirect a background job's stdin to /dev/null.
            // Only the test holds the writer, keeping cat alive across adoption.
            let (reader, writer) = io::pipe()?;
            let parent = Command::new("sh")
                .args(["-c", "exec 3<&0; cat <&3 >/dev/null & echo $!"])
                .stdin(reader)
                .stderr(Stdio::inherit())
                .output()?;
            assert!(parent.status.success(), "{parent:?}");
            let pid: u32 = std::str::from_utf8(&parent.stdout)?.trim().parse()?;
            let child = Pid::from_raw(pid.try_into()?).ok_or("missing grandchild PID")?;
            let adopted = process_info(pid);
            let decision = table.check_caller(uid, Some(pid), &process_info);

            drop(writer);
            let (reaped, status) = waitpid(Some(child), WaitOptions::empty())?
                .ok_or("failed to reap the adopted child")?;
            assert_eq!(reaped, child);
            assert_eq!(status.exit_status(), Some(0));
            assert_eq!(adopted?.ppid, root.pid);
            assert_eq!(
                decision,
                TaintDecision::Tainted {
                    root,
                    run_id: "run".into(),
                }
            );
            Ok(())
        })
    }

    #[test]
    fn allows_reparenting_to_init() {
        assert_eq!(
            parent_disappears(Some(info(6, 1)), libc::ESRCH),
            TaintDecision::Allowed
        );
    }

    #[test]
    fn cannot_confirm_reparenting_after_exit_stale_ppid_or_pid_reuse() {
        let mut reused = info(6, 1);
        reused.identity.start_time_us += 1;
        for recheck in [
            None,
            Some(info(6, 5)),
            Some(info(6, 6)),
            Some(info(6, 0)),
            Some(reused),
        ] {
            assert!(matches!(
                parent_disappears(recheck, libc::ENOENT),
                TaintDecision::Indeterminate(_)
            ));
        }
    }

    #[test]
    fn reparenting_rechecks_count_against_lookup_limit() {
        let calls = Cell::new(0);
        let decision = active().check_caller(7, Some(6), &|pid| {
            let step = calls.replace(calls.get() + 1);
            if pid == 6 {
                Ok(info(6, 7 + step as u32))
            } else {
                Err(io::Error::from_raw_os_error(libc::ESRCH).into())
            }
        });
        assert!(matches!(decision, TaintDecision::Indeterminate(_)));
        assert_eq!(calls.get(), MAX_ANCESTRY_HOPS);
    }

    #[test]
    fn ancestry_has_clean_stops_and_a_fail_closed_bound() {
        let table = active();
        for ppid in [0, 1, 5] {
            assert_eq!(
                table.check_caller(7, Some(5), &|pid| Ok(info(pid, ppid))),
                TaintDecision::Allowed
            );
        }
        let calls = Cell::new(0);
        let decision = table.check_caller(7, Some(5), &|pid| {
            calls.set(calls.get() + 1);
            Ok(info(pid, pid + 1))
        });
        assert_eq!(calls.get(), MAX_ANCESTRY_HOPS);
        assert!(matches!(decision, TaintDecision::Indeterminate(_)));
    }

    #[test]
    fn parse_proc_stat_handles_parens_and_spaces_in_comm() -> TestResult {
        let stat =
            "42 (my (evil) ) proc) S 31 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 9876 23";
        let parsed = parse_proc_stat(42, stat, 100)?;
        assert_eq!(parsed.ppid, 31);
        assert_eq!(
            parsed.identity,
            ProcessIdentity {
                pid: 42,
                start_time_us: 98_760_000
            }
        );
        assert!(parse_proc_stat(43, stat, 100).is_err());
        assert!(parse_proc_stat(42, stat, 0).is_err());
        for malformed in ["", "42 (x", "42 (x) R 1", "42 (x) R -1"] {
            assert!(parse_proc_stat(42, malformed, 100).is_err());
        }
        Ok(())
    }
}
