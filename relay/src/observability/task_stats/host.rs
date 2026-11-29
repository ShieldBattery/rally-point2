//! Host facts for the task-stats reporter: CPU identity, kernel release, CPU
//! steal accounting, and the elapsed time of a fixed workload at startup.
//! They are evidence for why two Fargate tasks burn very different CPU for
//! identical work, to be read together: no one of them names a cause. The
//! workload timing is wall-clock, so a slow result can be a slower core or a
//! core the task was not given the whole time, and the steal counter is only
//! as informative as the platform's reporting of it.
//!
//! The parsers are pure over `/proc` text and the readers are thin wrappers
//! around them. Everything degrades to `None` when a file is missing or
//! unparseable (the crate also builds and tests where `/proc` doesn't exist),
//! and nothing here ever fails the reporter.

use std::hint::black_box;
use std::time::Instant;

const CPUINFO_PATH: &str = "/proc/cpuinfo";
const OSRELEASE_PATH: &str = "/proc/sys/kernel/osrelease";
const PROC_STAT_PATH: &str = "/proc/stat";

/// Iterations of the calibration mix per timed run. This is a fixed constant
/// so every host does identical work; changing it invalidates comparisons
/// with earlier logs. Compare results only between tasks running the same
/// relay build, since a different compiler or build can emit a different loop
/// for the same source. Sized for a few milliseconds per run on a modern core.
const CALIBRATION_ITERATIONS: u64 = 4_000_000;

/// Timed runs per calibration; the minimum is reported. That drops a run hit
/// by a one-off scheduling delay, but not a delay present across all of them:
/// sustained contention raises every run, and so the minimum too.
const CALIBRATION_RUNS: usize = 5;

/// ARM's implementer id in `/proc/cpuinfo`.
const IMPLEMENTER_ARM: &str = "0x41";

/// What `/proc/cpuinfo` says about the CPU. The raw ARM id fields are kept
/// verbatim (`0x41`, `0xd0c`, ...) so an unrecognized part is still
/// identifiable from the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct CpuIdentity {
    pub(super) implementer: Option<String>,
    pub(super) part: Option<String>,
    pub(super) variant: Option<String>,
    pub(super) revision: Option<String>,
    /// A human name: the decoded core name for known ARM parts, the `model
    /// name` string on x86, otherwise `None`.
    pub(super) model: Option<String>,
    pub(super) logical_cpus: Option<u32>,
}

/// Everything read once at startup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct HostFacts {
    pub(super) cpu: CpuIdentity,
    pub(super) kernel_release: Option<String>,
}

/// Cumulative aggregate CPU time from `/proc/stat`, in jiffies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CpuJiffies {
    /// Sum of user, nice, system, idle, iowait, irq, softirq, and steal.
    pub(super) total: u64,
    pub(super) steal: u64,
}

/// Parses `/proc/cpuinfo`. ARM id fields come from the first occurrence of
/// each (the first processor block); the logical CPU count is the number of
/// `processor` lines.
pub(super) fn parse_cpuinfo(text: &str) -> CpuIdentity {
    let mut identity = CpuIdentity::default();
    let mut processors = 0u32;
    let mut x86_model = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if value.is_empty() && key != "processor" {
            continue;
        }
        let slot = match key {
            "processor" => {
                processors += 1;
                continue;
            }
            "CPU implementer" => &mut identity.implementer,
            "CPU part" => &mut identity.part,
            "CPU variant" => &mut identity.variant,
            "CPU revision" => &mut identity.revision,
            "model name" => &mut x86_model,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(value.to_string());
        }
    }
    identity.logical_cpus = (processors > 0).then_some(processors);
    identity.model = decode_arm_part(identity.implementer.as_deref(), identity.part.as_deref())
        .map(str::to_string)
        .or(x86_model);
    identity
}

fn decode_arm_part(implementer: Option<&str>, part: Option<&str>) -> Option<&'static str> {
    if implementer? != IMPLEMENTER_ARM {
        return None;
    }
    match part? {
        "0xd0c" => Some("Neoverse-N1"),
        "0xd40" => Some("Neoverse-V1"),
        "0xd49" => Some("Neoverse-N2"),
        "0xd4f" => Some("Neoverse-V2"),
        "0xd84" => Some("Neoverse-V3"),
        _ => None,
    }
}

/// Parses the aggregate `cpu ` line of `/proc/stat`. Needs at least the
/// eight fields through `steal`; later guest columns are ignored.
pub(super) fn parse_proc_stat_cpu(text: &str) -> Option<CpuJiffies> {
    let line = text.lines().find(|line| line.starts_with("cpu "))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|field| field.parse().ok())
        .collect::<Option<_>>()?;
    if fields.len() < 8 {
        return None;
    }
    Some(CpuJiffies {
        total: fields.iter().fold(0u64, |sum, v| sum.saturating_add(*v)),
        steal: fields[7],
    })
}

/// Percent of CPU time the kernel accounted as steal between two snapshots:
/// time the guest was runnable but the hypervisor ran something else. It says
/// that time was lost, not why, and a hypervisor that does not report steal
/// to its guests reads as zero however contended the host is. `None` when no
/// time elapsed or either counter went backwards.
pub(super) fn steal_pct(prev: CpuJiffies, curr: CpuJiffies) -> Option<f64> {
    let total = curr.total.checked_sub(prev.total).filter(|t| *t > 0)?;
    let steal = curr.steal.checked_sub(prev.steal)?;
    Some(100.0 * steal as f64 / total as f64)
}

/// Reads the CPU identity and kernel release, which never change over a
/// task's life.
pub(super) fn read_host_facts() -> HostFacts {
    HostFacts {
        cpu: std::fs::read_to_string(CPUINFO_PATH)
            .map(|text| parse_cpuinfo(&text))
            .unwrap_or_default(),
        kernel_release: std::fs::read_to_string(OSRELEASE_PATH)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty()),
    }
}

/// Reads the current aggregate CPU jiffies, `None` where `/proc/stat` is
/// unavailable or unparseable.
pub(super) fn read_cpu_jiffies() -> Option<CpuJiffies> {
    parse_proc_stat_cpu(&std::fs::read_to_string(PROC_STAT_PATH).ok()?)
}

/// Times a fixed CPU-bound integer workload and returns the fastest of
/// several runs in nanoseconds of wall-clock time. The work is identical on
/// every host, but the clock also counts any time the thread spent off the
/// CPU, so the number is how long the work took at startup rather than a pure
/// per-core speed: a slower core and a contended one both raise it. It burns
/// CPU for a few milliseconds per run; call it from a blocking thread.
pub(super) fn calibrate() -> u64 {
    (0..CALIBRATION_RUNS)
        .map(|_| {
            let started = Instant::now();
            black_box(mix_workload(black_box(CALIBRATION_ITERATIONS)));
            started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
        })
        .min()
        .unwrap_or(0)
}

/// A splitmix64-style mix folded into an accumulator: a serial dependency
/// chain of multiplies, shifts, and xors with no memory traffic.
fn mix_workload(iterations: u64) -> u64 {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut acc = 0u64;
    for _ in 0..iterations {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        acc ^= z ^ (z >> 31);
    }
    acc
}
