//! `host.rs` behavior: `/proc/cpuinfo` and `/proc/stat` parsing, the steal
//! percentage math, and the calibration workload.

use super::super::host::{CpuJiffies, calibrate, parse_cpuinfo, parse_proc_stat_cpu, steal_pct};

const ARM_N1_CPUINFO: &str = "\
processor\t: 0
BogoMIPS\t: 243.75
Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x3
CPU part\t: 0xd0c
CPU revision\t: 1

processor\t: 1
BogoMIPS\t: 243.75
CPU implementer\t: 0x41
CPU architecture: 8
CPU variant\t: 0x3
CPU part\t: 0xd0c
CPU revision\t: 1
";

#[test]
fn parses_an_arm_neoverse_n1_cpuinfo() {
    let cpu = parse_cpuinfo(ARM_N1_CPUINFO);
    assert_eq!(cpu.implementer.as_deref(), Some("0x41"));
    assert_eq!(cpu.part.as_deref(), Some("0xd0c"));
    assert_eq!(cpu.variant.as_deref(), Some("0x3"));
    assert_eq!(cpu.revision.as_deref(), Some("1"));
    assert_eq!(cpu.model.as_deref(), Some("Neoverse-N1"));
    assert_eq!(cpu.logical_cpus, Some(2));
}

#[test]
fn takes_arm_ids_from_the_first_processor_block() {
    let text = "processor : 0\nCPU implementer : 0x41\nCPU part : 0xd0c\n\n\
                processor : 1\nCPU implementer : 0x41\nCPU part : 0xd40\n";
    let cpu = parse_cpuinfo(text);
    assert_eq!(cpu.part.as_deref(), Some("0xd0c"));
    assert_eq!(cpu.model.as_deref(), Some("Neoverse-N1"));
}

#[test]
fn decodes_each_known_neoverse_part() {
    for (part, name) in [
        ("0xd0c", "Neoverse-N1"),
        ("0xd40", "Neoverse-V1"),
        ("0xd49", "Neoverse-N2"),
        ("0xd4f", "Neoverse-V2"),
        ("0xd84", "Neoverse-V3"),
    ] {
        let cpu = parse_cpuinfo(&format!("CPU implementer : 0x41\nCPU part : {part}\n"));
        assert_eq!(cpu.model.as_deref(), Some(name), "{part}");
    }
}

#[test]
fn unknown_arm_part_keeps_raw_fields_without_a_name() {
    let cpu = parse_cpuinfo("processor : 0\nCPU implementer : 0x41\nCPU part : 0xd99\n");
    assert_eq!(cpu.part.as_deref(), Some("0xd99"));
    assert_eq!(cpu.model, None);
    // A known part id under a different implementer is not decoded either.
    let other = parse_cpuinfo("CPU implementer : 0x51\nCPU part : 0xd0c\n");
    assert_eq!(other.model, None);
}

#[test]
fn parses_an_x86_cpuinfo() {
    let text = "\
processor\t: 0
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz

processor\t: 1
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz
";
    let cpu = parse_cpuinfo(text);
    assert_eq!(
        cpu.model.as_deref(),
        Some("Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz"),
    );
    assert_eq!(cpu.logical_cpus, Some(2));
    assert_eq!(cpu.implementer, None);
    assert_eq!(cpu.part, None);
}

#[test]
fn empty_and_garbage_cpuinfo_yield_nothing() {
    for text in ["", "\n\n", "not a cpuinfo\nat all", ":::\n: :\nprocessor"] {
        let cpu = parse_cpuinfo(text);
        assert_eq!(cpu.model, None, "{text:?}");
        assert_eq!(cpu.implementer, None, "{text:?}");
        assert_eq!(cpu.logical_cpus, None, "{text:?}");
    }
}

#[test]
fn parses_the_aggregate_proc_stat_line() {
    let text = "\
cpu  100 20 30 400 50 6 7 8 9 10
cpu0 50 10 15 200 25 3 3 4 4 5
intr 12345
";
    let jiffies = parse_proc_stat_cpu(text).unwrap();
    // user..steal summed; the two guest columns are excluded.
    assert_eq!(jiffies.total, 100 + 20 + 30 + 400 + 50 + 6 + 7 + 8);
    assert_eq!(jiffies.steal, 8);
}

#[test]
fn proc_stat_without_a_usable_aggregate_line_is_none() {
    assert_eq!(parse_proc_stat_cpu(""), None);
    assert_eq!(parse_proc_stat_cpu("cpu0 1 2 3 4 5 6 7 8\n"), None);
    assert_eq!(parse_proc_stat_cpu("cpu  1 2 3 4 5 6 7\n"), None);
    assert_eq!(parse_proc_stat_cpu("cpu  1 2 x 4 5 6 7 8\n"), None);
}

#[test]
fn steal_pct_is_the_steal_share_of_elapsed_time() {
    let prev = CpuJiffies {
        total: 1_000,
        steal: 10,
    };
    let curr = CpuJiffies {
        total: 1_400,
        steal: 30,
    };
    assert_eq!(steal_pct(prev, curr), Some(5.0));
    assert_eq!(
        steal_pct(
            prev,
            CpuJiffies {
                total: 2_000,
                steal: 10
            }
        ),
        Some(0.0),
    );
}

#[test]
fn steal_pct_is_none_on_zero_delta_or_backwards_counters() {
    let prev = CpuJiffies {
        total: 1_000,
        steal: 10,
    };
    assert_eq!(steal_pct(prev, prev), None);
    let total_back = CpuJiffies {
        total: 900,
        steal: 20,
    };
    assert_eq!(steal_pct(prev, total_back), None);
    let steal_back = CpuJiffies {
        total: 1_100,
        steal: 5,
    };
    assert_eq!(steal_pct(prev, steal_back), None);
}

#[test]
fn calibration_reports_a_nonzero_duration() {
    assert!(calibrate() > 0);
}
