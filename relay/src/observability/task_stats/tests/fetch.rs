//! `fetch.rs` behavior: task-limit response merging, when `/task` reads stop,
//! and the Docker container-stats JSON parse, including its optional-field
//! fallbacks.

use super::super::fetch::{
    StatsResponse, TaskFacts, TaskFactsProbe, TaskMetadataResponse, ZONE_EXTRA_READS,
};
use super::*;

#[test]
fn parses_task_level_cpu_and_memory_limits() {
    let parsed: TaskMetadataResponse = serde_json::from_str(
        r#"{
            "TaskARN": "arn:aws:ecs:us-west-2:123:task/cluster/id",
            "Limits": { "CPU": 0.5, "Memory": 1024 }
        }"#,
    )
    .unwrap();

    assert_eq!(
        TaskLimits::from_response(parsed),
        TaskLimits {
            cpu_vcpus: Some(0.5),
            memory_mib: Some(1024.0),
        },
    );
}

#[test]
fn task_limits_merge_partial_responses_until_complete() {
    let mut limits = TaskLimits::default();
    assert!(!limits.is_complete());

    limits.merge(TaskLimits {
        cpu_vcpus: Some(0.5),
        memory_mib: None,
    });
    assert_eq!(limits.cpu_vcpus, Some(0.5));
    assert!(!limits.is_complete());

    limits.merge(TaskLimits {
        cpu_vcpus: None,
        memory_mib: Some(1024.0),
    });
    assert_eq!(
        limits,
        TaskLimits {
            cpu_vcpus: Some(0.5),
            memory_mib: Some(1024.0),
        },
    );
    assert!(limits.is_complete());
}

#[test]
fn parses_a_representative_docker_stats_payload() {
    let json = r#"{
        "read": "2026-07-18T00:00:00.000000000Z",
        "preread": "2026-07-17T23:59:50.000000000Z",
        "cpu_stats": {
            "cpu_usage": {
                "total_usage": 1500000000,
                "percpu_usage": [400000000, 380000000, 360000000, 360000000]
            },
            "system_cpu_usage": 12000000000,
            "online_cpus": 4,
            "throttling_data": { "periods": 0, "throttled_periods": 0, "throttled_time": 0 }
        },
        "precpu_stats": {
            "cpu_usage": { "total_usage": 1000000000 },
            "system_cpu_usage": 10000000000,
            "online_cpus": 4
        },
        "memory_stats": {
            "usage": 209715200,
            "limit": 536870912,
            "stats": {
                "inactive_file": 104857600,
                "active_anon": 12345
            }
        },
        "networks": {
            "eth0": { "rx_bytes": 1048576, "tx_bytes": 524288, "rx_packets": 100 },
            "eth1": { "rx_bytes": 2097152, "tx_bytes": 1048576 }
        },
        "pids_stats": { "current": 12 }
    }"#;

    let parsed: StatsResponse = serde_json::from_str(json).unwrap();
    let sample = Sample::from_stats_response(&parsed).unwrap();

    assert_eq!(
        sample.provider_read_unix_ns - sample.provider_preread_unix_ns.unwrap(),
        10 * NANOS_PER_SEC,
    );
    assert_eq!(sample.cpu_total_usage, 1_500_000_000);
    assert_eq!(sample.cpu_previous_total_usage, Some(1_000_000_000));
    assert_eq!(sample.cpu_system_usage, Some(12_000_000_000));
    assert_eq!(sample.online_cpus, 4);
    assert_eq!(sample.mem_usage, 209_715_200);
    assert_eq!(sample.mem_inactive_file, 104_857_600);
    assert_eq!(sample.mem_limit, 536_870_912);
    // Summed across both interfaces: rx 1 MiB + 2 MiB, tx 512 KiB + 1 MiB.
    assert_eq!(sample.net_rx_bytes, Some(1_048_576 + 2_097_152));
    assert_eq!(sample.net_tx_bytes, Some(524_288 + 1_048_576));
}

#[test]
fn omitted_system_cpu_counters_preserve_primary_cpu_cores() {
    let json = r#"{
        "read": "2026-07-18T00:00:20Z",
        "preread": "2026-07-18T00:00:10Z",
        "cpu_stats": {
            "cpu_usage": { "total_usage": 8000000000 },
            "online_cpus": 4
        },
        "precpu_stats": {
            "cpu_usage": { "total_usage": 3000000000 },
            "online_cpus": 4
        },
        "memory_stats": { "usage": 100, "limit": 200 }
    }"#;

    let parsed: StatsResponse = serde_json::from_str(json).unwrap();
    let sample = Sample::from_stats_response(&parsed).unwrap();
    let derived = derive(None, &sample, TaskLimits::default());

    assert_eq!(sample.cpu_system_usage, None);
    assert_eq!(sample.cpu_previous_system_usage, None);
    assert_eq!(derived.cpu_cores_used, Some(0.5));
    assert_eq!(derived.cpu_pct, None);
}

#[test]
fn defaults_missing_optional_fields_to_unknown_or_zero_as_appropriate() {
    // No `networks`, no `memory_stats.stats`, no `online_cpus`, no
    // `percpu_usage` — every optional field absent at once.
    let json = r#"{
        "read": "2026-07-18T00:00:00Z",
        "cpu_stats": {
            "cpu_usage": { "total_usage": 1000 },
            "system_cpu_usage": 5000
        },
        "memory_stats": { "usage": 100, "limit": 200 }
    }"#;

    let parsed: StatsResponse = serde_json::from_str(json).unwrap();
    let sample = Sample::from_stats_response(&parsed).unwrap();

    assert_eq!(sample.online_cpus, 0);
    assert_eq!(sample.mem_inactive_file, 0);
    assert_eq!(sample.net_rx_bytes, None);
    assert_eq!(sample.net_tx_bytes, None);

    // With `online_cpus` absent but `percpu_usage` present, the CPU count comes
    // from that array's length rather than defaulting to zero.
    let with_percpu = r#"{
        "read": "2026-07-18T00:00:00Z",
        "cpu_stats": {
            "cpu_usage": {
                "total_usage": 1000,
                "percpu_usage": [100, 100, 100]
            },
            "system_cpu_usage": 5000
        },
        "memory_stats": { "usage": 100, "limit": 200 },
        "networks": {}
    }"#;
    let parsed: StatsResponse = serde_json::from_str(with_percpu).unwrap();
    let sample = Sample::from_stats_response(&parsed).unwrap();
    assert_eq!(sample.online_cpus, 3);
}

#[test]
fn task_facts_carry_the_availability_zone_when_present() {
    let parsed: TaskMetadataResponse = serde_json::from_str(
        r#"{
            "AvailabilityZone": "us-west-2b",
            "Limits": { "CPU": 1, "Memory": 2048 }
        }"#,
    )
    .unwrap();
    let facts = TaskFacts::from_response(parsed);
    assert_eq!(facts.availability_zone.as_deref(), Some("us-west-2b"));
    assert_eq!(facts.limits.cpu_vcpus, Some(1.0));
    assert_eq!(facts.limits.memory_mib, Some(2048.0));
}

#[test]
fn task_facts_tolerate_a_missing_availability_zone() {
    let parsed: TaskMetadataResponse =
        serde_json::from_str(r#"{ "Limits": { "CPU": 1, "Memory": 2048 } }"#).unwrap();
    let facts = TaskFacts::from_response(parsed);
    assert_eq!(facts.availability_zone, None);
    assert!(facts.limits.is_complete());
}

fn complete_limits() -> TaskLimits {
    TaskLimits {
        cpu_vcpus: Some(1.0),
        memory_mib: Some(2048.0),
    }
}

fn facts(limits: TaskLimits, zone: Option<&str>) -> TaskFacts {
    TaskFacts {
        limits,
        availability_zone: zone.map(str::to_string),
    }
}

#[test]
fn the_probe_settles_at_once_when_one_read_supplies_everything() {
    let mut probe = TaskFactsProbe::default();
    assert!(probe.wants_read());
    assert!(probe.take_report().is_none());

    probe.record(Some(facts(complete_limits(), Some("eu-central-1a"))));

    assert!(!probe.wants_read());
    let report = probe.take_report().expect("settled facts report once");
    assert_eq!(report.availability_zone.as_deref(), Some("eu-central-1a"));
    assert_eq!(report.limits, complete_limits());
    assert!(
        probe.take_report().is_none(),
        "the report is given only once"
    );
}

#[test]
fn a_zone_missing_from_the_completing_read_is_filled_by_a_later_one() {
    let mut probe = TaskFactsProbe::default();
    probe.record(Some(facts(complete_limits(), None)));

    // The limits are known, but the line is held back while the zone may
    // still arrive, so it is not logged without it.
    assert!(probe.wants_read());
    assert!(probe.take_report().is_none());

    // A failed read in between spends an attempt and changes nothing else.
    probe.record(None);
    assert!(probe.wants_read());

    probe.record(Some(facts(TaskLimits::default(), Some("us-east-1b"))));
    assert!(!probe.wants_read());
    let report = probe.take_report().expect("settled once the zone arrives");
    assert_eq!(report.availability_zone.as_deref(), Some("us-east-1b"));
    assert_eq!(report.limits, complete_limits());
}

#[test]
fn the_probe_gives_up_on_a_zone_that_never_arrives() {
    let mut probe = TaskFactsProbe::default();
    probe.record(Some(facts(complete_limits(), None)));

    for _ in 0..ZONE_EXTRA_READS {
        assert!(probe.wants_read());
        assert!(probe.take_report().is_none());
        probe.record(Some(facts(complete_limits(), None)));
    }

    assert!(!probe.wants_read(), "zone reads are bounded");
    let report = probe
        .take_report()
        .expect("reports without a zone at the bound");
    assert_eq!(report.availability_zone, None);
    assert_eq!(report.limits, complete_limits());
}

#[test]
fn reads_before_the_limits_are_known_do_not_spend_zone_attempts() {
    let mut probe = TaskFactsProbe::default();
    // Far more failed and partial reads than the zone bound, all while the
    // limits are still incomplete.
    for _ in 0..(ZONE_EXTRA_READS * 3) {
        probe.record(None);
        probe.record(Some(facts(
            TaskLimits {
                cpu_vcpus: Some(1.0),
                memory_mib: None,
            },
            None,
        )));
        assert!(probe.wants_read());
    }

    probe.record(Some(facts(complete_limits(), None)));
    assert!(
        probe.wants_read(),
        "the full zone allowance remains once the limits complete",
    );
    assert!(probe.take_report().is_none());
}

#[test]
fn parses_user_and_kernel_cpu_split_when_present() {
    let json = r#"{
        "read": "2026-07-18T00:00:20Z",
        "preread": "2026-07-18T00:00:10Z",
        "cpu_stats": {
            "cpu_usage": {
                "total_usage": 8000000000,
                "usage_in_usermode": 5000000000,
                "usage_in_kernelmode": 3000000000
            }
        },
        "precpu_stats": {
            "cpu_usage": {
                "total_usage": 3000000000,
                "usage_in_usermode": 2000000000,
                "usage_in_kernelmode": 1000000000
            }
        },
        "memory_stats": { "usage": 100, "limit": 200 }
    }"#;
    let parsed: StatsResponse = serde_json::from_str(json).unwrap();
    let sample = Sample::from_stats_response(&parsed).unwrap();
    assert_eq!(sample.cpu_user_usage, Some(5_000_000_000));
    assert_eq!(sample.cpu_kernel_usage, Some(3_000_000_000));
    assert_eq!(sample.cpu_previous_user_usage, Some(2_000_000_000));
    assert_eq!(sample.cpu_previous_kernel_usage, Some(1_000_000_000));

    let derived = derive(None, &sample, TaskLimits::default());
    assert_eq!(derived.cpu_cores_used, Some(0.5));
    assert_eq!(derived.cpu_user_cores_used, Some(0.3));
    assert_eq!(derived.cpu_kernel_cores_used, Some(0.2));
}

#[test]
fn user_and_kernel_cpu_split_is_none_when_absent() {
    let json = r#"{
        "read": "2026-07-18T00:00:00Z",
        "cpu_stats": { "cpu_usage": { "total_usage": 1000 } },
        "memory_stats": { "usage": 100, "limit": 200 }
    }"#;
    let parsed: StatsResponse = serde_json::from_str(json).unwrap();
    let sample = Sample::from_stats_response(&parsed).unwrap();
    assert_eq!(sample.cpu_user_usage, None);
    assert_eq!(sample.cpu_kernel_usage, None);
    assert_eq!(sample.cpu_previous_user_usage, None);
    assert_eq!(sample.cpu_previous_kernel_usage, None);
}
