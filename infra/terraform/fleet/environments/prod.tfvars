environment = "prod"

coordinator_url = "https://rp2-coordinator.shieldbattery.net"

# Production runs only promoted images: `stable` is moved onto a tested SHA by the
# promote workflow, and each fresh task launch picks it up with no task-def churn.
relay_image_tag = "stable"

# Sized by measurement, against the worst Fargate placement rather than the
# average. Fargate lands an ARM64 task on a Graviton2, Graviton3 or Graviton4
# host, and relay CPU per delivered turn follows the generation for the task's
# whole life: about 45-60 us on Graviton4, 140-225 us on Graviton3 and 250-730
# us on Graviton2. A 1 vCPU task serves ~600 connected players on the fastest
# and only ~150-250 on the slowest. Smaller Fargate classes
# also hit their network/connection-tracking allowances before CPU (0.25 vCPU
# degrades near 100 players, 0.5 near 300), and past either limit the failure
# mode is silent packet loss into live games. ARM64 because the relay image
# publishes multi-arch and Graviton runs ~20% cheaper per vCPU-hour.
task_cpu         = 1024
task_memory      = 2048
cpu_architecture = "ARM64"

# Regions sized apart from the rest, from relay task stats through 2026-12-01.
# Peak figures are a region's busiest ten minutes costed at the slowest host
# generation it draws. Revisit when a region's load moves: the coordinator
# runs one relay per region and does not scale out under load.
#   kr       — peaked at 0.77 cores on a 1 vCPU task with load still growing
#              ~50% a week; the same hour on a Graviton2 host needs ~1.2 cores.
#   eu-north — peak ~0.25 cores, within what a 0.5 vCPU task carries cleanly
#              (stalls begin near 0.38 cores). It has drawn only Graviton3 and
#              Graviton4 hosts; a Graviton2 draw would put its peak past that.
# ca-east and au ran at 0.5 vCPU for two days and went back to the default:
# at that size they draw Graviton2 hosts, on which their peaks need 0.30-0.43
# cores.
region_task_sizes = {
  kr       = { cpu = 2048, memory = 4096 }
  eu-north = { cpu = 512, memory = 1024 }
}

# Relay ack-beacon pacing, rolled out a region at a time. A paced relay folds
# its per-turn cursor writes to a client into at most one per interval, which
# cut relay-to-client bytes by 18-24% in a measured 1v1. The cost is a client
# retiring its unacked window up to an interval later while its datagram acks
# are being lost. A region picks a change up at its next task launch, so it
# reaches a running relay only when that relay is replaced (11-13 hours).
#   sg — the first region: the busiest of the small ones (~400 client
#        connections a day), so a surprise is bounded but would still show.
#        Its first paced weekend matched the unpaced baseline for stalls and
#        drops and sent about 58 fewer bytes per client turn (7% of its bytes).
#   sa-east — the mid-sized step before the largest regions: nearly three
#        times sg's traffic, and the smallest relay-to-relay share of the
#        mid-sized regions, so the saving is the easiest to read there.
#        Its first paced day matched the unpaced baseline for stalls and
#        drops and sent about 67 fewer bytes per client turn (9% of its bytes).
#   kr — the largest region by far (about eight times sa-east's traffic and
#        about half the fleet's internet egress), so most of the saving is
#        here. Its first two paced days matched the unpaced baseline for
#        stalls, drops and relay CPU and sent about 55 fewer bytes per client
#        turn (16% of its bytes).
#   the other eight — paced together once kr read clean. That leaves no
#        unpaced region to compare against, so read each against its own
#        earlier days.
region_beacon_min_interval_ms = {
  sg         = 150
  sa-east    = 150
  kr         = 150
  us-east    = 150
  us-west    = 150
  eu-central = 150
  ca-east    = 150
  eu-north   = 150
  hk         = 150
  au         = 150
  mx         = 150
}

# UDP/443 beside the primary relay port, for clients whose networks filter UDP
# to it. Proven on staging: the low-port bind works and filtered clients win on
# 443 after the dial race's stagger.
extra_relay_ports = [443]
