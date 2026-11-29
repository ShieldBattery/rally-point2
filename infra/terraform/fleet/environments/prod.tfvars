environment = "prod"

coordinator_url = "https://rp2-coordinator.shieldbattery.net"

# Production runs only promoted images: `stable` is moved onto a tested SHA by the
# promote workflow, and each fresh task launch picks it up with no task-def churn.
relay_image_tag = "stable"

# Sized by measurement, against the worst Fargate placement rather than the
# average: relay CPU per delivered turn is fixed for a task's life but differs
# 3-5x between placements doing identical work (about 55-100 us on a good one,
# 250-450 us on a bad one). A 1 vCPU ARM64 task serves ~600 connected players
# on a good placement and only ~150-250 on a bad one. Smaller Fargate classes
# also hit their network/connection-tracking allowances before CPU (0.25 vCPU
# degrades near 100 players, 0.5 near 300), and past either limit the failure
# mode is silent packet loss into live games. ARM64 because the relay image
# publishes multi-arch and Graviton runs ~20% cheaper per vCPU-hour.
task_cpu         = 1024
task_memory      = 2048
cpu_architecture = "ARM64"

# Regions sized apart from the rest, from 30 days of relay task stats ending
# 2026-11-29. Peak figures are a region's busiest ten minutes costed at the
# worst placement it drew. Revisit when a region's load moves: the coordinator
# runs one relay per region and does not scale out under load.
#   kr       — peaked at 0.77 cores with load still growing ~50% a week; the
#              same hour on a bad placement would need ~1.2 cores.
#   ca-east, eu-north, au — peak at most ~0.25 cores, within what a 0.5 vCPU
#              task carries cleanly (stalls begin near 0.38 cores).
region_task_sizes = {
  kr       = { cpu = 2048, memory = 4096 }
  ca-east  = { cpu = 512, memory = 1024 }
  eu-north = { cpu = 512, memory = 1024 }
  au       = { cpu = 512, memory = 1024 }
}

# UDP/443 beside the primary relay port, for clients whose networks filter UDP
# to it. Proven on staging: the low-port bind works and filtered clients win on
# 443 after the dial race's stagger.
extra_relay_ports = [443]
