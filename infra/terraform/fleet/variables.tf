variable "environment" {
  type        = string
  description = "Isolated deployment environment. Drives every environment-scoped name (cluster, task family, IAM user, SSM path, log group)."

  validation {
    condition     = contains(["staging", "prod"], var.environment)
    error_message = "environment must be either \"staging\" or \"prod\"."
  }
}

variable "repo_name" {
  type        = string
  description = "ECR repository name for the relay image. Must match the account stack's repo_name."
  default     = "rp2-relay"
}

variable "relay_image_tag" {
  type        = string
  description = "Image tag the task definitions pull. Prod tracks the promoted `stable` tag; staging tracks `latest`."
  default     = "stable"
}

variable "cpu_architecture" {
  type        = string
  description = "Task CPU architecture. Flip to ARM64 only once the relay image is published multi-arch; a mismatch fails the task at launch."
  default     = "X86_64"
}

variable "task_cpu" {
  type        = number
  description = "Fargate task CPU units."
  default     = 256
}

variable "task_memory" {
  type        = number
  description = "Fargate task memory in MiB."
  default     = 512
}

variable "region_task_sizes" {
  type = map(object({
    cpu    = number
    memory = number
  }))
  description = "Per-region task sizes, keyed by coordinator region id, for regions whose load differs enough from the rest to warrant their own size. A region absent here runs task_cpu / task_memory. Each pair must be a size Fargate offers (e.g. 512/1024, 1024/2048, 2048/4096)."
  default     = {}

  # A misspelled region id would otherwise be ignored silently, leaving that
  # region on the environment-wide size while the tfvars claims otherwise.
  validation {
    condition     = alltrue([for id in keys(var.region_task_sizes) : contains(keys(local.regions), id)])
    error_message = "region_task_sizes may only name regions this environment runs (see region-catalog.json)."
  }
}

variable "beacon_min_interval_ms" {
  type        = number
  description = "Minimum spacing in milliseconds between a relay's ack-beacon writes to one client (RELAY_BEACON_MIN_INTERVAL_MS). 0 writes on every cursor advance, one packet per client turn; a few turns' worth (e.g. 150) cuts that egress, at the cost of clients force-retiring their unacked window up to that much later when datagram acks are being lost. Advances held back are always sent in a trailing write."
  default     = 0

  validation {
    condition     = var.beacon_min_interval_ms >= 0 && floor(var.beacon_min_interval_ms) == var.beacon_min_interval_ms
    error_message = "beacon_min_interval_ms must be a whole number of milliseconds, 0 or more."
  }
}

variable "region_beacon_min_interval_ms" {
  type        = map(number)
  description = "Per-region beacon_min_interval_ms, keyed by coordinator region id, for rolling pacing out (or back) one region at a time. A region absent here runs beacon_min_interval_ms."
  default     = {}

  # A misspelled region id would otherwise be ignored silently, leaving that
  # region on the environment-wide interval while the tfvars claims otherwise.
  validation {
    condition     = alltrue([for id in keys(var.region_beacon_min_interval_ms) : contains(keys(local.regions), id)])
    error_message = "region_beacon_min_interval_ms may only name regions this environment runs (see region-catalog.json)."
  }

  validation {
    condition     = alltrue([for ms in values(var.region_beacon_min_interval_ms) : ms >= 0 && floor(ms) == ms])
    error_message = "region_beacon_min_interval_ms values must be whole numbers of milliseconds, 0 or more."
  }
}

variable "coordinator_url" {
  type        = string
  description = "Base URL of the coordinator the relays enroll with (RELAY_COORDINATOR_URL)."
}

variable "coordinator_bootstrap_secret" {
  type        = string
  description = "Relay bootstrap secret (RELAY_COORDINATOR_SECRET), stored in SSM. Pass via TF_VAR_coordinator_bootstrap_secret; keep it out of the tfvars files."
  sensitive   = true
}

variable "relay_port" {
  type        = number
  description = "Primary UDP port the relay listens on for QUIC (game clients and peer relays), and the first in clients' dial preference. It feeds the security groups, the task definitions, and the coordinator config output alike; the coordinator passes it to each relay at launch."
  default     = 14900
}

variable "extra_relay_ports" {
  type        = list(number)
  description = "Further UDP ports every relay serves beside relay_port, for clients whose networks filter UDP to it (e.g. 443). They feed the security groups, the task definitions' port mappings, and the coordinator config output, which also passes them to each relay at launch; their order is the clients' dial preference after relay_port."
  default     = []
}

variable "container_name" {
  type        = string
  description = "Relay container name in the task definitions. The coordinator targets this name when injecting per-launch environment overrides, so the task definitions and the coordinator config output must agree on it."
  default     = "relay"
}

variable "log_retention_days" {
  type        = number
  description = "CloudWatch retention for the relay log group, in days."
  default     = 30
}

variable "create_coordinator_access_key" {
  type        = bool
  description = <<-EOT
    Whether to mint an access key for the coordinator IAM user. The key material
    lands in Terraform state, which is acceptable here because state is kept in a
    private, encrypted S3 bucket. Set false to create the key manually in the
    console instead and leave it out of state.
  EOT
  default     = true
}
