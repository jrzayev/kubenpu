variable "project" {
  description = "Google Cloud project ID"
  type        = string
}

variable "zone" {
  description = "Google Cloud zone"
  type        = string
  default     = "europe-west4-b"
}

variable "accelerator_type" {
  description = "TPU type and number of chips"
  type        = string
  default     = "v5litepod-1"
}

variable "runtime_version" {
  description = "TPU software version"
  type        = string
  default     = "v2-alpha-tpuv5-lite"
}

variable "spot" {
  description = "Use a Spot VM, cheaper but Google can take it back at any time"
  type        = bool
  default     = true
}
