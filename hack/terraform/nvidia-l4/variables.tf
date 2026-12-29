variable "project" {
  description = "Google Cloud project ID"
  type        = string
}

variable "region" {
  description = "Google Cloud region"
  type        = string
  default     = "europe-west4"
}

variable "zone" {
  description = "Google Cloud zone"
  type        = string
  default     = "europe-west4-a"
}

variable "public_key_path" {
  description = "SSH public key"
  type        = string
  default     = "~/.ssh/id_rsa.pub"
}
