variable "region" {
  description = "AWS region"
  type        = string
  default     = "eu-central-1"
}

variable "instance_type" {
  description = "EC2 instance type"
  type        = string
  default     = "dl2q.24xlarge"
}

variable "spot" {
  description = "Use a Spot instance, cheaper but AWS can take it back at any time"
  type        = bool
  default     = false
}

variable "max_minutes" {
  description = "The machine deletes itself after this many minutes"
  type        = number
  default     = 180
}

variable "reload_driver" {
  description = "Load the driver of the cards again after the firmware is installed"
  type        = bool
  default     = true
}

variable "public_key_path" {
  description = "SSH public key"
  type        = string
  default     = "~/.ssh/id_rsa.pub"
}
