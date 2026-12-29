variable "region" {
  description = "DigitalOcean region"
  type        = string
  default     = "atl1"
}

variable "size" {
  description = "Droplet size"
  type        = string
  default     = "gpu-mi300x1-192gb"
}

variable "image" {
  description = "Droplet image, this one has the amdgpu driver and ROCm"
  type        = string
  default     = "gpu-amd-base"
}

variable "public_key_path" {
  description = "SSH public key"
  type        = string
  default     = "~/.ssh/id_rsa.pub"
}
