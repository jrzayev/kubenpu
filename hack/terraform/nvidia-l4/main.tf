terraform {
  required_providers {
    google = {
      source = "hashicorp/google"
    }
  }
}

provider "google" {
  project = var.project
  region  = var.region
  zone    = var.zone
}

data "google_compute_zones" "available" {
  region = var.region
}

output "available_zones" {
  value = data.google_compute_zones.available.names
}

resource "google_compute_instance" "gpu" {
  name         = "gpu"
  machine_type = "g2-standard-8"
  zone         = var.zone

  boot_disk {
    initialize_params {
      image = "deeplearning-platform-release/common-cu129-ubuntu-2404-nvidia-580"
      size  = 100
      type  = "pd-balanced"
    }
  }

  network_interface {
    network = "default"

    access_config {}
  }

  metadata = {
    ssh-keys = "ubuntu:${trimspace(file(pathexpand(var.public_key_path)))}"
  }

  scheduling {
    automatic_restart           = false
    on_host_maintenance         = "TERMINATE"
    instance_termination_action = "STOP"
    max_run_duration {
      seconds = 18000
    }
  }
}

output "ssh" {
  value = "ssh ubuntu@${google_compute_instance.gpu.network_interface[0].access_config[0].nat_ip}"
}
