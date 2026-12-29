terraform {
  required_providers {
    google-beta = {
      source = "hashicorp/google-beta"
    }
  }
}

provider "google-beta" {
  project = var.project
  zone    = var.zone
}

data "google_tpu_v2_accelerator_types" "available" {
  provider = google-beta
}

data "google_tpu_v2_runtime_versions" "available" {
  provider = google-beta
}

resource "google_tpu_v2_vm" "tpu" {
  provider = google-beta

  name             = "kubenpu-tpu"
  accelerator_type = var.accelerator_type
  runtime_version  = var.runtime_version

  network_config {
    network             = "default"
    enable_external_ips = true
  }

  scheduling_config {
    spot = var.spot
  }

  lifecycle {
    precondition {
      condition     = contains(data.google_tpu_v2_accelerator_types.available.types, var.accelerator_type)
      error_message = "${var.accelerator_type} is not offered in ${var.zone}."
    }

    precondition {
      condition     = contains(data.google_tpu_v2_runtime_versions.available.versions, var.runtime_version)
      error_message = "Runtime ${var.runtime_version} is not offered in ${var.zone}."
    }
  }
}
