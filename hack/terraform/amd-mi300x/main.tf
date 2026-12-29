terraform {
  required_providers {
    digitalocean = {
      source = "digitalocean/digitalocean"
    }
    http = {
      source = "hashicorp/http"
    }
  }
}

locals {
  my_ip = "${chomp(data.http.my_ip.response_body)}/32"
}

provider "digitalocean" {
  token = trimspace(file(pathexpand("~/.config/digitalocean/token")))
}

data "http" "my_ip" {
  url = "https://checkip.amazonaws.com"
}

data "digitalocean_sizes" "machine" {
  filter {
    key    = "slug"
    values = [var.size]
  }

  filter {
    key    = "regions"
    values = [var.region]
  }
}

data "digitalocean_image" "machine" {
  slug = var.image
}

resource "digitalocean_ssh_key" "machine" {
  name       = "kubenpu-amd-mi300x"
  public_key = file(pathexpand(var.public_key_path))
}

resource "digitalocean_droplet" "machine" {
  name      = "kubenpu-amd-mi300x"
  region    = var.region
  size      = var.size
  image     = data.digitalocean_image.machine.id
  ssh_keys  = [digitalocean_ssh_key.machine.fingerprint]
  user_data = file("${path.module}/setup.sh")

  lifecycle {
    precondition {
      condition     = try(data.digitalocean_sizes.machine.sizes[0].available, false)
      error_message = "${var.size} is not available in ${var.region} for this account."
    }
  }
}

resource "digitalocean_firewall" "ssh" {
  name        = "kubenpu-amd-mi300x"
  droplet_ids = [digitalocean_droplet.machine.id]

  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = [local.my_ip]
  }

  outbound_rule {
    protocol              = "tcp"
    port_range            = "1-65535"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }

  outbound_rule {
    protocol              = "udp"
    port_range            = "1-65535"
    destination_addresses = ["0.0.0.0/0", "::/0"]
  }
}
