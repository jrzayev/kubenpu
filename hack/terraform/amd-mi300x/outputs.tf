output "price_hourly" {
  value = try(data.digitalocean_sizes.machine.sizes[0].price_hourly, null)
}

output "ssh" {
  value = "ssh root@${digitalocean_droplet.machine.ipv4_address}"
}
