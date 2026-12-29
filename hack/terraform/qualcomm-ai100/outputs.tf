output "machine" {
  value = "${var.instance_type} in ${data.aws_subnet.machine.availability_zone}, stops after ${var.max_minutes} minutes"
}

output "quota_vcpus" {
  value = data.aws_servicequotas_service_quota.vcpus.value
}

output "ssh" {
  value = "ssh ubuntu@${aws_instance.machine.public_ip}"
}
