output "accelerator_types" {
  value = [for t in data.google_tpu_v2_accelerator_types.available.types : t if startswith(t, "v5litepod")]
}

output "ssh" {
  value = "gcloud compute tpus tpu-vm ssh ${google_tpu_v2_vm.tpu.name} --project ${var.project} --zone ${var.zone} --ssh-key-file ~/.ssh/id_rsa"
}
