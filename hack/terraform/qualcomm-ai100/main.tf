terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
    http = {
      source = "hashicorp/http"
    }
  }
}

locals {
  my_ip = "${chomp(data.http.my_ip.response_body)}/32"
}

provider "aws" {
  region = var.region
}

data "http" "my_ip" {
  url = "https://checkip.amazonaws.com"
}

data "aws_ec2_instance_type" "machine" {
  instance_type = var.instance_type
}

data "aws_servicequotas_service_quota" "vcpus" {
  service_code = "ec2"
  quota_name   = var.spot ? "All DL Spot Instance Requests" : "Running On-Demand DL instances"
}

data "aws_ec2_instance_type_offerings" "zones" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

data "aws_subnets" "default" {
  filter {
    name   = "default-for-az"
    values = ["true"]
  }

  filter {
    name   = "availability-zone"
    values = data.aws_ec2_instance_type_offerings.zones.locations
  }
}

data "aws_subnet" "machine" {
  id = sort(data.aws_subnets.default.ids)[0]
}

data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

resource "aws_key_pair" "machine" {
  key_name   = "kubenpu-qualcomm-ai100"
  public_key = file(pathexpand(var.public_key_path))
}

resource "aws_security_group" "ssh" {
  name        = "kubenpu-qualcomm-ai100"
  description = "SSH from one address"
  vpc_id      = data.aws_subnet.machine.vpc_id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [local.my_ip]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "machine" {
  ami                                  = data.aws_ssm_parameter.ubuntu.insecure_value
  instance_type                        = var.instance_type
  subnet_id                            = data.aws_subnet.machine.id
  key_name                             = aws_key_pair.machine.key_name
  vpc_security_group_ids               = [aws_security_group.ssh.id]
  associate_public_ip_address          = true
  instance_initiated_shutdown_behavior = "terminate"

  user_data = templatefile("${path.module}/setup.sh.tftpl", {
    minutes       = var.max_minutes
    reload_driver = var.reload_driver
  })

  dynamic "instance_market_options" {
    for_each = var.spot ? [1] : []
    content {
      market_type = "spot"
    }
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 100
    iops                  = 4000
    throughput            = 1000
    delete_on_termination = true
  }

  metadata_options {
    http_tokens = "required"
  }

  tags = {
    Name = "kubenpu-qualcomm-ai100"
  }

  lifecycle {
    precondition {
      condition     = data.aws_servicequotas_service_quota.vcpus.value >= data.aws_ec2_instance_type.machine.default_vcpus
      error_message = "Quota '${data.aws_servicequotas_service_quota.vcpus.quota_name}' in ${var.region} is ${data.aws_servicequotas_service_quota.vcpus.value} vCPU, ${var.instance_type} needs ${data.aws_ec2_instance_type.machine.default_vcpus}."
    }
  }
}
