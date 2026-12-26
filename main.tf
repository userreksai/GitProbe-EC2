terraform {
  required_version = "= 1.11.4"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
  }
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}

variable "ticket" {
  type = object({
    account = string
    region  = string
    target  = string
    id      = string
    name    = string
    image   = string
    type    = string
    key     = string
    subnet  = string
    groups  = list(string)
    disk    = number
  })
}

provider "aws" {
  region              = var.ticket.region
  allowed_account_ids = [var.ticket.account]
}

locals {
  tags = {
    Name      = var.ticket.name
    ManagedBy = "GitProbe"
    Target    = var.ticket.target
    RequestId = var.ticket.id
  }
}

resource "aws_instance" "requested" {
  ami                         = var.ticket.image
  instance_type               = var.ticket.type
  key_name                    = var.ticket.key
  subnet_id                   = var.ticket.subnet
  vpc_security_group_ids      = var.ticket.groups
  associate_public_ip_address = false
  tags                        = local.tags
  volume_tags                 = local.tags
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.ticket.disk
    encrypted             = true
    delete_on_termination = true
  }
  lifecycle {
    prevent_destroy = true
  }
}

output "instance_id" {
  value = aws_instance.requested.id
}

output "private_ip" {
  value = aws_instance.requested.private_ip
}
