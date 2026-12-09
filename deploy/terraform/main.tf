# Minimal Terraform for the planned Oracle Ampere (2 OCPU / 12GB) node (C-13).
# Not applied; provided as deployable IaC. Requires provider credentials.

terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 5"
    }
  }
}

variable "compartment_id" { type = string }
variable "ssh_public_key" { type = string }

resource "oci_core_instance" "taintgate" {
  availability_domain = var.availability_domain
  compartment_id      = var.compartment_id
  shape               = "VM.Standard.A1.Flex"

  shape_config {
    ocpus         = 2
    memory_in_gbs = 12
  }

  source_details {
    source_type = "image"
    source_id   = var.image_id
  }

  metadata = {
    ssh_authorized_keys = var.ssh_public_key
  }
}

variable "availability_domain" { type = string }
variable "image_id" { type = string }
