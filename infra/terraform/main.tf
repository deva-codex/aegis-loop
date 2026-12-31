terraform {
  required_version = ">= 1.6.0"
  required_providers {
    libvirt = {
      source  = "dmacvicar/libvirt"
      version = "~> 0.9.9"
    }
  }
}

provider "libvirt" {
  uri = var.libvirt_uri
}

resource "libvirt_volume" "aegis_os_disk" {
  name   = "${var.vm_name}.qcow2"
  pool   = var.storage_pool
  format = "qcow2"
  size   = var.disk_size_bytes
  # Requires base Ubuntu 24.04 cloud image pre-downloaded; see infra/README.md
  backing_store = {
    path   = var.ubuntu_base_image_path
    format = "qcow2"
  }
}

resource "libvirt_cloudinit_disk" "aegis_seed" {
  name = "${var.vm_name}-seed.iso"
  pool = var.storage_pool
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    hostname        = var.vm_name
    ssh_user        = var.ssh_user
    ssh_public_key  = trimspace(file(var.ssh_public_key_path))
    k3s_version     = var.k3s_version
  })
}

resource "libvirt_domain" "aegis_vm" {
  name        = var.vm_name
  memory      = var.memory_mib
  memory_unit = "MiB"
  vcpu        = var.vcpu_count
  type        = "kvm"

  cpu = {
    mode = "host-passthrough"
  }

  os = {
    type         = "hvm"
    type_arch    = "x86_64"
    type_machine = "q35"
    boot_devices = ["hd"]
  }

  devices = {
    disks = [
      {
        source = {
          volume = {
            pool   = var.storage_pool
            volume = libvirt_volume.aegis_os_disk.name
          }
        }
        target = {
          dev = "vda"
          bus = "virtio"
        }
      },
      {
        device = "cdrom"
        source = {
          volume = {
            pool   = var.storage_pool
            volume = libvirt_cloudinit_disk.aegis_seed.name
          }
        }
        target = {
          dev = "sda"
          bus = "sata"
        }
      }
    ]
    interfaces = [
      {
        model = {
          type = "virtio"
        }
        source = {
          network = {
            network = var.libvirt_network
          }
        }
      }
    ]
    graphics = []
  }
}

output "vm_name" {
  value = libvirt_domain.aegis_vm.name
}

output "next_step" {
  value = "Run: virsh domifaddr ${libvirt_domain.aegis_vm.name} && ssh ${var.ssh_user}@<VM_IP> 'sudo /usr/local/bin/verify-kernel-ebpf.sh'"
}
