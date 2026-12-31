variable "libvirt_uri" {
  type    = string
  default = "qemu:///system"
}

variable "vm_name" {
  type    = string
  default = "aegis-loop-vm"
}

variable "storage_pool" {
  type    = string
  default = "default"
}

variable "libvirt_network" {
  type    = string
  default = "default"
}

variable "ubuntu_base_image_path" {
  type        = string
  description = "Absolute path to Ubuntu 24.04 LTS amd64 cloud image (.img/.qcow2) verified by SHA256SUMS"
}

variable "ssh_user" {
  type    = string
  default = "aegis"
}

variable "ssh_public_key_path" {
  type    = string
  default = "~/.ssh/id_ed25519.pub"
}

variable "memory_mib" {
  type        = number
  default     = 26624 # 26 GiB (reserves 6 GiB for 32 GB host OS)
  description = "VM RAM in MiB"
}

variable "vcpu_count" {
  type    = number
  default = 8
}

variable "disk_size_bytes" {
  type    = number
  default = 171798691840 # 160 GiB (reserves 40 GB on 200 GB host disk)
}

variable "k3s_version" {
  type    = string
  default = "v1.36.8+k3s1"
}
