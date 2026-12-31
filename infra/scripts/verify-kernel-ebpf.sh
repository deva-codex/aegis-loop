#!/usr/bin/env bash
set -euo pipefail

# Standalone pre-flight check for Tetragon v1.8.0 + Falco v0.45.2 (modern_ebpf)
KVER="$(uname -r)"
echo "Kernel version: ${KVER}"

MAJOR="$(echo "${KVER}" | cut -d. -f1)"
MINOR="$(echo "${KVER}" | cut -d. -f2)"
if [ "${MAJOR}" -lt 5 ] || { [ "${MAJOR}" -eq 5 ] && [ "${MINOR}" -lt 10 ]; }; then
  echo "FAIL: Kernel >= 5.10 required (recommended >= 6.8 for modern_ebpf + BPF LSM)"
  exit 1
fi

if [ -r /sys/kernel/btf/vmlinux ]; then
  echo "OK: /sys/kernel/btf/vmlinux present"
else
  echo "FAIL: Kernel BTF missing; Tetragon CO-RE and Falco modern_ebpf require CONFIG_DEBUG_INFO_BTF=y"
  exit 1
fi

CFG="/boot/config-${KVER}"
if [ -r "${CFG}" ]; then
  for flag in CONFIG_BPF=y CONFIG_BPF_SYSCALL=y CONFIG_DEBUG_INFO_BTF=y CONFIG_BPF_KPROBE_OVERRIDE=y CONFIG_BPF_LSM=y; do
    if grep -q "^${flag}" "${CFG}"; then
      echo "OK: ${flag}"
    else
      echo "WARN: ${flag} missing in ${CFG}"
    fi
  done
fi

LSMS="$(cat /sys/kernel/security/lsm 2>/dev/null || true)"
echo "Active LSMs: ${LSMS}"
if echo "${LSMS}" | grep -qw "bpf"; then
  echo "OK: BPF LSM active (TOCTOU-resistant LSM hooks available)"
else
  echo "WARN: 'bpf' not in /sys/kernel/security/lsm; add 'lsm=...,bpf' to GRUB_CMDLINE_LINUX for LSM enforcement"
fi
