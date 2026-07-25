#!/usr/bin/env bash
set -e

# Privileged Kernel Evidence Archiver (JG-GAP-050)
GIT_SHA=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
TIMESTAMP=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
OUTPUT_FILE="kernel_evidence_${GIT_SHA}.json"

echo "🔍 [EVIDENCE] Collecting privileged kernel evidence for commit ${GIT_SHA}..."

KERNEL_VER=$(uname -r 2>/dev/null || echo "unknown")
ARCH=$(uname -m 2>/dev/null || echo "unknown")
ACTIVE_LSMS=$(cat /sys/kernel/security/lsm 2>/dev/null || echo "unreadable")
CGROUP_V2_MOUNT=$(mount | grep cgroup2 | head -n 1 || echo "not_mounted")
BPF_FS_MOUNT=$(mount | grep bpf | head -n 1 || echo "not_mounted")

PINNED_LINKS="[]"
if [ -d "/sys/fs/bpf/jinnguard" ]; then
    PINNED_LINKS=$(ls /sys/fs/bpf/jinnguard 2>/dev/null | python3 -c "import sys, json; print(json.dumps([l.strip() for l in sys.stdin]))")
fi

python3 -c "
import json

evidence = {
    'schema': 'jinnguard/kernel-evidence@1',
    'timestamp_utc': '${TIMESTAMP}',
    'git_commit': '${GIT_SHA}',
    'kernel': {
        'release': '${KERNEL_VER}',
        'architecture': '${ARCH}',
        'active_lsms': '${ACTIVE_LSMS}',
        'cgroup_v2_mount': '${CGROUP_V2_MOUNT}',
        'bpf_fs_mount': '${BPF_FS_MOUNT}',
        'pinned_bpf_links': ${PINNED_LINKS}
    }
}

with open('${OUTPUT_FILE}', 'w') as f:
    json.dump(evidence, f, indent=2)
"

echo "✅  [EVIDENCE] Kernel evidence archived to ./${OUTPUT_FILE}"
cat "${OUTPUT_FILE}"
