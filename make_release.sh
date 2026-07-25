#!/usr/bin/env bash
set -e

# Define names and destination paths
ARCHIVE_NAME="jinn_guard_v1.0.0_release.zip"
EXPORT_DIR="jinn_guard_submission"

echo "📦 [ARCHIVER] Initializing clean packaging environment..."
rm -rf "$EXPORT_DIR" "$ARCHIVE_NAME"
mkdir -p "$EXPORT_DIR"

# ── Enterprise binary ─────────────────────────────────────────────────────────
# FIX (JG-GAP-005): Build with --features enterprise so the release binary
# includes kernel telemetry and fleet policy support. A default-features build
# is a materially different product from the enterprise node installed in the
# field and must not be shipped as the release artifact.
echo "🔨 [BUILD] Compiling enterprise release binary..."
cargo build --release --features enterprise
mkdir -p "$EXPORT_DIR/dist"
cp target/release/ts_cli "$EXPORT_DIR/dist/jinnguard"
echo "✅  [BUILD] Binary written to $EXPORT_DIR/dist/jinnguard"

echo "🧹 [ARCHIVER] Cleaning Rust target files to minimize archive size..."
cargo clean

echo "📂 [ARCHIVER] Collecting verified production source vectors..."
cp -r ts_cli "$EXPORT_DIR/"
cp -r ts_checker "$EXPORT_DIR/"
cp -r jinnguard_py "$EXPORT_DIR/"
cp Cargo.toml "$EXPORT_DIR/"
cp Cargo.lock "$EXPORT_DIR/"
cp policy.yaml "$EXPORT_DIR/"
cp jinnguard_policy.json "$EXPORT_DIR/"
if [ -f "run_fabric_swarm.py" ]; then cp run_fabric_swarm.py "$EXPORT_DIR/"; fi
if [ -d "deploy" ]; then cp -r deploy "$EXPORT_DIR/"; fi
if [ -d "bpf" ]; then cp -r bpf "$EXPORT_DIR/"; fi

# ── eBPF objects ──────────────────────────────────────────────────────────────
# Prefer pre-built CI artifacts from dist/. Fall back to building from source
# if clang/llvm are available. All ten LSM+tracepoint objects are included.
if [ -d "dist" ] && ls dist/*.o &>/dev/null 2>&1; then
    echo "✅  [eBPF] Using pre-built objects from dist/"
    cp dist/*.o "$EXPORT_DIR/dist/" 2>/dev/null || true
elif command -v clang &>/dev/null && command -v make &>/dev/null; then
    echo "🔨  [eBPF] Building all BPF objects from source (clang found)..."
    make -C bpf
    cp bpf/lsm/*.o "$EXPORT_DIR/dist/" 2>/dev/null || true
    cp bpf/*.o "$EXPORT_DIR/dist/" 2>/dev/null || true
else
    echo "⚠️   [eBPF] No pre-built objects and clang not found — skipping eBPF objects"
    echo "            Install clang+llvm and run 'make -C bpf' to enable kernel enforcement."
fi

if [ -f "make_release.sh" ]; then cp make_release.sh "$EXPORT_DIR/"; fi

# ── Privileged Kernel Evidence Archiving (JG-GAP-050) ──────────────────────
if [ -f "scripts/collect_kernel_evidence.sh" ]; then
    echo "🔍 [EVIDENCE] Collecting privileged kernel evidence..."
    ./scripts/collect_kernel_evidence.sh
    cp kernel_evidence_*.json "$EXPORT_DIR/dist/kernel_evidence.json" 2>/dev/null || true
fi

# ── Release Bill of Materials (JG-GAP-005) ──────────────────────────────────
echo "📋 [BOM] Generating Release Bill of Materials (RELEASE_MANIFEST.json)..."
python3 -c "
import os, hashlib, json, time

dist_dir = '$EXPORT_DIR/dist'
manifest = {
    'schema': 'jinnguard/release-bom@1',
    'timestamp_unix': int(time.time()),
    'artifacts': {}
}

for root, _, files in os.walk(dist_dir):
    for f in sorted(files):
        p = os.path.join(root, f)
        rel = os.path.relpath(p, dist_dir)
        with open(p, 'rb') as fp:
            h = hashlib.sha256(fp.read()).hexdigest()
        manifest['artifacts'][rel] = f'sha256:{h}'

with open(f'{dist_dir}/RELEASE_MANIFEST.json', 'w') as fp:
    json.dump(manifest, fp, indent=2)
"
echo "✅  [BOM] Release Bill of Materials written to $EXPORT_DIR/dist/RELEASE_MANIFEST.json"

echo "🗜️  [ARCHIVER] Compressing workspace into secure production zip..."
zip -r "$ARCHIVE_NAME" "$EXPORT_DIR"

echo "🧹 [ARCHIVER] Cleaning up intermediate deployment directory..."
rm -rf "$EXPORT_DIR"

echo -e "\n🎯 [SUCCESS] Jinn Guard enterprise release is packed and ready!"
echo "📦 Archive File: ./$ARCHIVE_NAME"
ls -lh "$ARCHIVE_NAME"
