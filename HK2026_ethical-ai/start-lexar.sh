#!/usr/bin/env bash
set -euo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
drive_dir=$(dirname -- "$(dirname -- "$project_dir")")
image="$drive_dir/hk2026-docker.ext4"
runtime=/run/hk2026-lexar
mount_dir="$runtime/storage"
socket="$runtime/docker.sock"
containerd_socket="$runtime/containerd.sock"

sudo -v
sudo install -d -m 0755 "$runtime" "$mount_dir"
if ! sudo mountpoint -q "$mount_dir"; then
    if [[ ! -e "$image" ]]; then
        pending="$image.incomplete"
        [[ ! -e "$pending" ]] || { printf 'Inspect the incomplete disk image at %s\n' "$pending" >&2; exit 1; }
        truncate -s 24G "$pending"
        mkfs.ext4 -q -L HK2026Docker "$pending"
        mv -- "$pending" "$image"
    fi
    sudo mount -o loop "$image" "$mount_dir"
fi

if sudo systemctl is-active --quiet hk2026-lexar-docker &&
    ! sudo systemctl show -p ExecStart --value hk2026-lexar-docker | grep -Fq -- "--containerd=$containerd_socket"; then
    sudo systemctl stop hk2026-lexar-docker
fi
if ! sudo systemctl is-active --quiet hk2026-lexar-containerd; then
    printf 'version = 3\n' | sudo tee "$runtime/containerd.toml" >/dev/null
    sudo systemd-run --unit=hk2026-lexar-containerd --collect -- "$(command -v containerd)" --config "$runtime/containerd.toml" --root "$mount_dir/containerd" --state "$runtime/containerd-state" --address "$containerd_socket"
fi
for ((attempt=0; attempt<30; attempt++)); do
    if sudo ctr --address "$containerd_socket" version >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
if ! sudo ctr --address "$containerd_socket" version >/dev/null 2>&1; then
    sudo journalctl -u hk2026-lexar-containerd --no-pager -n 60 >&2
    exit 1
fi

# Run a dedicated daemon so the existing host daemon retains its storage configuration.
if ! sudo docker --host "unix://$socket" info >/dev/null 2>&1; then
    printf '{}\n' | sudo tee "$runtime/daemon.json" >/dev/null
    sudo systemd-run --unit=hk2026-lexar-docker --collect --         "$(command -v dockerd)"         --config-file="$runtime/daemon.json"         --containerd="$containerd_socket" \
        --host="unix://$socket"         --data-root="$mount_dir/docker"         --exec-root="$runtime/exec"         --pidfile="$runtime/dockerd.pid"         --bridge=none         --default-address-pool=base=172.31.240.0/20,size=26
    for ((attempt=0; attempt<30; attempt++)); do
        if sudo docker --host "unix://$socket" info >/dev/null 2>&1; then
            break
        fi
        sleep 2
    done
fi

if ! sudo docker --host "unix://$socket" info >/dev/null 2>&1; then
    sudo journalctl -u hk2026-lexar-docker --no-pager -n 60 >&2
    exit 1
fi
cd "$project_dir"
sudo env DOCKER_HOST="unix://$socket" bash start-online.sh
