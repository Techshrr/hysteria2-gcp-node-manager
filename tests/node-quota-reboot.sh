#!/usr/bin/env bash
# Only SSH into this script's loopback-forwarded, throwaway QEMU guest.
set -euo pipefail
umask 077
repo=$PWD
work=$(mktemp -d)
vm_pid=''
cleanup() {
    if [[ -n $vm_pid ]]; then
        kill "$vm_pid" 2>/dev/null || true
        wait "$vm_pid" || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
image=noble-server-cloudimg-amd64.img
base=https://cloud-images.ubuntu.com/noble/current
for name in SHA256SUMS SHA256SUMS.gpg "$image"; do
    curl -fsS --retry 3 --max-time 300 "$base/$name" -o "$name"
done
gpgv --keyring /usr/share/keyrings/ubuntu-cloudimage-keyring.gpg SHA256SUMS.gpg SHA256SUMS
awk -v name="*$image" '$2 == name {print}' SHA256SUMS > expected
sha256sum -c expected
qemu-img resize -f qcow2 "$image" 10G
ssh-keygen -q -t ed25519 -N '' -f ci-key
cat > user-data <<EOF
#cloud-config
ssh_pwauth: false
ssh_authorized_keys:
  - $(cat ci-key.pub)
EOF
echo 'instance-id: node-quota-ci' > meta-data
cloud-localds seed.img user-data meta-data
accel=(-accel tcg,thread=multi)
if [[ -e /dev/kvm ]]; then
    sudo setfacl -m "u:$(id -un):rw" /dev/kvm
    accel=(-accel kvm -cpu host)
fi
qemu-system-x86_64 "${accel[@]}" -smp 2 -m 2048 -display none -monitor none \
    -serial "file:$work/console" -drive "file=$image,format=qcow2,if=virtio" \
    -drive file=seed.img,format=raw,if=virtio,readonly=on \
    -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:22281-:22 &
vm_pid=$!
guest=(ssh -T -p 22281 -i ci-key -o Compression=no -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=3
       -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$work/known_hosts" ubuntu@127.0.0.1)
wait_guest() {
    local old=${1:-} boot
    for ((i=0; i<150; i++)); do
        kill -0 "$vm_pid"
        if boot=$("${guest[@]}" cat /proc/sys/kernel/random/boot_id 2>/dev/null) &&
           [[ -n $boot && $boot != "$old" ]]; then
            return
        fi
        sleep 2
    done
    echo 'Timed out waiting for disposable guest' >&2
    return 1
}
wait_guest
"${guest[@]}" 'cloud-init status --wait >/dev/null'
cd "$repo"
version=$(python3 -c 'from gcp_node.release import PRODUCT_VERSION; print(PRODUCT_VERSION)')
bundle=$(python3 -m gcp_node.release_build --repo . --commit "$(git rev-parse HEAD)" --version "$version" --parent "$work")
openssl genpkey -algorithm ED25519 -out "$work/sign.pem"
openssl pkey -in "$work/sign.pem" -pubout -outform DER -out "$work/public.der"
openssl pkeyutl -sign -inkey "$work/sign.pem" -rawin -in "$bundle/manifest.json" -out "$bundle/manifest.sig"
rm "$work/sign.pem"
cd "$work"
"${guest[@]}" 'sudo install -d -m 700 /root/quota-ci'
tar -czf - -C "$bundle" manifest.json manifest.sig bundle.zip -C "$work" public.der \
    -C "$repo" gcp_node tests/node_quota_guest_ci.py |
    "${guest[@]}" 'sudo tar -xzf - -C /root/quota-ci'
probe=(sudo python3 -I -B /root/quota-ci/tests/node_quota_guest_ci.py)
"${guest[@]}" "${probe[@]}" install
"${guest[@]}" "${probe[@]}" arm
# Transport across the guest's default virtio NIC, with SSH compression off.
count=$("${guest[@]}" 'head -c 8388608 /dev/zero' | wc -c)
[[ $count -eq 8388608 ]]
"${guest[@]}" "${probe[@]}" suspended
old_boot=$("${guest[@]}" cat /proc/sys/kernel/random/boot_id)
"${guest[@]}" 'sudo systemctl reboot --no-block' || [[ $? -eq 255 ]]
wait_guest "$old_boot"
"${guest[@]}" "${probe[@]}" recover
