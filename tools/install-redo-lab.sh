#!/usr/bin/env bash
# RED-O: single-node, disposable Ubuntu laboratory installer.
# Review before executing as root. No application binaries are distributed.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive
usage() {
  cat <<'EOF'
Usage: sudo bash install-redo-lab.sh --project /path/to/RED-O --yes [--test] [--allow-external]
  --project DIR     Extracted RED-O final source directory (default: current directory)
  --yes             Confirm changes to a dedicated, disposable Ubuntu VM
  --test            Run the live rule suite after installation (replay always runs)
  --allow-external  With --test: allow the suite's TCP tests to 1.1.1.1
  --help            Print this help
Optional version overrides: GO_VERSION=goX.Y.Z, HELM_VERSION=v3.X.Y,
K3S_VERSION=vX.Y.Z+k3sN, TETRAGON_VERSION=X.Y.Z. Existing installations are reused.
Target: Ubuntu 24.04 LTS, amd64/arm64, systemd, real Linux kernel with BTF.
EOF
}
PROJECT=$PWD; YES=0; TEST=0; EXTERNAL=0
while (($#)); do
  case "$1" in
    --project) [[ $# -ge 2 ]] || { usage; exit 2; }; PROJECT=$2; shift 2;;
    --yes) YES=1; shift;;
    --test) TEST=1; shift;;
    --allow-external) EXTERNAL=1; shift;;
    -h|--help) usage; exit 0;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2;;
  esac
done
fail(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
step(){ printf '\n=== %s ===\n' "$*"; }
(( EUID == 0 )) || fail 'Run with sudo on a dedicated VM.'
(( YES )) || { usage; fail 'Explicit --yes is required.'; }
(( ! EXTERNAL || TEST )) || fail '--allow-external requires --test.'
PROJECT=$(realpath -e -- "$PROJECT") || fail 'Source directory not found.'
[[ -f "$PROJECT/go.mod" && -f "$PROJECT/tools/check_rules.py" && -f "$PROJECT/build.sh" && -f "$PROJECT/deployments/clickhouse/compose.yaml" ]] || fail 'Extract the final RED-O source archive first.'
# Never source project .env as shell code; it is a data file.
[[ ! -L "$PROJECT/.env" ]] || fail '.env must not be a symlink.'
[[ -r /etc/os-release ]] || fail 'Cannot identify the OS.'
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || fail 'This installer targets Ubuntu 24.04 LTS.'
[[ $(ps -p 1 -o comm=) == systemd ]] || fail 'systemd must be PID 1; use a VM, not a container.'
case $(uname -m) in x86_64) ARCH=amd64;; aarch64) ARCH=arm64;; *) fail 'Unsupported CPU architecture.';; esac
[[ -r /sys/kernel/btf/vmlinux ]] || fail 'Kernel BTF missing. Boot a supported Ubuntu generic kernel first.'
[[ $(nproc) -ge 2 ]] || fail 'At least 2 vCPUs required; 4 recommended.'
MEM_KB=$(awk '/MemTotal:/ {print $2}' /proc/meminfo)
(( MEM_KB >= 3500000 )) || fail 'At least 4 GB RAM recommended as minimum for this combined lab.'
FREE_KB=$(df -Pk /var/lib | awk 'END {print $4}')
(( FREE_KB >= 12000000 )) || fail 'At least 12 GB free on /var/lib filesystem required; 30+ GB recommended.'
STATE=/var/lib/redo-lab-bootstrap
if [[ -f "$STATE/project" ]]; then
  [[ $(cat "$STATE/project") == "$PROJECT" ]] || fail 'This VM was initialized for another RED-O directory.'
else
  if command -v k3s >/dev/null || command -v kubeadm >/dev/null || [[ -e /etc/rancher/k3s || -e /var/lib/rancher/k3s || -e /etc/kubernetes || -e /etc/systemd/system/k3s.service || -e /etc/systemd/system/k3s-agent.service ]]; then
    fail 'Existing Kubernetes/K3s detected. Refusing to modify an unmanaged cluster.'
  fi
  [[ ! -e "$PROJECT/.env" && ! -e "$PROJECT/configs/sensors.json" && ! -e "$PROJECT/data" ]] || fail 'Use a fresh extracted RED-O directory for the first install.'
  install -d -m 0700 "$STATE"
  printf '%s\n' "$PROJECT" > "$STATE/project"
fi
# Protect against parallel invocations on the same machine.
exec 9>"$STATE/install.lock"
flock -n 9 || fail 'Another installer is running.'
TMP=$(mktemp -d "$STATE/tmp.XXXXXXXX")
SMOKE_NAME=""
cleanup(){
  if [[ -n "$SMOKE_NAME" ]]; then k -n security-lab delete pod "$SMOKE_NAME" --ignore-not-found --wait=false >/dev/null 2>&1 || true; fi
  rm -rf -- "$TMP"
}
trap cleanup EXIT
trap 'printf "ERROR: installation stopped at line %s (exit %s). Inspect the preceding output; fix the cause and rerun with the same project.\n" "$LINENO" "$?" >&2' ERR
cd "$PROJECT"
unset KUBECONFIG K3S_URL K3S_TOKEN K3S_TOKEN_FILE K3S_CONFIG_FILE K3S_DATA_DIR K3S_KUBECONFIG_OUTPUT K3S_KUBECONFIG_MODE K3S_NODE_NAME K3S_CLUSTER_SECRET CH_URL CH_USER CH_PASSWORD WEB_USER WEB_PASSWORD DOCKER_HOST DOCKER_CONTEXT
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
export HOME=/root
fetch(){ curl --fail --silent --show-error --location --retry 4 --connect-timeout 15 --max-time 600 --proto '=https' "$1" -o "$2"; }
wait_until(){ local max=$1; shift; local end=$((SECONDS+max)); until "$@"; do (( SECONDS < end )) || return 1; sleep 3; done; }

step '1/8 Ubuntu packages, Docker Engine and Compose'
apt-get update
apt-get install -y ca-certificates curl gnupg jq python3 python3-venv git unzip tar gzip coreutils util-linux procps iproute2 iptables openssl make gcc lsb-release
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  # Official Docker apt repository; don't purge conflicting existing packages.
  install -d -m 0755 /etc/apt/keyrings
  fetch https://download.docker.com/linux/ubuntu/gpg "$TMP/docker.asc"
  install -m 0644 "$TMP/docker.asc" /etc/apt/keyrings/redo-docker.asc
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/redo-docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' "$ARCH" "$VERSION_CODENAME" > /etc/apt/sources.list.d/redo-docker.list
  apt-get update
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
systemctl enable --now docker
docker info >/dev/null
docker compose version

step '2/8 Go and Helm'
go_ok(){ command -v go >/dev/null && go version | grep -Eq 'go(1\.(2[3-9]|[3-9][0-9]|[0-9]{3,})|[2-9][0-9]*\.[0-9]+)\.'; }
if ! go_ok; then
  # Go official release metadata includes SHA256. Resolve once, record version.
  GO_REQUEST=${GO_VERSION:-}
  [[ -z "$GO_REQUEST" || "$GO_REQUEST" =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Invalid GO_VERSION.'
  fetch 'https://go.dev/dl/?mode=json&include=all' "$TMP/go.json"
  GO_META=$(jq -ce --arg arch "$ARCH" --arg ver "$GO_REQUEST" '[.[] | select(.stable == true and ($ver == "" or .version == $ver)) | .files[] | select(.os=="linux" and .arch==$arch and .kind=="archive")][0] // error("Go release not found")' "$TMP/go.json")
  GO_FILE=$(jq -r .filename <<< "$GO_META"); GO_SHA=$(jq -r .sha256 <<< "$GO_META"); GO_VER=$(jq -r .version <<< "$GO_META")
  [[ "$GO_FILE" == "$GO_VER.linux-$ARCH.tar.gz" && "$GO_SHA" =~ ^[a-f0-9]{64}$ ]] || fail 'Unexpected Go metadata.'
  fetch "https://go.dev/dl/$GO_FILE" "$TMP/$GO_FILE"
  (cd "$TMP"; printf '%s  %s\n' "$GO_SHA" "$GO_FILE" | sha256sum -c -)
  install -d -m 0755 /opt/redo-lab/toolchains
  tar -xzf "$TMP/$GO_FILE" -C "$TMP"
  if [[ ! -e "/opt/redo-lab/toolchains/$GO_VER" ]]; then mv "$TMP/go" "/opt/redo-lab/toolchains/$GO_VER"; fi
  for b in go gofmt; do
    [[ ! -e "/usr/local/bin/$b" && ! -L "/usr/local/bin/$b" ]] || fail "/usr/local/bin/$b already exists; refusing to overwrite."
    ln -s "/opt/redo-lab/toolchains/$GO_VER/bin/$b" "/usr/local/bin/$b"
  done
fi
go_ok || fail 'Go 1.23+ required.'
go version
python3 --version
if ! command -v helm >/dev/null; then
  # Official Helm 3 installer verifies release archive checksums.
  fetch https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 "$TMP/get-helm-3"
  if [[ -n ${HELM_VERSION:-} ]]; then
    [[ "$HELM_VERSION" =~ ^v3\.[0-9]+\.[0-9]+$ ]] || fail 'Invalid HELM_VERSION.'
    bash "$TMP/get-helm-3" --version "$HELM_VERSION"
  else
    bash "$TMP/get-helm-3"
  fi
fi
helm version --short

step '3/8 K3s and Kubernetes Audit'
AUDIT_DIR=/var/lib/rancher/k3s/server
AUDIT_LOG=$AUDIT_DIR/logs/audit.log
install -d -m 0700 /etc/rancher/k3s "$AUDIT_DIR" "$AUDIT_DIR/logs"
install -m 0600 deployments/k3s-audit/policy.yaml "$TMP/audit.yaml"
cat > "$TMP/k3s-config.yaml" <<'EOF'
write-kubeconfig-mode: "0600"
disable:
  - traefik
  - servicelb
kube-apiserver-arg:
  - audit-policy-file=/var/lib/rancher/k3s/server/audit.yaml
  - audit-log-path=/var/lib/rancher/k3s/server/logs/audit.log
  - audit-log-maxage=7
  - audit-log-maxbackup=5
  - audit-log-maxsize=100
EOF
install_unchanged(){ local src=$1 dst=$2; if [[ -e "$dst" ]]; then cmp -s "$src" "$dst" || fail "Existing $dst differs; refusing to overwrite."; else install -m 0600 "$src" "$dst"; fi; }
install_unchanged "$TMP/audit.yaml" "$AUDIT_DIR/audit.yaml"
install_unchanged "$TMP/k3s-config.yaml" /etc/rancher/k3s/config.yaml
if ! command -v k3s >/dev/null || ! systemctl cat k3s.service >/dev/null 2>&1; then
  fetch https://get.k3s.io "$TMP/install-k3s.sh"
  if [[ -n ${K3S_VERSION:-} ]]; then
    [[ "$K3S_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+\+k3s[0-9]+$ ]] || fail 'Invalid K3S_VERSION.'
    INSTALL_K3S_VERSION="$K3S_VERSION" INSTALL_K3S_EXEC=server sh "$TMP/install-k3s.sh"
  else
    INSTALL_K3S_CHANNEL=stable INSTALL_K3S_EXEC=server sh "$TMP/install-k3s.sh"
  fi
fi
systemctl enable --now k3s
wait_until 240 k3s kubectl --request-timeout=10s get --raw=/readyz >/dev/null || fail 'K3s API not ready; inspect journalctl -u k3s.'
[[ -r "$KUBECONFIG" ]] || fail 'K3s kubeconfig missing.'
k(){ k3s kubectl --kubeconfig "$KUBECONFIG" "$@"; }
k wait --for=condition=Ready nodes --all --timeout=240s
[[ $(k get nodes -o json | jq '.items|length') == 1 ]] || fail 'Expected a single-node lab cluster.'
k create namespace security-lab --dry-run=client -o yaml | k apply -f -
# The source uses kubectl if present. Use K3s-provided kubectl, not an unrelated cluster.
if ! command -v kubectl >/dev/null; then ln -s "$(command -v k3s)" /usr/local/bin/kubectl; fi
# K3s kubectl symlink defaults to /etc/rancher/k3s/k3s.yaml; current invocation also exports it.
[[ $(kubectl config current-context) == $(k config current-context) ]] || fail 'kubectl does not select the local lab context.'

step '4/8 Tetragon and all six project TracingPolicies'
helm repo add redo-cilium https://helm.cilium.io --force-update
helm repo update redo-cilium
CHART_VERSION=${TETRAGON_VERSION:-}
if [[ -s "$STATE/tetragon-chart" ]]; then
  SAVED_CHART=$(cat "$STATE/tetragon-chart")
  [[ -z "$CHART_VERSION" || "$CHART_VERSION" == "$SAVED_CHART" ]] || fail 'Refusing to change the chart version on an existing lab.'
  CHART_VERSION=$SAVED_CHART
fi
if [[ -z "$CHART_VERSION" ]]; then
  CHART_VERSION=$(helm search repo redo-cilium/tetragon --versions -o json | jq -er '[.[] | select(.name=="redo-cilium/tetragon")][0].version')
fi
[[ "$CHART_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'Tetragon chart version must be a stable X.Y.Z.'
printf '%s\n' "$CHART_VERSION" > "$STATE/tetragon-chart"
RELEASE_STATUS=$(helm list -n kube-system --all --filter '^tetragon$' -o json | jq -r '.[0].status // "absent"')
if [[ "$RELEASE_STATUS" != deployed ]]; then
  helm upgrade --install tetragon redo-cilium/tetragon -n kube-system --version "$CHART_VERSION" --wait --timeout 10m
fi
k rollout status -n kube-system ds/tetragon --timeout=300s
k wait --for=condition=Established crd/tracingpolicies.cilium.io --timeout=180s
POLICIES=(file-access kube-credentials network-connect privilege-capset runtime-sockets serviceaccount-token)
POLICY_NAMES=(lab-file-access red-o-kube-credentials lab-network-connect red-o-privilege-capset red-o-runtime-sockets red-o-serviceaccount-token)
for policy in "${POLICIES[@]}"; do k apply -f "deployments/tracing-policies/$policy.yaml"; done
TETRA_POD=$(k -n kube-system get pods -o json | jq -er '[.items[] | select(any(.metadata.ownerReferences[]?; .kind=="DaemonSet" and .name=="tetragon")) | select(any(.status.containerStatuses[]?; .name=="tetragon" and .ready==true))][0].metadata.name')
policies_ready(){
  k -n kube-system exec "$TETRA_POD" -c tetragon -- tetra tracingpolicy list > "$TMP/policies.txt" 2>&1 || return 1
  local name
  for name in "${POLICY_NAMES[@]}"; do
    awk -v name="$name" '{found=0; enabled=0; for(i=1;i<=NF;i++){if($i==name)found=1;if(tolower($i)=="enabled" || tolower($i)=="enabled:true")enabled=1} if(found && enabled)ok=1} END{exit !ok}' "$TMP/policies.txt" || return 1
  done
}
if ! wait_until 120 policies_ready; then
  cat "$TMP/policies.txt" >&2
  fail 'At least one TracingPolicy is not enabled. Inspect Tetragon logs and kernel compatibility; do not report a successful lab.'
fi
cat "$TMP/policies.txt"

step '5/8 Build RED-O and generate private configuration'
# Pre-pull test images into K3s containerd (not Docker's separate image store).
k3s ctr -n k8s.io images pull docker.io/library/python:3.12-alpine
k3s ctr -n k8s.io images pull docker.io/library/busybox:1.36
# API audit smoke: server-side dry run creates a metadata audit record without a Pod.
AUDIT_NAME="redo-audit-preflight-$(date +%s)-$$"
k -n security-lab run "$AUDIT_NAME" --image=busybox:1.36 --restart=Never --dry-run=server -o name --command -- true
has_audit(){ [[ -r "$AUDIT_LOG" ]] && grep -Fq -- "$AUDIT_NAME" "$AUDIT_LOG"; }
wait_until 45 has_audit || fail 'Kubernetes Audit did not record the server-side create request.'
# Stop only RED-O owned by this project before rebuilding/refreshing its sensors.
if [[ -x bin/red-o && -d data ]]; then ./bin/red-o down; fi
bash ./build.sh
if [[ ! -e .env ]]; then export CH_PASSWORD=$(openssl rand -hex 32); fi
# setup prints the initial Web password. Keep stdout private, never in installer logs.
if ! ./bin/red-o setup -refresh-sensors -audit required -audit-path "$AUDIT_LOG" -kubectl kubectl -tetragon-namespace kube-system > "$TMP/setup.log" 2>&1; then
  fail 'RED-O setup failed. Run ./bin/red-o setup -audit required locally for details (it can print credentials).'
fi
unset CH_PASSWORD
[[ -f .env ]] || fail 'Missing .env after setup.'
chmod 600 .env
jq -e 'any(.sensors[]; .type=="audit") and any(.sensors[]; .type=="tetra")' configs/sensors.json >/dev/null || fail 'Both sensors are required.'

step '6/8 ClickHouse using project Docker Compose'
# Stable Compose project name to preserve the volume on reruns. No down -v.
compose(){ docker compose --project-name redo-lab --env-file "$PROJECT/.env" -f "$PROJECT/deployments/clickhouse/compose.yaml" "$@"; }
compose up -d
# Independently test the HTTP endpoint using the exact RED-O .env credentials, without printing them.
ch_http(){ python3 - "$PROJECT/.env" "$1" <<'PY'
import base64,sys,urllib.request
cfg={}
for line in open(sys.argv[1], encoding='utf-8'):
    if '=' in line and not line.lstrip().startswith('#'):
        k,v=line.strip().split('=',1);cfg[k]=v
user=cfg.get('CH_USER','default'); password=cfg['CH_PASSWORD']
url=cfg.get('CH_URL','http://127.0.0.1:8123').rstrip('/')+'/'
if url != 'http://127.0.0.1:8123/': raise SystemExit('Non-local ClickHouse endpoint refused')
req=urllib.request.Request(url,data=sys.argv[2].encode(),headers={'Authorization':'Basic '+base64.b64encode((user+':'+password).encode()).decode()})
try:
    with urllib.request.urlopen(req, timeout=5) as r: print(r.read().decode().strip())
except Exception as e:
    print('ClickHouse HTTP query failed:',type(e).__name__,file=sys.stderr);sys.exit(1)
PY
}
wait_until 180 ch_http 'SELECT 1' || fail 'ClickHouse failed authenticated SQL check; inspect docker compose logs.'

step '7/8 Start RED-O and verify local services'
./bin/red-o up -storage clickhouse
./bin/red-o doctor -require-sensors -kubernetes -clickhouse
./bin/red-o status
wait_until 90 curl -fsS --max-time 3 http://127.0.0.1:9095/metrics > "$TMP/metrics.txt" || fail 'Detector metrics unavailable.'
# Wait for actual telemetry, not just an HTTP 200.
telemetry(){ curl -fsS --max-time 3 http://127.0.0.1:9095/metrics > "$TMP/metrics.txt" && awk '/^redo_events_received_total / && $2>0 {ok=1} END{exit !ok}' "$TMP/metrics.txt"; }
# Create a short harmless pod after detector startup, then remove it. The suite uses its own pods.
SMOKE_NAME="redo-bootstrap-$(date +%s)-$$"
# Allow the Audit tailer and Tetragon subscriber to attach before generating actions.
sleep 5
k -n security-lab run "$SMOKE_NAME" --image=busybox:1.36 --restart=Never --command -- sleep 300
k -n security-lab wait --for=condition=Ready "pod/$SMOKE_NAME" --timeout=120s
k -n security-lab exec "$SMOKE_NAME" -- /bin/sh -c 'true'
wait_until 90 telemetry || fail 'No detector events received.'
# Validate the real audit and Tetragon events made it through the detector for this Pod.
smoke_events(){ python3 - "$SMOKE_NAME" <<'PY'
import json,sys
name=sys.argv[1]; found=set()
try:
    with open('data/live-events.jsonl',encoding='utf-8') as f:
        for line in f:
            try: e=json.loads(line)
            except json.JSONDecodeError: continue
            if (e.get('kubernetes') or {}).get('pod')!=name: continue
            if e.get('event_type')=='k8s.audit' and (e.get('audit') or {}).get('verb')=='create': found.add('audit')
            if e.get('event_type')=='process.exec' and (e.get('process') or {}).get('binary')=='/bin/sh': found.add('tetra')
except FileNotFoundError: pass
sys.exit(0 if found=={'audit','tetra'} else 1)
PY
}
wait_until 90 smoke_events || fail 'Smoke Pod events from both sensors were not found; inspect detector.log.'
# Verify Web authentication and data from the current Pod, through the actual ClickHouse-backed API.
web_smoke(){ python3 - "$SMOKE_NAME" <<'PY'
import base64,json,sys,urllib.request
cfg={}
for line in open('.env',encoding='utf-8'):
    if '=' in line and not line.lstrip().startswith('#'):
        k,v=line.strip().split('=',1);cfg[k]=v
name=sys.argv[1]; ids={}
try:
    with open('data/live-events.jsonl',encoding='utf-8') as f:
        for line in f:
            try: e=json.loads(line)
            except json.JSONDecodeError: continue
            if (e.get('kubernetes') or {}).get('pod')==name: ids[e.get('event_id')]=e.get('event_type')
    auth=base64.b64encode((cfg['WEB_USER']+':'+cfg['WEB_PASSWORD']).encode()).decode()
    req=urllib.request.Request('http://127.0.0.1:8088/api/alerts?limit=100',headers={'Authorization':'Basic '+auth})
    with urllib.request.urlopen(req,timeout=5) as r: alerts=json.load(r)
    seen=set()
    for a in alerts:
        related=a.get('related_event_ids') or []
        if a.get('rule_id')=='R016' and any(ids.get(i)=='k8s.audit' for i in related): seen.add('audit')
        if a.get('rule_id')=='R001' and any(ids.get(i)=='process.exec' for i in related): seen.add('tetra')
    sys.exit(0 if seen=={'audit','tetra'} else 1)
except (OSError,KeyError,ValueError,TypeError): sys.exit(1)
PY
}
wait_until 90 web_smoke || fail 'Web API did not return the new R001/R016 alerts; inspect data/ingester.log and data/web.log.'
k -n security-lab delete pod "$SMOKE_NAME" --ignore-not-found --wait=false
SMOKE_NAME=""

step '8/8 Replay benchmark and environment manifest'
REPORT="$PROJECT/benchmark-results/bootstrap-$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -p "$REPORT"
{
  printf 'UTC: '; date -u +%FT%TZ
  uname -a; go version; python3 --version; helm version --short; k3s --version
  docker version --format '{{.Server.Version}}'; docker compose version
  helm list -n kube-system; k get nodes -o wide; k get tracingpolicies
  cat "$TMP/policies.txt"
  printf '\nClickHouse version: '; ch_http 'SELECT version()'
  printf '\nClickHouse image:\n'; docker image inspect clickhouse/clickhouse-server:25.8 --format '{{json .RepoDigests}}'
  printf '\nTest image digests:\n'; k3s ctr -n k8s.io images list | grep -E 'docker.io/library/(python:3.12-alpine|busybox:1.36)' || true
  printf '\nConfiguration checksums:\n'; sha256sum configs/rules.json configs/correlations.json deployments/k3s-audit/policy.yaml deployments/tracing-policies/*.yaml
  ./bin/red-o version
} > "$REPORT/environment.txt"
cp configs/sensors.json "$REPORT/sensors.json"
./bin/red-o doctor -require-sensors -kubernetes -clickhouse > "$REPORT/doctor.txt"
python3 tools/check_rules.py --project "$PROJECT" --mode replay --output "$REPORT/replay-check"
if (( TEST )); then
  flags=(--project "$PROJECT" --mode live --execute --wait-seconds 15 --output "$REPORT/live-check")
  if (( EXTERNAL )); then flags+=(--allow-external); fi
  python3 tools/check_rules.py "${flags[@]}"
fi
printf '\nREADY: %s\nReports: %s\nWeb: http://127.0.0.1:8088 (SSH tunnel)\nCredentials: cd %q && sudo ./bin/red-o credentials\n' "$PROJECT" "$REPORT" "$PROJECT"
printf 'R022 is intentionally SKIP in live mode. PASS measures test indicators, not real attacks.\n'
