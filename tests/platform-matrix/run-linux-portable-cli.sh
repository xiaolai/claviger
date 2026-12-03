#!/usr/bin/env bash
set -euo pipefail

mode=cli
item=
case "${1:-}" in
  --desktop) mode=desktop; shift ;;
  --desktop-offline) mode=desktop-offline; shift ;;
  --interactive) mode=interactive; shift ;;
  --protected-otp|--protected-otp-stdin) mode=${1#--}; item=${2:?Provide the fixture item ID}; shift 2 ;;
esac
if [[ $# -ne 4 ]]; then
  printf '%s\n' 'Usage: run-linux-portable-cli.sh [--desktop|--desktop-offline|--interactive|--protected-otp <fixture ID>|--protected-otp-stdin <fixture ID>] <binary directory> <fixture config> <fixture container> <Python image digest>' >&2
  exit 2
fi
: "${CLAVIGER_DOCKER_CONTEXT:=colima-claviger-test}"
binaries=$(cd -- "$1" && pwd)
fixture=$2
container=$3
image=$4
[[ $container =~ ^claviger-fixture-[0-9]+-[a-f0-9]+$ && $image =~ (^|@)sha256:[a-f0-9]{64}$ ]]
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
if [[ $mode == desktop* ]]; then
  [[ -x "$binaries/claviger-fixture" ]]
else
  [[ -x "$binaries/claviger-cli-linux" && -x "$binaries/claviger-cli-linux-fixture" ]]
fi
docker=(docker --context "$CLAVIGER_DOCKER_CONTEXT")
[[ $("${docker[@]}" inspect --format '{{.Config.Image}}' "$container") == vaultwarden/server:* ]]
umask 077
stage=$(mktemp -d "$root/.native-build/linux-vault-fixture.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
python3 - "$fixture" "$stage" <<'PY'
from pathlib import Path
from urllib.parse import urlsplit
import json, shutil, sys
source=Path(sys.argv[1])
stage=Path(sys.argv[2])
config=json.loads(source.read_text())
address=urlsplit(config["url"])
assert address.scheme=="https" and address.netloc==f"localhost:{address.port}" and not address.path
assert config["primaryEmail"].endswith("@claviger.invalid")
for file in ("fixture-ca.crt","fixture.crt","fixture.key"):
    shutil.copyfile(source.parent/file, stage/file)
config["certificate"]="/fixture/fixture-ca.crt"
config["leafCertificate"]="/fixture/fixture.crt"
(stage/"fixture-config.json").write_text(json.dumps(config))
PY
"${docker[@]}" run --rm -i --network "container:$container" --cpus 1 --cap-drop ALL \
  --security-opt no-new-privileges --read-only --tmpfs /tmp \
  --mount "type=bind,source=$root/tests,target=/tests,readonly" \
  --mount "type=bind,source=$binaries,target=/binaries,readonly" \
  --mount "type=bind,source=$stage,target=/fixture,readonly" \
  --env GTK_A11Y=none --env NO_AT_BRIDGE=1 \
  --entrypoint python3 "$image" - "$mode" "$item" <<'PY'
from pathlib import Path
from urllib.parse import urlsplit
import json, os, socket, ssl, subprocess, sys, time

config=Path("/fixture/fixture-config.json")
data=json.loads(config.read_text())
port=urlsplit(data["url"]).port
trace=Path("/tmp/requests.ndjson")
with trace.open("w") as output:
    gateway=subprocess.Popen([sys.executable,"/tests/fixtures/proxy.py",
        "--port",str(port),"--backend-port","80","--certificate","/fixture/fixture.crt",
        "--key","/fixture/fixture.key"],stdout=output)
try:
    for attempt in range(40):
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=1):
                break
        except OSError:
            if gateway.poll() is not None or attempt == 39:
                raise
            time.sleep(0.1)
    start=len(trace.read_text().splitlines())+1
    if sys.argv[1].startswith("desktop"):
        certificate=Path("/tmp/fixture.der")
        certificate.write_bytes(ssl.PEM_cert_to_DER_cert(Path(data["certificate"]).read_text()))
        credentials="\n".join([data["url"],data["primaryEmail"],data["password"],str(certificate),""])
        launch = ["xvfb-run","-a","-f","/tmp/xauthority","/binaries/claviger-fixture"]
        if sys.argv[1] == "desktop-offline":
            runtime = Path("/tmp/user")
            runtime.mkdir(mode=0o700)
            environment = {**os.environ, "HOME": "/tmp/user", "XDG_RUNTIME_DIR": "/tmp/user",
                           "XDG_DATA_HOME": "/tmp/user/data"}
            worker = """
from pathlib import Path
import os, subprocess, sys
p = subprocess.run(["gnome-keyring-daemon", "--unlock", "--components=secrets"],
                   input=b"synthetic fixture keyring", capture_output=True, check=True, timeout=10)
credentials = sys.stdin.buffer.read()
launch = sys.argv[2:]
subprocess.run(launch + ["--fixture-cache"], input=credentials, check=True, timeout=45)
cache, = Path("/tmp/user/data/claviger").glob("*.cache")
data = cache.read_bytes()
assert b"fixture-protected-password" not in data and b"Claviger TOTP fixture" not in data
os.kill(int(sys.argv[1]), 15)
subprocess.run(launch + ["--fixture-offline"], input=credentials, check=True, timeout=45)
assert not cache.exists()
"""
            subprocess.run(["dbus-run-session", "--", sys.executable, "-c", worker, str(gateway.pid), *launch],
                           input=credentials, text=True, env=environment, check=True, timeout=110)
        else:
            subprocess.run([*launch,"--fixture"], input=credentials,text=True,check=True,timeout=45)
    else:
        options = {
            "interactive": ["--interactive-only"],
            "protected-otp": ["--protected-otp", sys.argv[2]],
            "protected-otp-stdin": ["--protected-otp-stdin", sys.argv[2]],
        }
        subprocess.run([sys.executable, "/tests/platform-matrix/cli-read-only.py", *options.get(sys.argv[1], ["--portable"]),
            "/binaries/claviger-cli-linux-fixture", "/binaries/claviger-cli-linux", str(config)],check=True)
    subprocess.run([sys.executable, "/tests/compat/check_read_only_trace.py", str(trace),
        "--start-line",str(start),"--allowed-routes","/tests/compat/native-routes.json",
        "--require","prelogin"],check=True)
finally:
    if gateway.poll() is None:
        gateway.terminate()
    gateway.wait(timeout=5)
PY
