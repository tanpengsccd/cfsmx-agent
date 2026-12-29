"""仅供受信的 beta 推送或显式本地 arm64 复验。所有容器共用独立回环网络。"""
import gzip
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import time
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

TOKEN = "demo_token_placeholder"
ROOT = "http://localhost:8080"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def docker(*args, data=None):
    # 不输出 Docker 命令行、原始日志或响应内容，失败也不能暴露身份和采集数据。
    result = subprocess.run(["docker", *args], capture_output=True, input=data, timeout=60)
    require(result.returncode == 0, f"docker {args[0]} 失败")
    return (result.stdout + result.stderr if args[0] == "logs" else result.stdout).strip()


def build(stack, context, arch, dockerfile):
    context.joinpath("Dockerfile").write_text(dockerfile)
    iid = context.with_suffix(".id")
    docker("buildx", "build", "--network=none", "--load", "--platform", f"linux/{arch}",
           "--label", "test.id=" + context.parent.name, "--iidfile", iid, context)
    image = iid.read_text().strip()
    stack.callback(docker, "image", "rm", image)
    return image


def images(stack, temp, arch, binary):
    # 直接复用发布工作流生成的 scratch 镜像定义，构建上下文只放本架构产物。
    workflow = Path(".github/workflows/release.yml").read_text()
    recipe = workflow.split("cat <<'EOF' > docker-ctx/Dockerfile\n")[1].split("\n          EOF")[0]
    context = temp / "agent"
    dest = context / "linux" / arch
    dest.mkdir(parents=True)
    shutil.copy(binary, dest / "cfsmx-agent")
    agent = build(stack, context, arch, recipe.replace("          ", ""))
    info = json.loads(docker("image", "inspect", agent))[0]
    cfg = info["Config"]
    require(info["Architecture"] == arch and cfg["Entrypoint"] == ["/cfsmx-agent"]
            and cfg["Cmd"] == ["run", "--config=/data/config.conf"], "镜像架构或入口不匹配")
    context = temp / "fixture"
    context.mkdir()
    subprocess.run(["go", "build", "-trimpath", "-o", context / "fixture",
                    Path(__file__).with_name("report_fixture.go")], timeout=120, check=True,
                   env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=arch,
                            GOPROXY="off", GOTOOLCHAIN="local"))
    fixture = build(stack, context, arch, 'FROM scratch\nCOPY fixture /fixture\nENTRYPOINT ["/fixture"]\n')
    return agent, fixture


def put(cid, name, content):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        entry = tarfile.TarInfo(name)
        entry.mode, entry.size = 0o600, len(content)
        archive.addfile(entry, io.BytesIO(content))
    docker("cp", "-a", "-", cid + ":/data", data=stream.getvalue())


def snapshot(cid, config=None):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(docker("cp", cid + ":/data/.", "-"))) as archive:
        for item in archive:
            if item.isdir():
                continue
            require(item.isfile() and item.mode == 0o600, "持久化文件权限异常")
            raw = archive.extractfile(item).read()
            if item.name.endswith(".gz"):
                raw = gzip.decompress(raw)
            name = str(Path(item.name))
            if name != "config.conf":
                require(TOKEN.encode() not in raw, "凭据进入状态文件")
            files[name] = raw
    require(files.get("config.conf") == config, "卷内配置被覆盖或泄漏")
    return files


def close_bucket(cid):
    # 将真实离线样本移到已关闭的桶，跨 UTC 日期时同步修改分片名。
    files = snapshot(cid)
    shards = [path for path in files if path.endswith(".jsonl.gz")]
    require(len(shards) == 1 and "/node-" in shards[0], "408 未写入独立分片")
    shard = Path(shards[0])
    sample = json.loads(files[str(shard)])
    sample["timestamp"] -= 1_200_000
    stamp = sample["timestamp"]
    name = time.strftime("%Y-%m-%d.jsonl.gz", time.gmtime(stamp / 1000))
    if name != shard.name:
        put(cid, str(shard), gzip.compress(b""))
    put(cid, str(shard.with_name(name)), gzip.compress(json.dumps(sample).encode() + b"\n"))
    return str(shard.parent / "cursor.json"), stamp // 600_000 * 600_000


def exercise(stack, temp, agent, fixture, arch, digest):
    def create(*args):
        cid = docker("create", "--cap-drop=ALL", *args).decode()
        stack.callback(docker, "rm", "-fv", cid)
        return cid

    def volume():
        vid = docker("volume", "create").decode()
        stack.callback(docker, "volume", "rm", vid)
        return vid

    server = create("--network=none", fixture)
    docker("start", server)
    release = temp / "os-release"
    release.write_text('NAME="Test Linux"\n')

    def probe(vol, path="/update", suffix="", private=False):
        options = (["--user=65534:65534", "--tmpfs=/tmp:rw,nosuid,nodev"]
                   if private else ["--pid=host", "--cap-add=NET_RAW", "--restart=unless-stopped"])
        return create("--network=container:" + server, *options, "-v", vol + ":/data",
                      "-v", f"{release}:/etc/os-release:ro", "-e", "SERVER_ID=demo",
                      "-e", f"SECRET={TOKEN}{suffix}", "-e", "UA=demo-live",
                      "-e", f"WORKER_URL={ROOT}{path}", agent)

    def events():
        log = docker("logs", server).decode().splitlines()
        require("invalid" not in log, "替身收到错误身份、载荷或未知请求")
        return log

    def report(cid, *expected):
        offset = len(events())
        docker("start", cid)
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            seen = events()[offset:]
            if all(event in seen for event in expected):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError(f"未收到预期事件 {expected}")
        info = json.loads(docker("inspect", cid))[0]
        require(info["RestartCount"] == 0 and info["HostConfig"]["PidMode"] == "host",
                "主机 PID 测试异常重启或参数不符")
        if platform.system() == "Linux":
            # 仅比较本测试容器主进程的 ELF 与构建产物，用户态翻译器无法通过。
            pid = int(info["State"]["Pid"])
            require(pid > 1, "探针已退出")
            check = subprocess.run(["sudo", "-n", "/usr/bin/sha256sum", f"/proc/{pid}/exe"],
                                   capture_output=True, timeout=5, check=True)
            require(check.stdout.split()[0].decode() == digest, "运行进程与产物不一致")
        docker("stop", "-t", "20", cid)
        require(docker("inspect", "-f", "{{.State.ExitCode}}", cid) == b"0", "退出失败")
        require(TOKEN.encode() not in docker("logs", cid), "凭据进入日志")

    fresh = volume()
    a = probe(fresh)
    report(a, "upgrade-409", "offline-408")
    cursor, highest = close_bucket(a)
    print("PASS host PID, empty volume, handshake 409, POST 408, one private sample")
    b = probe(fresh, "/other", "_other")
    report(b, "other-204")
    require("backfill" not in events() and cursor not in snapshot(b), "切换地址误投")
    restored = probe(fresh, suffix="_new")
    report(restored, "config-200", "synced-204", "backfill")
    require(json.loads(snapshot(restored)[cursor])["last_history_bucket_ts"] == highest,
            "补传未推进目标游标")
    report(restored, "config-200", "synced-204")
    require(events().count("backfill") == 1, "重启后重复补传")
    print("PASS endpoint isolation, config 200, UA sync, 204, rotated key, one ACK across restart")

    old = probe(volume())
    config = (f"SERVER_ID=old\nWORKER_URL={ROOT}/file\nSECRET={TOKEN}_file\n"
              "UA=demo-file\nCONNECTION_MODE=http\n").encode()
    put(old, "config.conf", config)
    for _ in range(2):
        report(old, "file-204")
        snapshot(old, config)
    print("PASS existing volume, file precedence, restart, unchanged private config")

    before = events()
    denied = probe(volume(), private=True)
    host = json.loads(docker("inspect", denied))[0]["HostConfig"]
    require(not host["PidMode"] and "/tmp" in host["Tmpfs"], "未启用独立 PID 与 tmpfs")
    docker("start", denied)
    require(docker("wait", denied) == b"1", "非特权用户退出码异常")
    logs = docker("logs", denied)
    require(b"Permission denied" in logs and TOKEN.encode() not in logs and events() == before,
            "只允许写入权限失败且无上报")
    print("PASS private PID, tmpfs, non-root permission denied, exit 1, no report or leak")


def main():
    arch, filename, sha = sys.argv[1:]
    binary = Path(filename)
    hosted = platform.system() == "Linux"
    if hosted:
        runners = {"amd64": ("X64", "x86_64"), "arm64": ("ARM64", "aarch64")}
        require(os.getenv("GITHUB_EVENT_NAME") == "push" and os.getenv("GITHUB_REF") == "refs/heads/beta"
                and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and os.getenv("GITHUB_SHA") == sha
                and runners.get(arch) == (os.getenv("RUNNER_ARCH"), platform.machine()),
                "仅允许对应架构的托管 Linux 验证本次 beta 推送")
        if arch == "arm64":
            folder = Path(os.environ["RUNNER_TEMP"]) / "smoke"
            require(binary == folder / "cfsmx-agent-linux-arm64" and not folder.is_symlink()
                    and list(folder.iterdir()) == [binary] and binary.is_file() and not binary.is_symlink(),
                    "arm64 归档内容异常")
    else:
        require(arch == "arm64" and platform.system() == "Darwin" and platform.machine() == "arm64"
                and not os.getenv("CI"), "仅允许本机 arm64 预检")
    data = binary.read_bytes()
    require(len(data) >= 64 and data[:7] == b"\x7fELF\x02\x01\x01"
            and int.from_bytes(data[18:20], "little") == {"amd64": 62, "arm64": 183}[arch],
            "ELF 架构不一致")
    digest = hashlib.sha256(data).hexdigest()
    if hosted and arch == "arm64":
        require(digest == os.getenv("ARM64_SHA256"), "arm64 文件摘要与构建作业不一致")
        binary.chmod(0o755)
    machine = docker("version", "-f", "{{.Server.Os}}/{{.Server.Arch}}").decode()
    require(machine == "linux/" + arch, "Docker 引擎架构不一致")
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        agent, fixture = images(stack, Path(tmp), arch, binary)
        version = docker("run", "--rm", "--network=none", agent, "version")
        target = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
        require(f"commit={sha}, target={target}-unknown-linux-musl,".encode() in version, "版本不匹配")
        exercise(stack, Path(tmp), agent, fixture, arch, digest)
    print(f"PASS native {machine} sha256={digest} commit={sha}, cleanup complete")


if __name__ == "__main__":
    main()
