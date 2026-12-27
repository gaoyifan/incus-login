"""一次性集成测试。普通用户运行，依赖 Go、aiohttp 和本机 OpenSSH。"""
import asyncio
import os
from pathlib import Path
import pwd
import secrets
import json
import signal
import socket
import subprocess as sp
import tempfile
import termios

from aiohttp import WSMsgType, web


HERE = Path(__file__).resolve().parent
USER = "alice"
INSTANCE = f"/1.0/instances/{USER}"
HOME = f"/home/{USER}"
SFTP = "/usr/lib/openssh/sftp-server"
PROBE = "probe 'one two' $USER"
DATA = b"input\0\xff\n" * int(os.getenv("QA_COUNT","10000"))


def reply(metadata):
    return web.json_response(dict(type="sync", status="Success", status_code=200, metadata=metadata))


class Operation:
    """模拟 Incus exec。仅模拟固定的探针命令，绝不运行请求中的 shell。"""
    def __init__(self, request, work):
        self.request = request
        self.work = work
        self.done = asyncio.Event()
        self.ws = {}
        self.fds = {"0": "0", "control": "control"}
        if not request["interactive"]:
            self.fds.update({"1": "1", "2": "2"})
        self.code = 125

    async def connect(self, req):
        ws = web.WebSocketResponse()
        await ws.prepare(req)
        self.ws[req.query["secret"]] = ws
        if len(self.ws) == len(self.fds):
            try:
                await asyncio.wait_for(self.run(), 10)
            finally:
                self.done.set()
        else:
            await self.done.wait()
        return ws

    async def run(self):
        ws, cmd = self.ws, self.request["command"]
        if self.request["interactive"]:
            assert cmd == ["/bin/bash", "-l"]
            assert (self.request["width"], self.request["height"]) == (80, 24)
            await ws["0"].send_bytes(b"READY")
            msg = await ws["control"].receive_json()
            assert msg["command"] == "window-resize"
            assert msg["args"] == {"width": "108", "height": "39"}
            await ws["0"].send_bytes(b"PTY-OK\n")
            await ws["0"].send_str("")
            self.code = 0
            return
        if cmd == [SFTP]:
            await self.sftp()
        else:
            assert cmd == ["/bin/bash", "-c", PROBE], cmd
            n = 0
            async for msg in ws["0"]:
                if msg.type != WSMsgType.BINARY:  # Incus 用空文本帧表示 EOF
                    break
                n += len(msg.data)
                await ws["1"].send_bytes(msg.data)
            assert n == len(DATA), n
            await ws["2"].send_bytes(b"ERR\n")
            self.code = 42
        for fd in ("1", "2"):
            await ws[fd].send_str("")

    async def sftp(self):
        proc = await asyncio.create_subprocess_exec(
            SFTP, "-R", cwd=self.work, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE)

        async def receive():
            async for msg in self.ws["0"]:
                if msg.type != WSMsgType.BINARY:
                    break
                proc.stdin.write(msg.data)
                await proc.stdin.drain()
            proc.stdin.close()

        async def send(stream, fd):
            while data := await stream.read(32768):
                await self.ws[fd].send_bytes(data)

        try:
            await asyncio.gather(receive(), send(proc.stdout, "1"), send(proc.stderr, "2"))
            self.code = await proc.wait()
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()


class Incus:
    def __init__(self, work):
        self.work = work
        self.jobs = {}
        self.ids = []

    async def handle(self, req):
        assert req.query.get("project", "default") == "default"
        if req.path == "/1.0":
            return reply(dict(auth="trusted", api_version="1.0",
                              api_extensions=["container_exec_user_group_cwd", "projects"]))
        if req.path == INSTANCE:
            ident = self.ids.pop(0) if self.ids else "qa-alice"
            return reply(dict(name=USER, type="container", status="Running", status_code=103,
                              config={"volatile.uuid": ident}))
        if req.path.startswith("/1.0/instances/") and not req.path.startswith(INSTANCE + "/"):
            return web.json_response(dict(type="error", error="Unknown instance", error_code=404), status=404)
        if req.path == INSTANCE + "/exec":
            data = await req.json()
            assert (data["user"], data["group"], data["cwd"]) == (1234, 2345, HOME), data
            job = Operation(data, self.work)
            key = str(len(self.jobs) + 1)
            self.jobs[key] = job
            meta = dict(id=key, status_code=103, metadata=dict(fds=job.fds), may_cancel=True)
            return web.json_response(dict(type="async", status_code=100, metadata=meta,
                                          operation="/1.0/operations/" + key), status=202)
        if req.path.startswith("/1.0/operations/"):
            key = req.path.split("/")[3]
            job = self.jobs[key]
            if req.path.endswith("/websocket"):
                return await job.connect(req)
            if req.method == "DELETE":
                job.done.set()
                return reply({})
            if req.path.endswith("/wait"):
                await job.done.wait()
            return reply(dict(id=key, status_code=200, metadata={"return": job.code}))
        raise RuntimeError(f"未预期的请求 {req.method} {req.path_qs}")



async def accept(sock, work, env, children):
    # systemd Accept=yes 的等价交接，进程从 fd 0 读取已建立的 TCP 连接。
    loop = asyncio.get_running_loop()
    while True:
        client, _ = await loop.sock_accept(sock)
        with client:
            p = await asyncio.create_subprocess_exec(
                str(work / "gateway"), str(work / "host"), stdin=client, stdout=sp.DEVNULL,
                cwd=work, env=env)
            children.append(p)


async def pty_check(ssh, env, work, target):
    master, slave = os.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        termios.tcsetwinsize(slave, (24, 80))
        os.set_blocking(master, False)
        proc = await asyncio.create_subprocess_exec(*ssh, "-tt", target, env=env,
            cwd=work, stdin=slave, stdout=slave, stderr=slave)
        try:
            output = bytearray()
            for _ in range(200):
                await asyncio.sleep(0.025)
                try:
                    output.extend(os.read(master, 4096))
                except BlockingIOError:
                    continue
                if b"READY" in output:
                    break
            assert b"READY" in output, output
            termios.tcsetwinsize(slave, (39, 108))
            proc.send_signal(signal.SIGWINCH)
            assert await asyncio.wait_for(proc.wait(), 5) == 0
            assert b"PTY-OK" in os.read(master, 4096)
            assert termios.tcgetattr(slave) == attrs
            print("通过  交互 SSH PTY，80×24 到 108×39，终端属性恢复")
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
    finally:
        os.close(master)
        os.close(slave)


async def exercise(work, api):
    env = dict(HOME=str(work), PATH="/usr/bin:/bin:/usr/sbin", LC_ALL="C", TERM="xterm")
    for name in ("good", "bad", "host"):
        sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", name],
               cwd=work, env=env, check=True)
    (work / "passwd").write_text("alice:x:1234:2345::/home/alice:/bin/bash\n")
    authorized = work / "authorized_keys"
    good = (work / "good.pub").read_text()
    authorized.write_text(good)

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        sock.setblocking(False)
        port = sock.getsockname()[1]
        (work / "known").write_text(f"[127.0.0.1]:{port} " + (work / "host.pub").read_text())
        opts = ["-F", "/dev/null", "-o", f"Port={port}", "-o", "BatchMode=yes",
                "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
                "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={work}/known", "-o", "ConnectTimeout=5"]
        target = "alice@127.0.0.1"

        async def run(*args, data=b"", key="good", client="ssh"):
            cmd = [client, *opts, "-i", str(work / key), *args]
            return await asyncio.to_thread(sp.run, cmd, input=data, capture_output=True,
                                            env=env, cwd=work, timeout=15)

        children = []
        server = activator = None
        try:
            if os.environ.get("QA_SYSTEMD") == "1":
                sock.close()
                activator = await asyncio.create_subprocess_exec(
                    "/usr/bin/systemd-socket-activate", "--accept", "--inetd",
                    f"--listen=127.0.0.1:{port}", "--", str(work / "gateway"), str(work / "host"),
                    cwd=work, env=env, start_new_session=True)
                await asyncio.sleep(0.2)
                assert activator.returncode is None, "systemd-socket-activate 启动失败"
            else:
                server = asyncio.create_task(accept(sock, work, env, children))
            for login, key in [(target, "bad"), ("bob@127.0.0.1", "good")]:
                r = await run("-T", login, PROBE, key=key)
                assert r.returncode == 255 and b"Permission denied" in r.stderr and not api.jobs, r
            print("通过  错误密钥和错误账号被拒绝")
            for i in range(5):
                r = await run("-T", target, PROBE, data=DATA)
                assert (r.returncode, r.stdout, r.stderr) == (42, DATA, b"ERR\n"), (
                    i, r.returncode, len(r.stdout), r.stderr)
            print(f"通过  公钥登录、同名用户、真实标准流（每次 {len(DATA)} 字节，5 次）及退出码 42")
            r = await run("-W", f"127.0.0.1:{port}", target)
            assert r.returncode == 255 and b"stdio forwarding failed" in r.stderr, r
            r = await run("-o", "ExitOnForwardFailure=yes", "-R", f"0:127.0.0.1:{port}", target, PROBE)
            assert r.returncode == 255 and b"forwarding failed" in r.stderr, r
            print("通过  正反向转发均被拒绝")
            (work / "source").write_bytes(DATA)
            r = await run("-b", "-", target, client="sftp", data=b"get source copy\n")
            assert r.returncode == 0 and (work / "copy").read_bytes() == DATA, r
            print("通过  真实 SFTP 只读下载")
            await pty_check(["ssh", *opts, "-i", str(work / "good")], env, work, target)
            count = len(api.jobs)
            api.ids = ["qa-alice", "qa-replaced"]
            r = await run("-T", target, PROBE)
            assert not api.ids and r.returncode != 0 and len(api.jobs) == count, r
            print("通过  认证后同名实例被替换时拒绝执行")
            authorized.write_text("restrict " + good)
            r = await run("-T", target, PROBE)
            assert r.returncode == 255 and len(api.jobs) == count, r
            authorized.write_text(good)
            (work / "passwd").write_text("alice:x:0:2345::/home/alice:/bin/bash\n")
            r = await run("-T", target, PROBE)
            assert r.returncode == 255 and len(api.jobs) == count, r
            print("通过  无法执行的密钥限制和容器 UID 0 均未授权")
            if activator:
                assert activator.returncode is None
                print("通过  systemd-socket-activate --accept --inetd 交接 TCP 连接")
            else:
                await asyncio.wait_for(asyncio.gather(*(p.wait() for p in children)), 4)
                print(f"通过  所有 {len(children)} 个单连接进程正常结束")
        finally:
            if activator and activator.returncode is None:
                activator.terminate()
                await activator.wait()
            if server:
                server.cancel()
                await asyncio.gather(server, return_exceptions=True)
            for p in children:
                if p.returncode is None:
                    p.kill()
                    await p.wait()


async def main(work):
    api, token = Incus(work), secrets.token_hex(20)

    async def handle(req):
        if req.headers.get("User-Agent") != token:
            raise web.HTTPForbidden()
        return await api.handle(req)

    app = web.Application()
    app.router.add_route("*", "/{path:.*}", handle)
    runner = web.AppRunner(app, shutdown_timeout=1)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    url = f"http://127.0.0.1:{runner.addresses[0][1]}"
    try:
        overlay = {str(HERE.parent / "test_fs.go"): str(HERE / "mockfs.go.in")}
        for file, before, after in [
            ("main.go", 'incus.ConnectIncusUnix("", &incus.ConnectionArgs{SkipGetEvents: true})',
             'incus.ConnectIncus("' + url + '", &incus.ConnectionArgs{SkipGetEvents:true,UserAgent:"' + token + '"})'),
            ("auth.go", "d.GetInstanceFileSFTP(name)", "testFS(name)"),
        ]:
            source = HERE.parent / file
            text = source.read_text()
            assert text.count(before) == 1, before
            (work / file).write_text(text.replace(before, after))
            overlay[str(source)] = str(work / file)
        (work / "overlay.json").write_text(json.dumps({"Replace": overlay}))
        sp.run(["go", "build", "-buildvcs=false", "-overlay", str(work / "overlay.json"),
                "-o", str(work / "gateway"), "."], cwd=HERE.parent, check=True)
        await exercise(work, api)
    finally:
        await runner.cleanup()


if __name__ == "__main__":
    if not __debug__ or 0 in (os.getuid(), os.geteuid()):
        raise SystemExit("仅非 root 测试")
    try:
        pwd.getpwnam("alice")
    except KeyError:
        pass
    else:
        raise SystemExit("此测试需要宿主不存在 alice 用户。")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        asyncio.run(main(Path(tmp)))
