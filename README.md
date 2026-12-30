# incus-login

连接 `ssh -p 2222 alice@host` 时，systemd 把已建立的 TCP 连接交给一个 Go 进程。它在宿主完成 SSH 公钥验证，通过本机 Incus API 以容器内的 alice 身份执行会话，断开即退出。宿主无需 alice 账号、映射表、sudo 或 incus CLI。无需额外的常驻登录服务。宿主的管理 SSH 继续使用原端口。

## 先确认授权范围

固定使用 Incus 的 `default` 项目。SSH 登录名、Incus 实例名和容器内用户名必须完全相同。容器内的 /etc/hostname 不参与匹配。该项目内所有满足条件的运行中容器都会自动开放这一登录方式。若 default 混有其他业务容器，建议先把 main.go 的 UseProject 参数改成专用项目名，重新编译一次。

能修改该用户 authorized_keys 的人，包括容器管理员，都能为该容器增加登录权限。撤销公钥对新连接生效，已有会话需另行结束。不要在多个容器里复用包含个人公钥的镜像。

**仅在可信内网或 VPN 内使用。** SSH 进程在认证前就有权访问 Incus 管理套接字。incus-admin 具有完整的宿主管理能力。固定项目名只限制程序的正常行为，不能约束已被攻陷的进程。请限制入口来源，勿直接暴露到公网。

## 从源码构建

在 Linux 上使用 Go 1.26.10 或更高版本，以普通用户身份运行以下命令。

```sh
git clone https://github.com/gaoyifan/incus-login.git
cd incus-login
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o build/incus-login .
```

## 宿主安装

适用于 Linux、现代 systemd 和本机 Incus。需要 incus-admin 组、本机管理套接字、实例文件 SFTP 接口、volatile.uuid 和支持 UID/GID/Cwd 的 exec 接口。程序通过 systemd 的 DynamicUser 使用临时服务身份 incus-gate，请确认宿主没有冲突的同名静态账号。

以下命令在仓库根目录中以宿主管理员身份执行。入口只用一把持久主机密钥，升级时保留它。此密钥向客户端证明入口身份，无需给任何容器分发私钥。

```sh
install -D -o root -g root -m 0755 build/incus-login /usr/local/libexec/incus-login
install -d -o root -g root -m 0700 /etc/incus-login
key=/etc/incus-login/host_ed25519
test -e "$key" || ssh-keygen -q -t ed25519 -N '' -f "$key"
ssh-keygen -lf "$key.pub"
install -o root -g root -m 0644 incus-login.socket incus-login@.service /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/incus-login.socket /etc/systemd/system/incus-login@.service
systemctl daemon-reload
systemctl enable --now incus-login.socket
```

默认只监听 127.0.0.1:2222，先在宿主本地验证。开放内网时把 /etc/systemd/system/incus-login.socket 中的 ListenStream 改成宿主内网 IP 和空闲端口，例如 `ListenStream=10.0.0.5:2222`，限制防火墙来源后执行下面的命令。

```sh
systemctl daemon-reload
systemctl restart incus-login.socket
systemctl status incus-login.socket
```

只启用 socket。Accept=yes 会按连接启动 incus-login@.service 实例。默认上限为 64 个并发连接，每个源 IP 最多 8 个，认证并启动首个会话或建立首条转发限时 30 秒。通过 `journalctl -u 'incus-login@*.service' -e` 查看日志。

请为管理 SSH 和容器入口选用不同的监听地址或端口。

## 统一登录提示（可选）

在宿主创建 `/etc/incus-login/motd`，所有容器共用一份纯文本提示。每次交互式登录都会重新读取，修改后无需重启服务或容器。仅当客户端请求了 PTY 并启动 shell 时，提示才会在认证成功后、容器 shell 启动前显示。远程命令（包括 `ssh -t alice@host command`）、无 PTY 会话、SFTP 和端口转发均不会收到提示。

按上面的步骤安装后，目录默认仅 root 可访问。启用提示时先确保主机私钥仅 root 可读，再允许服务用户穿过目录读取提示文件。

```sh
chmod 0600 /etc/incus-login/host_ed25519
chmod 0711 /etc/incus-login
install -o root -g root -m 0644 motd.txt /etc/incus-login/motd
```

文件不存在、为空或服务用户无法读取时，登录照常进行。提示直接写入用户终端，请仅使用可信管理员维护的内容。

## 新增 alice

1. 准备运行中的 alice 容器，在容器里创建本地普通账号 alice，配置可用的登录 shell 和家目录。
2. 在容器内以 alice 身份将客户端公钥放到自己的 ~/.ssh/authorized_keys，一行一个普通公钥。若已有文件，追加即可。推荐 ~/.ssh 权限为 700，authorized_keys 为 600。
3. 如果 alice 有附加组，确认容器内已安装 util-linux 的 `/usr/bin/setpriv`。该程序及其上级目录必须属于 root，不能是符号链接，组和其他人不能有写权限。
4. 在客户端核对入口主机密钥指纹，然后运行以下命令。把 host 换成宿主内网地址，本地测试使用 127.0.0.1。

```sh
ssh -p 2222 alice@host 'id && pwd && hostname'
ssh -p 2222 alice@host
ssh -p 2222 alice@host 'exit 42'
echo $?
```

新增、换钥、撤销均无需修改宿主配置或重载服务。普通登录无需容器联网或运行 sshd。若客户端要使用 SFTP，容器内另需 /usr/lib/openssh/sftp-server，可用 `sftp -P 2222 alice@host` 验证。此子系统以 alice 的 UID/GID 启动，客户端无法直接使用管理侧文件接口。

## VS Code Remote-SSH

宿主 Incus 需要支持 `instance_port_forward` 扩展。在 Remote-SSH 中连接 `ssh -p 2222 alice@host`，使用 TCP 监听和动态转发模式。暂不支持 Unix socket 转发，请保持 `remote.SSH.remoteServerListenOnSocket` 关闭。

每条 SSH 连接最多并发 32 条 `direct-tcpip` 通道，可以与会话并存，也可以单独转发。网关在每次转发前复核容器 UUID，只通过 Incus 连接容器内的 `127.0.0.1`、`::1` 或 `localhost`（固定为 `127.0.0.1`）。

登录者可以访问该网络命名空间中的所有回环服务。请勿让登录容器与宿主或其他租户共享网络命名空间。

## 有意保留的限制

- 登录名以小写字母开头，只含小写字母、数字和短横线，末尾不能是短横线，最长 63 字符。拒绝 root、虚拟机和停止的容器。认证后执行前再次检查实例 UUID。这两个 API 调用不具备原子性，管理侧请避免在会话期间回收重建同名实例。
- 从容器内的 `/etc/passwd` 读取唯一同名账号的 UID、主 GID、家目录和 shell。拒绝 UID 或主 GID 为 0 的账号，以及 shell 为 `nologin` 或 `false` 的账号。只支持本地文件账号，不执行 PAM 或检查密码锁定和过期策略。
- 按用户名从 `/etc/group` 读取附加组，拒绝附加 GID 0。组成员变更在下次连接时生效。
- 无附加组时，Incus 直接以用户 UID 和主 GID 启动会话。有附加组时，Incus 以容器 UID 0 启动固定的 `/usr/bin/setpriv`，由它设置 UID、主组和附加组后再执行 shell、远程命令或 SFTP。容器必须允许设置附加组，并且必须信任容器内的系统程序。缺少启动程序或切换身份失败时不会降级执行。
- 通过 Incus 文件接口读取 `/etc/passwd`、`/etc/group` 和 `~/.ssh/authorized_keys`，每个文件上限 1 MiB。文件及各级目录必须属于 root，公钥文件及其上级目录也可属于该用户。路径中不能有符号链接，组和其他人不能有写权限。
- 只接受普通公钥和可选的尾部注释。带 command=、from=、restrict 等选项的整行都会跳过。不支持密码、SSH 证书、反向转发或 Agent 转发。每条连接允许一个会话，支持 PTY、窗口调整、远程命令和 SFTP。

## 运行测试

```sh
go test -race ./...
go vet ./...
go mod verify
```
