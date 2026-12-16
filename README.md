# uu-tls-fix

给 [uur](https://github.com/panxuc/uur)（Wine 里的网易 UU 远程）用的本地 SOCKS5 代理：
把 SNI 命中 `*.nrd.nie.163.com` 的首个 TLS ClientHello 在 SNI 字段中间拆成两个标准 TLS Record 再转发，
绕过部分校园网出口对明文 SNI 的丢包阻断。

## 适用场景

部分校园网出口会对 TLS ClientHello 里的明文 SNI 做丢包阻断。UU 远程客户端启动时要连
`api.nrd.nie.163.com` 等 6 个 `*.nrd.nie.163.com` 端点，被阻断时表现是：只看到「网易UU远程」的启动画面（splash），
登录主窗口永远不出来，`uur upstream check` 也会报无法连接官方 release feed。

实测特征（同一 IP:443，换 SNI 就能握手成功，带 `api.nrd.nie.163.com` 的 SNI 则超时）说明是 SNI 阻断，
而不是 IP 或端口问题，因此可以靠拆 TLS Record 绕过：

1. `uu-tls-fix run` 在 `127.0.0.1:17899` 起一个只支持 `no-auth` + `CONNECT` 的本地 SOCKS5 代理；
2. 对 SNI 属于 `*.nrd.nie.163.com` 的连接，把首个 ClientHello 的 handshake 载荷在 hostname 中间拆成两条
   `0x16 0x03 0x01` Record 后转发；其余连接与后续流量原样透传；
   其中 `api.nrd.nie.163.com` / `api-ipv4.nrd.nie.163.com` 与 `sig-*.nrd.nie.163.com` 在当前网络连
   它解析到的 IP 也会在 TCP 层被丢，代理会改连可用的备用节点 IP（`112.13.123.98` / `34.95.122.33`，
   与上游 Windows 修复工具一致），失败再退回系统解析；
3. `uu-tls-fix install` 写 `~/.config/systemd/user/uu-tls-fix.service` 让服务常驻，
   并把 uur 前缀里的 UU 客户端配置
   `<prefix>/drive_c/ProgramData/Netease/GameViewer/proxy_config.ini` 指向这个本地代理。

不做的事：不监听 443、不改 hosts、不改 DNS、不需要 root、不碰 uur 以外的 Wine 前缀。

## 要求

- Linux + systemd 用户会话（`systemctl --user`）
- 已经用 [uur](https://github.com/panxuc/uur) 完成 `uur setup`，前缀里有 UU 客户端（`GameViewer` 目录）
- 不需要安装 Go（装 release 二进制即可）

## 安装

```sh
curl -fsSL https://raw.githubusercontent.com/Hans-Kerman/campus-tls-fix-for-uur/main/install.sh | sh
~/.local/bin/uu-tls-fix install
```

`install.sh` 会把 `uu-tls-fix` 放到 `~/.local/bin/uu-tls-fix`（`--system` 时放 `/usr/local/bin`），
`--run-install` 可直接接着执行 `uu-tls-fix install`；重复运行时会覆盖二进制，若已装过（存在 unit 文件）
会自动再执行一次 `uu-tls-fix install` 以重启服务让新版本生效。也可以手动下载 release 里的
`uu-tls-fix_linux_amd64` / `uu-tls-fix_linux_arm64`。

从源码编译：

```sh
CGO_ENABLED=0 go build -o uu-tls-fix ./cmd/uu-tls-fix
sudo install -m 755 uu-tls-fix /usr/local/bin/ # 或放到 ~/.local/bin
```

## 使用

```sh
uu-tls-fix install     # 写 proxy_config.ini + 安装并启动 systemd 用户服务
uu-tls-fix check       # 6 个端点：直连 vs 经本地代理的 TLS 握手对比
uu-tls-fix status      # 服务状态、本地端口、proxy_config.ini 是否就位
uu-tls-fix uninstall   # 停用并删除服务、还原 proxy_config.ini
```

安装后重新运行 `uur run`，UU 登录主窗口应该就能出来。

常用参数：

- `--prefix DIR`：显式指定 uur 的 Wine 前缀（默认按 `$XDG_DATA_HOME/uur/wine`（即
  `~/.local/share/uur/wine`）→ `$WINEPREFIX` 的顺序找，且必须有 `drive_c/Program Files/Netease/GameViewer`）
- `--listen ADDR`：改本地监听地址，默认 `127.0.0.1:17899`（`install` 时会同步写进 unit 和 `proxy_config.ini`）
- `--no-service`：只写/还原 `proxy_config.ini`，不碰 systemd（无 systemd 环境或测试用）

`check` 的输出示例：

```text
端点                              直连            经本地代理
api.nrd.nie.163.com               超时 (3.0s)     成功 68ms
...
直连成功 0/6，经代理成功 6/6
```

`check` 对「经本地代理」的探测每个端点最多试 3 次（校园网到 `sig-*` 的境外备用节点会随机丢包，
单次超时不代表代理有问题），直连探测只试一次。

## install 改了什么

| 位置 | 内容 | uninstall 行为 |
| --- | --- | --- |
| `<前缀>/drive_c/ProgramData/Netease/GameViewer/proxy_config.ini` | `[Proxy]` 指向 `127.0.0.1:17899`（无认证 SOCKS5） | 有 `.bak` 则还原并删掉 `.bak`，否则删除该文件 |
| `~/.config/systemd/user/uu-tls-fix.service` | `ExecStart=<二进制> run --listen 127.0.0.1:17899` | `disable --now` 并删除 |

- 原 `proxy_config.ini` 存在且内容不同时会先备份成 `proxy_config.ini.bak`；
  已有 `.bak` 时不覆盖，确保最初的原厂配置不会丢。
- `systemctl --user` 不可用时（例如没有登录会话 DBus），文件仍会写好，并打印需要手动执行的命令。

## 常见问题

**装好后 `uur upstream check` 还是连不上？**
正常。`uur upstream check` 用的是 uur 自己的网络请求，不走这个代理；本工具只让 UU 客户端（GameViewer）
通过 `proxy_config.ini` 走本地代理。

**`check` 里直连也成功？**
说明当前网络没有对 `*.nrd.nie.163.com` 做 SNI 阻断，本工具可能没必要；开着也不影响使用。

**改了配置但是 UI 没起来？**
先确认 `uu-tls-fix status` 显示服务 active、配置就位，然后 `uur stop` 停掉旧的 UU 客户端进程再 `uur run`
（客户端只在启动时读一次 `proxy_config.ini`）。

**端口冲突？**
`uu-tls-fix install --listen 127.0.0.1:17898`，会同步更新 unit 和 `proxy_config.ini`。

## 开发

```sh
go vet ./...
go test ./...
```

结构：`cmd/uu-tls-fix`（CLI）、`internal/tlsfrag`（ClientHello 解析与拆帧）、`internal/proxy`（SOCKS5 代理与客户端）、
`internal/uu`（前缀发现与 `proxy_config.ini`）、`internal/systemd`（用户级 unit 管理）。纯标准库，无第三方依赖。

CI 在 push 到 `main` 与 PR 上跑 `go build` / `go vet` / `go test`（`.github/workflows/ci.yml`）。

### 发版

```sh
git tag v0.2.0
git push origin v0.2.0
```

推 tag 会触发 `.github/workflows/release.yml`：先跑测试，再交叉编译 `linux/amd64` 与 `linux/arm64`，
把 tag 去掉 `v` 前缀注入二进制版本号（`uu-tls-fix version` 可见），最后创建 GitHub Release，
附件为 `uu-tls-fix_linux_amd64`、`uu-tls-fix_linux_arm64` 和 `checksums.txt`。
附件名必须与 `install.sh` 里的 `releases/latest/download/uu-tls-fix_linux_<arch>` 一致，不要加版本后缀或压缩。
带 `-` 的 tag（如 `v0.2.0-rc1`）会被标成 prerelease，不影响 `releases/latest` 指向。

## License

MIT
