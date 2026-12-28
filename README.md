<img width="888" height="1134" alt="image" src="https://github.com/user-attachments/assets/74a5a0e0-70ba-4b77-89ab-3bff79272623" />

本段是手工写的：
这是我用AI制作的程序，目的是通过服务器SSH端口和自己指定的服务器RDP转发端口，走SSH流量，将RDP流量转发到指定端口。

最终实现的是，将RDP流量通过服务器的公网IP进行转发，优点类似向日葵远控的作用。但流量是在自己手上，而且也非向日葵的压缩式流量转发。
参考程序截图，估计大家能知道是怎么用的了。

简单说下用法：

1、输入服务器的登录信息，并指定本地电脑的“转发端口”。并填好本机的RDP信息，一般都是127.0.0.1:3389 。

2、连上服务器。如果连接正常，可以保存设置。

3、连接成功后，在“服务器端管理”栏中，点击“安装/更新服务器”，程序会把服务器端的代码部署好，只需部署一次即可，除非更新了版本后再用于更新。

4、现在就可以远程RDP连接本机了。 连接IP:端口分别是 服务器IP:RDP转发端口 ，转发端口是在步骤1中你自己填的那个。

注意：我设置了仅允许中国CN网段可以连上本地RDP，目的是为了屏蔽攻击，毕竟大部分攻击都是购买国际线路进行的。你也可以自己卸载这部分限制，让AI基于现有程序修改即可。


后面全是让AI写的，我也不知道他写的对不对。

# mstsc-tunnel — RDP 内网穿透与中继安全系统

[English](README_EN.md) | 中文

> **一句话原理**：让家里/公司那台 Windows **主动"连出去"**，在公网服务器上开一个门；你在别处用系统自带的 `mstsc` 敲「服务器 IP:端口」，就能连回那台 Windows。全程 SSH 加密，**不需要公网 IP，不需要在路由器上做端口映射**。

本项目包含 **Windows 托盘客户端** 与 **Linux 服务器端** 两个单文件程序，用于把内网 Windows 的远程桌面（RDP, 3389 端口）安全地暴露给授权来源访问。

## 组成（3 个角色、2 个文件）

| 角色 | 是什么 | 放在哪 | 用哪个文件 |
|---|---|---|---|
| 服务器端 | 单文件 Python 程序，负责把外网流量转进隧道 | 你的 Debian/Ubuntu 云服务器 | `交付/Linux服务器端/mstsc_relay.py` |
| 客户端 | 绿色 exe，负责建立 SSH 反向隧道 | **要被远程的那台** Windows | `交付/Windows客户端/mstsc-tunnel.exe`（需自行编译，见下） |
| 访问端 | 你手上任何一台电脑 | 随便 | 系统自带 `mstsc` |

## 数据流向

```
你的笔记本 ──mstsc──> 服务器 公网IP:13389
                          ↓  mstsc_relay.py 在这里收流量
                     服务器 127.0.0.1:23389   ← SSH 隧道口（自动 = 转发端口 + 10000）
                          ↓  加密的 SSH 隧道（由 Windows 那台主动连出）
                     家里 Windows 的 127.0.0.1:3389  ← 真正的远程桌面
```

## 特性

- **反向隧道，主动外连**：客户端作为 SSH 客户端连出，路由器/防火墙无需任何入站规则、无需公网 IP。
- **自动发现端口**：服务器端装一次后，自动发现客户端开进来的任何隧道并立刻开放对应外网端口——**换端口不用回服务器重装或重启**。只认「由 sshd 进程创建、绑在 127.0.0.1」的端口，不会误暴露 MySQL、网站等服务。
- **默认仅中国大陆 IP 可连**：内置 APNIC/17mon 中国大陆 IP 段（约 4700 个区间，打包进脚本，安装时本地写入、不联网），并可每 6 小时多源自动刷新与容灾回退。
- **来源 IP 精确白名单**：`allow_from` 命中直接放行，优先于 `cn_only`。
- **多服务器并发管理**：客户端 Treeview 列表，支持单独/全部连接与断开。
- **纯 Win32 ctypes 托盘**：无第三方依赖，已修复 64 位指针截断。
- **一键远端部署**：客户端可通过 SSH 远程安装/更新/卸载/查询 Linux 服务器端（内嵌 Base64 payload）。
- **密码本地加密**：客户端密码用 Windows DPAPI 加密存储于本机。
- **不改动 sshd_config**：刻意设计，避免误改服务器自身 SSH 导致登不进去。

## 目录结构

```
mstsc-tunnel/
├── README.md / README_EN.md
└── 交付/
    ├── Linux服务器端/
    │   └── mstsc_relay.py            # Linux 服务器端单文件（systemd 自启）
    ├── Windows客户端/
    │   ├── config.sample.json        # 客户端配置示例（占位值）
    │   ├── 源码-mstsc_tunnel.py       # 客户端主程序源码（GUI/连接/多服务器调度）
    │   ├── 源码-tray.py              # 纯 ctypes 托盘模块
    │   ├── server_admin.py           # 远端 SSH 服务器安装/维护逻辑
    │   └── server_payload.py         # 内嵌的 Linux 服务端 Base64 载荷
    ├── 详细使用说明.md                # 完整手册（安装/排障/架构/安全加固）
    └── （简易说明）三步跑通.md         # 新手极简说明
```

> **说明**：仓库不含预编译的 `mstsc-tunnel.exe` 与构建缓存。Windows 客户端为 PyInstaller 单文件打包，请用下方指南自行编译。

## 服务器端安装（Debian / Ubuntu）

```bash
# 把 mstsc_relay.py 上传到服务器后：
cd /root
sudo python3 mstsc_relay.py install
```

一条命令自动完成：装到 `/opt/mstsc-relay/`、写配置到 `/etc/mstsc-relay/config.json`、**注册 systemd 开机自启**、立即启动并进入自动发现模式、**默认开启「仅中国大陆 IP 可连」**（IP 段本地写入，离线可用）。

> 想放开为公网（不推荐）：安装时加 `--no-cn-only`，或装好后 `sudo python3 mstsc_relay.py set --cn-only off`。
> 更新 CN 库：`sudo python3 mstsc_relay.py update-cn`。

## 客户端编译（Windows 10 / 11）

仓库不含 exe，请自行编译：

```bash
# 依赖（Python 3.12/3.13，安装时勾选 tcl/tk）
pip install pyinstaller paramiko cryptography bcrypt pynacl

# 打包（读取 build 目录下的 spec，勿额外传 --onefile）
python -m PyInstaller build/mstsc-tunnel.spec --clean
# 产物：build/dist/mstsc-tunnel.exe
```

配置示例见 `交付/Windows客户端/config.sample.json`（服务器地址为占位符，请填你自己的）。客户端首次运行需在界面里输入一次 SSH 密码保存（DPAPI 加密，换电脑需重输）。

## 从其他电脑连进来

在任意电脑上按 `Win+R` → 输入 `mstsc` → 填「服务器公网 IP:转发端口」→ 用被远程那台 Windows 的账号密码登录即可。

## 安全建议（必读）

- SSH 优先用密钥认证；服务器端默认仅放行 CN 来源，按需收紧 `allow_from`。
- 客户端密码仅存本机（DPAPI），不会随配置导出。
- 请在遵守当地法律法规的前提下使用。

## 详细文档

完整手册（安装、排障、架构、安全加固、卸载）见 [`交付/详细使用说明.md`](交付/详细使用说明.md)；新手三步上手见 [`交付/（简易说明）三步跑通.md`](交付/交付/（简易说明）三步跑通.md)。


---

## AI 辅助开发声明

本项目使用 AI 辅助开发（WorkBuddy / Claude）。AI 参与了代码编写、文档生成、调试辅助与部署流程。

**建议**：如果你希望理解或二次开发本项目，建议先使用 AI 工具（如 WorkBuddy、Claude、ChatGPT 等）学习相关概念与代码逻辑，理解后再部署到生产环境。AI 可以帮你：
- 解释代码工作原理
- 生成配置示例
- 排查部署问题
- 优化性能与安全性

请在使用 AI 辅助时遵守当地法律法规，并对项目代码进行充分测试后再上线。

