<img width="888" height="1134" alt="image" src="https://github.com/user-attachments/assets/74a5a0e0-70ba-4b77-89ab-3bff79272623" />

This section is handwritten:
This is a program I built with AI. The goal is to use the server's SSH port and a self-designated server RDP forwarding port, carry traffic over SSH, and forward RDP traffic to the specified port.

What it ultimately achieves is forwarding RDP traffic through the server's public IP — the effect is similar to Sunflower (向日葵) remote control, except the traffic stays in your own hands, and it is not Sunflower's compressed traffic forwarding. Looking at the reference screenshot, you can probably figure out how it is used.

A quick note on usage:

1. Enter the server's login info and specify the local computer's "forwarding port". Fill in the local machine's RDP info — usually `127.0.0.1:3389`.

2. Connect to the server. If the connection is normal, you can save the settings.

3. After a successful connection, in the "Server-side Management" section, click "Install/Update Server" — the program will deploy the server-side code for you. It only needs to be deployed once, unless you update the program version later.

4. Now you can RDP-connect to the local machine. The connection IP:port is `Server IP : RDP forwarding port`, where the forwarding port is the one you filled in in step 1.

Note: I configured it to only allow Chinese (CN) network segments to connect to the local RDP, in order to block attacks — after all, most attacks are launched via purchased international lines. You can also remove this restriction yourself; just let AI modify it based on the existing program.

Everything after this was written by AI — I'm not sure if it's correct either.

# mstsc-tunnel — RDP NAT Traversal & Relay Security System

English | [中文](README.md)

> **In one sentence**: make the Windows machine at home/office **connect out** and open a door on a public server; then from anywhere use the built-in `mstsc` with "server IP:port" to reach that Windows machine. Everything is SSH-encrypted — **no public IP, no port forwarding on your router**.

This project ships a **Windows tray client** and a **Linux server** (both single-file programs) to securely expose an internal Windows machine's Remote Desktop (RDP, port 3389) to authorized sources.

## Composition (3 roles, 2 files)

| Role | What | Where | Which file |
|---|---|---|---|
| Server | Single-file Python program, forwards external traffic into the tunnel | Your Debian/Ubuntu cloud server | `交付/Linux服务器端/mstsc_relay.py` |
| Client | Standalone exe, establishes the SSH reverse tunnel | **The Windows machine to be remote-controlled** | `交付/Windows客户端/mstsc-tunnel.exe` (build it yourself, see below) |
| Access | Any computer in your hand | Anywhere | Built-in `mstsc` |

## Data Flow

```
Your laptop ──mstsc──> server public IP:13389
                          ↓  mstsc_relay.py receives traffic here
                     server 127.0.0.1:23389   ← SSH tunnel port (auto = forward port + 10000)
                          ↓  encrypted SSH tunnel (dialed out by the Windows machine)
                     home Windows 127.0.0.1:3389  ← the real Remote Desktop
```

## Features

- **Reverse tunnel, outbound connection**: the client acts as an SSH client dialing out; no inbound rule on router/firewall, no public IP.
- **Auto port discovery**: install the server once and it auto-discovers any tunnel the client opens and immediately opens the matching external port — **changing the port requires no server reinstall or restart**. Only ports "created by sshd and bound to 127.0.0.1" are recognized, so MySQL/websites are never accidentally exposed.
- **China-mainland-IP-only by default**: bundles APNIC/17mon mainland IP ranges (~4700 intervals, packaged into the script, written locally at install time, no network needed), auto-refreshed every 6 hours from multiple sources with failover.
- **Exact source-IP allowlist**: `allow_from` matches are allowed directly and take precedence over `cn_only`.
- **Multi-server concurrent management**: client Treeview list, connect/disconnect individually or all.
- **Pure Win32 ctypes tray**: no third-party deps; 64-bit pointer truncation fixed.
- **One-click remote deploy**: the client can install/update/uninstall/query the Linux server over SSH (embedded Base64 payload).
- **Local password encryption**: client passwords are encrypted with Windows DPAPI and stored locally.
- **Never touches sshd_config**: a deliberate design to avoid breaking the server's own SSH.

## Directory Structure

```
mstsc-tunnel/
├── README.md / README_EN.md
└── 交付/
    ├── Linux服务器端/
    │   └── mstsc_relay.py            # Linux server single file (systemd autostart)
    ├── Windows客户端/
    │   ├── config.sample.json        # client config example (placeholder values)
    │   ├── 源码-mstsc_tunnel.py       # client main source (GUI/connect/multi-server scheduling)
    │   ├── 源码-tray.py              # pure-ctypes tray module
    │   ├── server_admin.py           # remote SSH server install/maintain logic
    │   └── server_payload.py         # embedded Base64 payload of the Linux server
    ├── 详细使用说明.md                # full manual (Chinese)
    └── （简易说明）三步跑通.md         # quick-start (Chinese)
```

> **Note**: the repo does not include a pre-built `mstsc-tunnel.exe` or build caches. The Windows client is a PyInstaller one-file bundle; build it yourself with the guide below.

## Server Install (Debian / Ubuntu)

```bash
# After uploading mstsc_relay.py to the server:
cd /root
sudo python3 mstsc_relay.py install
```

One command does it all: installs to `/opt/mstsc-relay/`, writes config to `/etc/mstsc-relay/config.json`, **registers a systemd autostart service**, starts immediately in auto-discovery mode, and **enables "China-mainland-IP-only" by default** (IP ranges written locally, works offline).

> To open it to the public internet (not recommended): add `--no-cn-only` at install, or later run `sudo python3 mstsc_relay.py set --cn-only off`.
> To update the CN DB: `sudo python3 mstsc_relay.py update-cn`.

## Build the Client (Windows 10 / 11)

The repo has no exe; build it yourself:

```bash
# Dependencies (Python 3.12/3.13, tick "tcl/tk" at install)
pip install pyinstaller paramiko cryptography bcrypt pynacl

# Package (reads the spec under build; do not add --onefile)
python -m PyInstaller build/mstsc-tunnel.spec --clean
# Output: build/dist/mstsc-tunnel.exe
```

See `交付/Windows客户端/config.sample.json` for the config example (server addresses are placeholders — fill in your own). On first run the client asks you to enter the SSH password once and save it (DPAPI-encrypted; re-enter on a new computer).

## Connect From Another Computer

On any computer press `Win+R` → type `mstsc` → enter "server public IP:forward port" → log in with the credentials of the target Windows machine.

## Security Notes (must read)

- Prefer key-based SSH auth; the server allows CN sources by default — tighten `allow_from` as needed.
- Client passwords are stored only on the local machine (DPAPI) and are not exported with the config.
- Use in compliance with local laws and regulations.

## Detailed Docs

Full manual (install, troubleshooting, architecture, hardening, uninstall) is in Chinese at [`交付/详细使用说明.md`](交付/详细使用说明.md); a quick-start is at [`交付/（简易说明）三步跑通.md`](交付/（简易说明）三步跑通.md).
