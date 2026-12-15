# -*- coding: utf-8 -*-
"""
server_admin —— 通过已建立的 SSH 通道，在远端 Linux 服务器上安装 / 更新 / 卸载
mstsc-relay 服务器端程序。

设计要点：
- 复用「本机填好的 SSH 信息」，不依赖正在跑的隧道，而是开一条独立的 SSHClient
  连接（与反向隧道互不影响）。
- 服务器端程序（mstsc_relay.py）由 server_payload 模块以 base64 内嵌，运行前
  还原成临时 .py 文件，再用 SFTP 传到服务器 /tmp。
- 所有远程命令都通过 get_pty 执行，sudo 密码（若需要）从 stdin 喂入，避免交互卡死。
- 远程命令输出逐行通过 on_output 回调回显到客户端日志，便于用户看到进度。
"""

import os
import time

# 服务器端程序内嵌在本模块同目录的 server_payload 里
try:
    import server_payload
except ImportError:
    server_payload = None


class ServerAdminError(Exception):
    pass


class ServerAdmin:
    def __init__(self, cfg, on_output=None, on_state=None):
        self.cfg = cfg
        self.host = (cfg.get("host") or "").strip()
        self.port = int(cfg.get("ssh_port") or 22)
        self.username = (cfg.get("username") or "root").strip() or "root"
        self.password = cfg.get("password") or ""
        self.on_output = on_output or (lambda s: None)
        self.on_state = on_state or (lambda s, t: None)
        self.client = None

    # -- 连接 ----------------------------------------------------------
    def connect(self):
        import paramiko
        if not self.host:
            raise ServerAdminError("请先填写服务器 IP / 域名")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password or None,
                timeout=15,
                banner_timeout=20,
                auth_timeout=20,
                look_for_keys=False,
                allow_agent=False,
            )
        except Exception as exc:
            raise ServerAdminError("SSH 连接失败：%s" % exc)
        self.client = client
        return client

    def close(self):
        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None

    # -- 上传脚本 -------------------------------------------------------
    def upload_payload(self, remote_tmp="/tmp/mstsc_relay.py"):
        """把内嵌的服务器端程序通过 SFTP 传到服务器 /tmp。"""
        if server_payload is None:
            raise ServerAdminError("内嵌服务器端程序缺失（server_payload 未找到）")
        local_tmp = os.path.join(
            os.environ.get("TEMP") or os.path.dirname(os.path.abspath(__file__)),
            "mstsc_relay_upload.py")
        try:
            server_payload.write_to(local_tmp, text_mode=True)
            sftp = self.client.open_sftp()
            try:
                sftp.put(local_tmp, remote_tmp)
            finally:
                sftp.close()
        finally:
            try:
                os.remove(local_tmp)
            except OSError:
                pass
        return remote_tmp

    # -- 执行远程命令（sudo 友好）--------------------------------------
    def _run(self, cmd, use_sudo=True):
        """在远端执行命令，sudo 时把密码从 stdin 喂入。逐行回显输出。

        返回 (all_output, exit_status)。命令错误（exit!=0）不抛异常，由调用方判断。
        """
        transport = self.client.get_transport()
        if self.username == "root" or not use_sudo:
            full = cmd
            need_pwd = False
        else:
            full = "sudo -S -p '' " + cmd
            need_pwd = bool(self.password)

        chan = transport.open_session()
        chan.get_pty()
        chan.exec_command(full)
        if need_pwd:
            # 给 sudo 喂密码（加换行），然后清掉这行回显
            chan.send(self.password + "\n")
        out_lines = []
        # 同时读 stdout / stderr（pty 下 stderr 会合并进 stdout）
        while not chan.exit_status_ready():
            if chan.recv_ready():
                data = chan.recv(4096)
                if data:
                    text = data.decode("utf-8", "replace")
                    for line in text.splitlines():
                        self.on_output(line.rstrip("\r"))
                    out_lines.append(text)
            time.sleep(0.05)
        # 收尾
        while chan.recv_ready():
            data = chan.recv(4096)
            if not data:
                break
            text = data.decode("utf-8", "replace")
            for line in text.splitlines():
                self.on_output(line.rstrip("\r"))
            out_lines.append(text)
        status = chan.recv_exit_status()
        chan.close()
        return "".join(out_lines), status

    # -- 对外动作 -------------------------------------------------------
    def install(self, args=None):
        self.on_state("working", "正在上传服务器端程序…")
        remote = self.upload_payload()
        self.on_output("✅ 已上传服务器端程序到 %s" % remote)
        self.on_state("working", "正在安装 / 更新服务器端…")
        cmd = "python3 %s install" % remote
        if args:
            cmd += " " + args
        out, status = self._run(cmd)
        self.on_output("（远端 install 退出码：%s）" % status)
        return status == 0, out

    def update_cn(self):
        remote = self.upload_payload()
        self.on_state("working", "正在刷新 CN 段数据…")
        out, status = self._run("python3 %s update-cn" % remote)
        self.on_output("（远端 update-cn 退出码：%s）" % status)
        return status == 0, out

    def uninstall(self):
        remote = self.upload_payload()
        self.on_state("working", "正在卸载服务器端…")
        out, status = self._run("python3 %s uninstall" % remote)
        self.on_output("（远端 uninstall 退出码：%s）" % status)
        return status == 0, out

    def status(self):
        remote = self.upload_payload()
        self.on_state("working", "正在查询服务器端状态…")
        out, status = self._run("python3 %s status" % remote)
        return status == 0, out

    def is_installed(self):
        """快速判断远端是否已有 /opt/mstsc-relay/mstsc_relay.py。"""
        try:
            stdin, stdout, stderr = self.client.exec_command(
                "[ -f /opt/mstsc-relay/mstsc_relay.py ] && echo YES || echo NO")
            res = stdout.read().decode("utf-8", "replace").strip()
            return "YES" in res
        except Exception:
            return False
