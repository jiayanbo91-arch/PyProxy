from __future__ import annotations
import base64, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import customtkinter as ctk

APP_NAME = "PyProxy"
DEFAULT_MIXED_PORT = 2080
GEO_API = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,query"

@dataclass
class Node:
    name: str
    protocol: str
    server: str
    port: int
    config: dict
    latency: Optional[int] = None
    ip: str = ""
    country: str = ""
    error: str = ""

    @property
    def label(self):
        return f"{self.name}  ·  {self.protocol.upper()}"

def decode_b64(s: str) -> str:
    s = s.strip()
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s.encode()).decode("utf-8", "replace")

def parse_ss(uri: str) -> Node:
    raw = uri[5:].split("#", 1)
    body = raw[0]
    name = urllib.parse.unquote(raw[1]) if len(raw) > 1 else "Shadowsocks"
    # SIP002: ss://userinfo@host:port/?plugin=...#name
    if "@" in body:
        userinfo, endpoint = body.rsplit("@", 1)
        userinfo = urllib.parse.unquote(userinfo.split("?", 1)[0])
        if ":" not in userinfo:
            userinfo = decode_b64(userinfo)
        method, password = userinfo.split(":", 1)
        endpoint = endpoint.split("?", 1)[0].strip("/")
        host, port = split_host_port(endpoint)
    else:
        decoded = decode_b64(body.split("?", 1)[0])
        creds, endpoint = decoded.rsplit("@", 1)
        method, password = creds.split(":", 1)
        host, port = split_host_port(endpoint)
    return Node(name, "shadowsocks", host, port, {
        "type": "shadowsocks", "tag": "proxy", "server": host, "server_port": port,
        "method": method, "password": password
    })

def split_host_port(value: str):
    value = value.strip()
    if value.startswith("["):
        host, rest = value[1:].split("]", 1)
        return host, int(rest.lstrip(":"))
    host, port = value.rsplit(":", 1)
    return host, int(port)

def parse_vmess(uri: str) -> Node:
    data = json.loads(decode_b64(uri[8:]))
    host = data.get("add") or data.get("host")
    port = int(data["port"])
    name = data.get("ps") or f"VMess {host}"
    tls = data.get("tls", "").lower() == "tls"
    network = data.get("net", "tcp")
    out = {
        "type": "vmess", "tag": "proxy", "server": host, "server_port": port,
        "uuid": data["id"], "security": data.get("scy") or "auto",
        "alter_id": int(data.get("aid", 0)),
    }
    if tls:
        out["tls"] = {"enabled": True, "server_name": data.get("sni") or data.get("host") or host,
                      "insecure": False}
    if network == "ws":
        out["transport"] = {"type": "ws", "path": data.get("path") or "/"}
        ws_host = data.get("host")
        if ws_host: out["transport"]["headers"] = {"Host": ws_host}
    elif network == "grpc":
        out["transport"] = {"type": "grpc", "service_name": data.get("path", "")}
    return Node(name, "vmess", host, port, out)

def parse_vless(uri: str) -> Node:
    u = urllib.parse.urlsplit(uri)
    q = urllib.parse.parse_qs(u.query)
    host, port = u.hostname, u.port
    name = urllib.parse.unquote(u.fragment) or f"VLESS {host}"
    out = {"type": "vless", "tag": "proxy", "server": host, "server_port": port,
           "uuid": urllib.parse.unquote(u.username or "")}
    sec = q.get("security", [""])[0]
    if sec in ("tls", "reality"):
        tls = {"enabled": True, "server_name": q.get("sni", [host])[0],
               "insecure": False, "alpn": q.get("alpn", [""])[0].split(",") if q.get("alpn", [""])[0] else []}
        if sec == "reality":
            tls["reality"] = {"enabled": True, "public_key": q.get("pbk", [""])[0],
                              "short_id": q.get("sid", [""])[0]}
        fp = q.get("fp", [""])[0]
        if fp: tls["utls"] = {"enabled": True, "fingerprint": fp}
        out["tls"] = tls
    flow = q.get("flow", [""])[0]
    if flow: out["flow"] = flow
    net = q.get("type", ["tcp"])[0]
    if net == "ws":
        tr = {"type": "ws", "path": q.get("path", ["/"])[0]}
        host_header = q.get("host", [""])[0]
        if host_header: tr["headers"] = {"Host": host_header}
        out["transport"] = tr
    elif net == "grpc":
        out["transport"] = {"type": "grpc", "service_name": q.get("serviceName", [""])[0]}
    return Node(name, "vless", host, port, out)

def parse_trojan(uri: str) -> Node:
    u = urllib.parse.urlsplit(uri); q = urllib.parse.parse_qs(u.query)
    host, port = u.hostname, u.port
    name = urllib.parse.unquote(u.fragment) or f"Trojan {host}"
    out = {"type": "trojan", "tag": "proxy", "server": host, "server_port": port,
           "password": urllib.parse.unquote(u.username or ""),
           "tls": {"enabled": True, "server_name": q.get("sni", [host])[0], "insecure": False}}
    return Node(name, "trojan", host, port, out)

def parse_socks_http(uri: str) -> Node:
    u = urllib.parse.urlsplit(uri); host, port = u.hostname, u.port
    proto = u.scheme.lower()
    out = {"type": "socks" if proto.startswith("socks") else "http", "tag": "proxy",
           "server": host, "server_port": port}
    if u.username is not None:
        out["username"] = urllib.parse.unquote(u.username)
        out["password"] = urllib.parse.unquote(u.password or "")
    name = urllib.parse.unquote(u.fragment) or f"{proto.upper()} {host}"
    return Node(name, out["type"], host, port, out)

def parse_uri(line: str) -> Node:
    line = line.strip()
    scheme = line.split(":", 1)[0].lower()
    if scheme == "ss": return parse_ss(line)
    if scheme == "vmess": return parse_vmess(line)
    if scheme == "vless": return parse_vless(line)
    if scheme == "trojan": return parse_trojan(line)
    if scheme in ("socks", "socks5", "http", "https"): return parse_socks_http(line)
    raise ValueError(f"暂不支持的协议：{scheme}")

def parse_subscription(content: str) -> list[Node]:
    content = content.strip().lstrip("\ufeff")
    if not content: return []
    if not re.search(r"(?m)^(ss|vmess|vless|trojan|socks5?|https?)://", content):
        try: content = decode_b64(content)
        except Exception: pass
    nodes, seen = [], set()
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        # tolerate whitespace-separated copied links, but not YAML syntax
        for token in re.findall(r'(?:ss|vmess|vless|trojan|socks5?|https?)://\S+', line):
            token = token.rstrip('",')
            try:
                node = parse_uri(token)
                key = json.dumps(node.config, sort_keys=True)
                if key not in seen: nodes.append(node); seen.add(key)
            except Exception:
                continue
    return nodes

def singbox_path() -> Path:
    root = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
    candidates = [root / "sing-box.exe", root / "core" / "sing-box.exe"]
    for p in candidates:
        if p.exists(): return p
    found = shutil.which("sing-box")
    if found: return Path(found)
    raise FileNotFoundError("未找到 sing-box.exe。请从 sing-box 官方发布页下载 Windows amd64 版本，并放到 PyProxy.exe 同目录。")

def make_config(node: Node, inbound_port: int) -> dict:
    outbound = dict(node.config)
    outbound["tag"] = "proxy"
    return {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "local-in", "listen": "127.0.0.1",
                      "listen_port": inbound_port}],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": "proxy"}
    }

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def http_via_proxy(port: int, url: str, timeout=8):
    proxy = urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}",
                                         "https": f"http://127.0.0.1:{port}"})
    opener = urllib.request.build_opener(proxy)
    req = urllib.request.Request(url, headers={"User-Agent": "PyProxy/1.0"})
    with opener.open(req, timeout=timeout) as r: return r.read().decode("utf-8", "replace")

class PyProxyApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PyProxy")
        self.geometry("1080x700")
        self.minsize(900, 600)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.nodes: list[Node] = []
        self.selected = None
        self.proc = None
        self.active_port = DEFAULT_MIXED_PORT
        self.auto_timer = None
        self.auto_enabled = ctk.BooleanVar(value=True)
        self.interval = ctk.StringVar(value="10")
        self.status = ctk.StringVar(value="未连接")
        self.sub_url = ctk.StringVar()
        self.core = None
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def _build(self):
        self.grid_columnconfigure(1, weight=1); self.grid_rowconfigure(0, weight=1)
        side = ctk.CTkFrame(self, width=220, corner_radius=0)
        side.grid(row=0, column=0, sticky="nsew"); side.grid_propagate(False)
        ctk.CTkLabel(side, text="PyProxy", font=ctk.CTkFont(size=27, weight="bold")).pack(pady=(28, 4))
        ctk.CTkLabel(side, text="WINDOWS PROXY CLIENT", text_color="gray").pack(pady=(0, 28))
        self.connect_btn = ctk.CTkButton(side, text="连接所选节点", height=42, command=self.toggle_connection)
        self.connect_btn.pack(fill="x", padx=18, pady=8)
        ctk.CTkButton(side, text="导入订阅 URL", command=self.import_url).pack(fill="x", padx=18, pady=7)
        ctk.CTkButton(side, text="导入节点链接", command=self.import_text).pack(fill="x", padx=18, pady=7)
        ctk.CTkButton(side, text="测速全部节点", command=self.test_all).pack(fill="x", padx=18, pady=7)
        ctk.CTkButton(side, text="删除全部节点", fg_color="#7b3030", hover_color="#963d3d",
                      command=self.clear_nodes).pack(fill="x", padx=18, pady=7)
        ctk.CTkLabel(side, text="自动测速", anchor="w").pack(fill="x", padx=20, pady=(32, 4))
        ctk.CTkSwitch(side, text="启用定时测速", variable=self.auto_enabled,
                      command=self.toggle_auto).pack(anchor="w", padx=18, pady=5)
        row = ctk.CTkFrame(side, fg_color="transparent"); row.pack(fill="x", padx=18, pady=5)
        ctk.CTkLabel(row, text="间隔（分钟）").pack(side="left")
        ctk.CTkEntry(row, width=55, textvariable=self.interval).pack(side="right")
        ctk.CTkLabel(side, text="仅设置 Windows 系统代理\n不是 VPN/TUN 隧道",
                     text_color="#d6a85d", justify="left").pack(side="bottom", pady=20, padx=14)

        main = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        main.grid(row=0, column=1, sticky="nsew", padx=22, pady=20)
        main.grid_columnconfigure(0, weight=1); main.grid_rowconfigure(2, weight=1)
        top = ctk.CTkFrame(main); top.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        ctk.CTkLabel(top, text="代理节点", font=ctk.CTkFont(size=23, weight="bold")).pack(side="left", padx=18, pady=15)
        ctk.CTkLabel(top, textvariable=self.status, text_color="#5ac58b").pack(side="right", padx=18)
        info = ctk.CTkFrame(main); info.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        self.info_label = ctk.CTkLabel(info, text="选择节点以查看详情", justify="left", anchor="w")
        self.info_label.pack(fill="x", padx=16, pady=14)
        table = ctk.CTkFrame(main); table.grid(row=2, column=0, sticky="nsew")
        table.grid_columnconfigure(0, weight=1); table.grid_rowconfigure(1, weight=1)
        headers = ctk.CTkFrame(table, fg_color="transparent"); headers.grid(row=0, column=0, sticky="ew", padx=10, pady=8)
        for text, width in [("节点名称 / 协议", 330), ("延迟", 100), ("出口 IP", 180), ("国家 / 地区", 180)]:
            ctk.CTkLabel(headers, text=text, width=width, anchor="w", text_color="gray").pack(side="left", padx=5)
        self.scroll = ctk.CTkScrollableFrame(table); self.scroll.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.rows = []

    def refresh(self):
        for w in self.scroll.winfo_children(): w.destroy()
        self.rows = []
        for i, n in enumerate(self.nodes):
            row = ctk.CTkFrame(self.scroll, fg_color=("#26384a" if i == self.selected else "transparent"))
            row.pack(fill="x", pady=3)
            row.bind("<Button-1>", lambda e, idx=i: self.select(idx))
            values = [n.label, f"{n.latency} ms" if n.latency is not None else "—",
                      n.ip or "—", n.country or "—"]
            widths = [330, 100, 180, 180]
            for val, width in zip(values, widths):
                lab = ctk.CTkLabel(row, text=val, width=width, anchor="w")
                lab.pack(side="left", padx=5, pady=11); lab.bind("<Button-1>", lambda e, idx=i: self.select(idx))
            self.rows.append(row)
        if self.selected is not None and self.selected < len(self.nodes): self.show_details(self.nodes[self.selected])

    def select(self, idx):
        self.selected = idx; self.refresh()

    def show_details(self, n):
        self.info_label.configure(text=f"{n.name}   |   {n.protocol.upper()}     ·     {n.server}:{n.port}\n出口 IP：{n.ip or '尚未检测'}     国家/地区：{n.country or '尚未检测'}     延迟：{str(n.latency)+' ms' if n.latency is not None else '尚未测速'}")

    def import_url(self):
        win = ctk.CTkInputDialog(text="粘贴订阅 URL：", title="导入订阅")
        url = win.get_input()
        if not url: return
        threading.Thread(target=self._fetch_subscription, args=(url.strip(),), daemon=True).start()

    def _fetch_subscription(self, url):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "PyProxy/1.0"})
            with urllib.request.urlopen(req, timeout=20) as r: content = r.read().decode("utf-8", "replace")
            nodes = parse_subscription(content)
            self.after(0, lambda: self._add_nodes(nodes, f"订阅导入完成：{len(nodes)} 个节点"))
        except Exception as e: self.after(0, lambda: self.status.set(f"订阅导入失败：{e}"))

    def import_text(self):
        win = ctk.CTkInputDialog(text="粘贴一个或多个代理链接（每行一个）：", title="导入节点")
        value = win.get_input()
        if not value: return
        nodes = parse_subscription(value)
        self._add_nodes(nodes, f"已导入 {len(nodes)} 个节点")

    def _add_nodes(self, nodes, message):
        known = {json.dumps(n.config, sort_keys=True) for n in self.nodes}
        added = 0
        for n in nodes:
            key = json.dumps(n.config, sort_keys=True)
            if key not in known: self.nodes.append(n); known.add(key); added += 1
        self.selected = 0 if self.nodes and self.selected is None else self.selected
        self.refresh(); self.status.set(f"{message}（新增 {added} 个）")

    def clear_nodes(self):
        if self.proc: self.stop_proxy()
        self.nodes.clear(); self.selected = None; self.refresh(); self.status.set("节点列表已清空")

    def toggle_connection(self):
        if self.proc: self.stop_proxy(); return
        if self.selected is None or not self.nodes:
            self.status.set("请先导入并选择节点"); return
        threading.Thread(target=self.start_proxy, daemon=True).start()

    def start_proxy(self):
        try:
            core = singbox_path()
            port = self.active_port
            cfg = make_config(self.nodes[self.selected], port)
            tmp = Path(tempfile.gettempdir()) / "pyproxy-singbox.json"
            tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
            p = subprocess.Popen([str(core), "run", "-c", str(tmp)], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.PIPE, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            time.sleep(1.2)
            if p.poll() is not None:
                err = p.stderr.read().decode("utf-8", "replace")[-1000:] if p.stderr else "核心启动失败"
                raise RuntimeError(err)
            self.proc = p
            self.after(0, lambda: self._connected(port))
        except Exception as e: self.after(0, lambda: self.status.set(f"连接失败：{e}"))

    def _connected(self, port):
        try:
            set_windows_proxy(True, port)
            self.status.set(f"已连接 · 127.0.0.1:{port}")
            self.connect_btn.configure(text="断开连接")
        except Exception as e:
            self.status.set(f"核心已启动，但系统代理设置失败：{e}")

    def stop_proxy(self):
        try:
            set_windows_proxy(False)
        except Exception: pass
        if self.proc:
            self.proc.terminate()
            try: self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired: self.proc.kill()
            self.proc = None
        self.status.set("已断开"); self.connect_btn.configure(text="连接所选节点")

    def test_all(self):
        if not self.nodes: self.status.set("请先导入节点"); return
        threading.Thread(target=self._test_all_worker, daemon=True).start()

    def _test_all_worker(self):
        self.after(0, lambda: self.status.set("正在逐个测速…"))
        for i, node in enumerate(self.nodes):
            try:
                port = free_port()
                cfg = make_config(node, port)
                tmp = Path(tempfile.gettempdir()) / f"pyproxy-test-{port}.json"
                tmp.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
                p = subprocess.Popen([str(singbox_path()), "run", "-c", str(tmp)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                try:
                    start = time.perf_counter()
                    deadline = time.time() + 3
                    while time.time() < deadline:
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=.25): break
                        except OSError: time.sleep(.1)
                    body = http_via_proxy(port, "https://api.ipify.org", timeout=8).strip()
                    node.latency = int((time.perf_counter() - start) * 1000)
                    node.ip = body
                    try:
                        geo_req = urllib.request.Request(GEO_API.format(ip=body), headers={"User-Agent":"PyProxy/1.0"})
                        with urllib.request.urlopen(geo_req, timeout=5) as r: geo = json.loads(r.read())
                        node.country = geo.get("country", "未知") + (f" · {geo.get('regionName')}" if geo.get("regionName") else "")
                    except Exception: node.country = "定位失败"
                    node.error = ""
                finally:
                    p.terminate()
                    try: p.wait(timeout=2)
                    except subprocess.TimeoutExpired: p.kill()
                    try: tmp.unlink(missing_ok=True)
                    except Exception: pass
            except Exception as e:
                node.latency = None; node.error = str(e)[:120]
            self.after(0, self.refresh)
        self.nodes.sort(key=lambda n: n.latency if n.latency is not None else 10**9)
        self.selected = 0 if self.nodes else None
        self.after(0, self.refresh)
        self.after(0, lambda: self.status.set("测速完成 · 已按延迟从低到高排序"))

    def toggle_auto(self):
        if self.auto_enabled.get(): self.schedule_auto()
        elif self.auto_timer:
            self.after_cancel(self.auto_timer); self.auto_timer = None

    def schedule_auto(self):
        if self.auto_timer:
            try: self.after_cancel(self.auto_timer)
            except Exception: pass
        try: minutes = max(1, min(1440, int(self.interval.get())))
        except ValueError: minutes = 10
        self.auto_timer = self.after(minutes * 60 * 1000, self._auto_tick)

    def _auto_tick(self):
        self.auto_timer = None
        if self.auto_enabled.get() and not getattr(self, "_testing", False):
            self._testing = True
            def run():
                try: self._test_all_worker()
                finally:
                    self._testing = False
                    self.after(0, self.schedule_auto)
            threading.Thread(target=run, daemon=True).start()
        else: self.schedule_auto()

    def on_close(self):
        if self.auto_timer:
            try: self.after_cancel(self.auto_timer)
            except Exception: pass
        self.stop_proxy()
        self.destroy()

def set_windows_proxy(enabled: bool, port=DEFAULT_MIXED_PORT):
    if os.name != "nt": raise OSError("此功能仅支持 Windows")
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE)
    if enabled:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{port}")
        winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.*;[::1]")
    else:
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
    winreg.CloseKey(key)
    # Notify WinINet that proxy settings changed.
    try:
        import ctypes
        INTERNET_OPTION_SETTINGS_CHANGED = 39
        INTERNET_OPTION_REFRESH = 37
        wininet = ctypes.windll.Wininet
        wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
    except Exception: pass

if __name__ == "__main__":
    if os.name != "nt":
        print("PyProxy 目前面向 Windows 10/11。")
        sys.exit(1)
    app = PyProxyApp()
    app.mainloop()
