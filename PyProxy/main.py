from __future__ import annotations
import base64, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import customtkinter as ctk

APP_NAME = "PyProxy"
APP_VERSION = "0.3.0"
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
    pool_id: str = "manual"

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
    if scheme in ("socks", "socks5", "http"): return parse_socks_http(line)
    raise ValueError(f"暂不支持的协议：{scheme}")

def parse_subscription(content: str) -> list[Node]:
    content = content.strip().lstrip("\ufeff")
    if not content: return []
    if not re.search(r"(?m)^(ss|vmess|vless|trojan|socks5?|http)://", content):
        try: content = decode_b64(content)
        except Exception: pass
    nodes, seen = [], set()
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"): continue
        # tolerate whitespace-separated copied links, but not YAML syntax
        for token in re.findall(r'(?:ss|vmess|vless|trojan|socks5?|http)://\S+', line):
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
        self.geometry("1120x760")
        self.minsize(960, 650)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.nodes: list[Node] = []
        self.pools: dict[str, dict] = {}
        self.selected = None
        self.selected_pool = None
        self.active_pool_id = None
        self.current_page = "home"
        self.proc = None
        self.active_port = DEFAULT_MIXED_PORT
        self.auto_timer = None
        self.auto_enabled = ctk.BooleanVar(value=True)
        self.interval = ctk.StringVar(value="10")
        self.status = ctk.StringVar(value="未连接")
        self._testing = False
        self._build()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def _build(self):
        self.grid_columnconfigure(1, weight=1); self.grid_rowconfigure(0, weight=1)
        self.sidebar = ctk.CTkFrame(self, width=220, corner_radius=0, fg_color="#151b26")
        self.sidebar.grid(row=0, column=0, sticky="nsew"); self.sidebar.grid_propagate(False)
        ctk.CTkLabel(self.sidebar, text="PyProxy", font=ctk.CTkFont(size=29, weight="bold"),
                     text_color="#e8f0ff").pack(pady=(28, 2))
        ctk.CTkLabel(self.sidebar, text="WINDOWS PROXY CLIENT", font=ctk.CTkFont(size=10),
                     text_color="#8492a8").pack(pady=(0, 28))
        self.nav_buttons = {}
        for key, label in (("home", "⌂  首页"), ("proxy", "◈  代理"), ("subs", "⇩  订阅")):
            b = ctk.CTkButton(self.sidebar, text=label, anchor="w", height=43,
                              corner_radius=9, fg_color="transparent", hover_color="#26354a",
                              text_color="#cbd5e1", command=lambda k=key: self.show_page(k))
            b.pack(fill="x", padx=13, pady=4); self.nav_buttons[key] = b
        self.connect_btn = ctk.CTkButton(self.sidebar, text="连接所选节点", height=42,
                                         command=self.toggle_connection)
        self.connect_btn.pack(side="bottom", fill="x", padx=14, pady=(8, 18))
        ctk.CTkLabel(self.sidebar, text="系统代理模式 · 非 VPN/TUN", text_color="#d6a85d",
                     font=ctk.CTkFont(size=10)).pack(side="bottom", pady=(0, 4))

        self.main = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        self.main.grid(row=0, column=1, sticky="nsew", padx=22, pady=20)
        self.main.grid_columnconfigure(0, weight=1); self.main.grid_rowconfigure(1, weight=1)
        self.page_title = ctk.CTkLabel(self.main, text="首页", anchor="w",
                                       font=ctk.CTkFont(size=25, weight="bold"))
        self.page_title.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        self.pages = {}
        for key in ("home", "proxy", "subs"):
            frame = ctk.CTkFrame(self.main, fg_color="transparent")
            frame.grid(row=1, column=0, sticky="nsew")
            frame.grid_columnconfigure(0, weight=1); frame.grid_rowconfigure(0, weight=1)
            self.pages[key] = frame

        # Home dashboard
        home = self.pages["home"]
        hero = ctk.CTkFrame(home, corner_radius=14)
        hero.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        ctk.CTkLabel(hero, text="代理运行状态", text_color="#9aa9bd").pack(anchor="w", padx=18, pady=(15, 3))
        self.home_status = ctk.CTkLabel(hero, text="未连接", font=ctk.CTkFont(size=25, weight="bold"))
        self.home_status.pack(anchor="w", padx=18, pady=(0, 15))
        cards = ctk.CTkFrame(home, fg_color="transparent")
        cards.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        for col in range(2): cards.grid_columnconfigure(col, weight=1)
        self.home_ip = self._info_card(cards, "公网出口 IP", "尚未检测", 0, 0)
        self.home_country = self._info_card(cards, "IP 所属地区", "尚未检测", 0, 1)
        self.home_node = self._info_card(cards, "当前节点", "尚未选择", 1, 0)
        self.home_protocol = self._info_card(cards, "连接协议", "—", 1, 1)
        bottom = ctk.CTkFrame(home, corner_radius=12)
        bottom.grid(row=2, column=0, sticky="ew")
        ctk.CTkLabel(bottom, text="软件信息", font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", padx=16, pady=(13, 5))
        ctk.CTkLabel(bottom, text=f"PyProxy 版本  v{APP_VERSION}    ·    Windows 桌面代理客户端",
                     text_color="#9aa9bd").pack(anchor="w", padx=16, pady=(0, 13))

        # Proxy page
        proxy = self.pages["proxy"]
        toolbar = ctk.CTkFrame(proxy, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 9))
        self.pool_filter = ctk.CTkOptionMenu(toolbar, values=["全部节点池"], command=self.filter_pool)
        self.pool_filter.pack(side="left")
        ctk.CTkButton(toolbar, text="测速全部节点", command=self.test_all).pack(side="right", padx=(8, 0))
        ctk.CTkButton(toolbar, text="手动导入节点", command=self.import_text, fg_color="#34445b").pack(side="right")
        self.progress_box = ctk.CTkFrame(proxy, corner_radius=10)
        self.progress_box.grid(row=1, column=0, sticky="ew", pady=(0, 9))
        self.progress_label = ctk.CTkLabel(self.progress_box, text="就绪", anchor="w")
        self.progress_label.pack(fill="x", padx=12, pady=(7, 2))
        self.progress = ctk.CTkProgressBar(self.progress_box, mode="determinate")
        self.progress.pack(fill="x", padx=12, pady=(2, 8)); self.progress.set(0)
        self.info_label = ctk.CTkLabel(proxy, text="选择节点以查看详情", justify="left", anchor="w")
        self.info_label.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.pool_scroll = ctk.CTkScrollableFrame(proxy)
        self.pool_scroll.grid(row=3, column=0, sticky="nsew")
        proxy.grid_rowconfigure(3, weight=1)
        self.row_widgets = {}

        # Subscription page
        subs = self.pages["subs"]
        subtop = ctk.CTkFrame(subs, corner_radius=12)
        subtop.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        ctk.CTkLabel(subtop, text="管理订阅来源", font=ctk.CTkFont(size=17, weight="bold")).pack(anchor="w", padx=16, pady=(13, 4))
        ctk.CTkLabel(subtop, text="每条订阅独立保存节点，可选择当前使用的订阅组。",
                     text_color="#9aa9bd").pack(anchor="w", padx=16, pady=(0, 10))
        subactions = ctk.CTkFrame(subtop, fg_color="transparent")
        subactions.pack(fill="x", padx=12, pady=(0, 12))
        ctk.CTkButton(subactions, text="＋ 添加订阅链接", command=self.import_url).pack(side="left")
        ctk.CTkButton(subactions, text="更新选中订阅", command=self.update_selected_subscription,
                      fg_color="#34445b").pack(side="left", padx=8)
        self.sub_scroll = ctk.CTkScrollableFrame(subs)
        self.sub_scroll.grid(row=1, column=0, sticky="nsew")
        subs.grid_rowconfigure(1, weight=1)
        self.show_page("home")
        self._update_home()

    def _info_card(self, parent, title, value, row, col):
        box = ctk.CTkFrame(parent, corner_radius=12)
        box.grid(row=row, column=col, sticky="ew", padx=(0 if col == 0 else 6, 6 if col == 0 else 0), pady=5)
        ctk.CTkLabel(box, text=title, text_color="#9aa9bd").pack(anchor="w", padx=14, pady=(12, 3))
        label = ctk.CTkLabel(box, text=value, font=ctk.CTkFont(size=18, weight="bold"))
        label.pack(anchor="w", padx=14, pady=(0, 12))
        return label

    def show_page(self, key):
        self.current_page = key
        titles = {"home": "首页", "proxy": "代理节点", "subs": "订阅管理"}
        self.page_title.configure(text=titles[key])
        for name, frame in self.pages.items():
            if name == key: frame.tkraise()
        for name, button in self.nav_buttons.items():
            button.configure(fg_color="#263b56" if name == key else "transparent",
                             text_color="#ffffff" if name == key else "#cbd5e1")
        if key == "proxy": self._render_pools()
        if key == "subs": self._render_subscriptions()

    def _update_home(self):
        connected = self.proc is not None
        self.home_status.configure(text="已连接" if connected else "未连接",
                                    text_color="#55c58a" if connected else "#cbd5e1")
        node = self.nodes[self.selected] if self.selected is not None and self.selected < len(self.nodes) else None
        self.home_ip.configure(text=(node.ip if node and node.ip else "尚未检测"))
        self.home_country.configure(text=(node.country if node and node.country else "尚未检测"))
        self.home_node.configure(text=(node.name if node else "尚未选择"))
        self.home_protocol.configure(text=(node.protocol.upper() if node else "—"))

    def filter_pool(self, value):
        self.active_pool_id = None if value == "全部节点池" else next(
            (pid for pid, pool in self.pools.items() if pool["name"] == value), None
        )
        if self.active_pool_id:
            indexes = [i for i, n in enumerate(self.nodes) if n.pool_id == self.active_pool_id]
            self.selected = indexes[0] if indexes else None
        self._render_pools()
        self._update_home()

    def _render_subscriptions(self):
        for w in self.sub_scroll.winfo_children(): w.destroy()
        if not self.pools:
            ctk.CTkLabel(self.sub_scroll, text="还没有订阅。点击「添加订阅链接」开始导入。", text_color="gray").pack(pady=28)
            return
        for pid, pool in self.pools.items():
            card = ctk.CTkFrame(self.sub_scroll, corner_radius=11)
            card.pack(fill="x", pady=6, padx=3)
            count = sum(1 for n in self.nodes if n.pool_id == pid)
            ctk.CTkLabel(card, text=pool["name"], font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w", padx=14, pady=(12, 2))
            ctk.CTkLabel(card, text=f"{count} 个节点    ·    {'下载中…' if pool.get('loading') else ('订阅链接' if pool.get('url') else '手动导入')}" ,
                         text_color="#9aa9bd").pack(anchor="w", padx=14, pady=(0, 8))
            actions = ctk.CTkFrame(card, fg_color="transparent"); actions.pack(fill="x", padx=10, pady=(0, 10))
            ctk.CTkButton(actions, text="使用此订阅", width=105, command=lambda p=pid: self.activate_pool(p)).pack(side="left")
            ctk.CTkButton(actions, text="删除", width=70, fg_color="#743b43", hover_color="#914650",
                          command=lambda p=pid: self.delete_pool(p)).pack(side="right")
            if self.active_pool_id == pid:
                ctk.CTkLabel(actions, text="当前使用", text_color="#55c58a").pack(side="left", padx=12)

    def activate_pool(self, pool_id):
        self.active_pool_id = pool_id
        indexes = [i for i, n in enumerate(self.nodes) if n.pool_id == pool_id]
        self.selected = indexes[0] if indexes else None
        self._render_subscriptions(); self._refresh_pool_filter(); self._update_home()
        self.status.set(f"已选择订阅：{self.pools[pool_id]['name']}")

    def delete_pool(self, pool_id):
        if self.proc and self.selected is not None and self.nodes[self.selected].pool_id == pool_id: self.stop_proxy()
        self.nodes = [n for n in self.nodes if n.pool_id != pool_id]
        self.pools.pop(pool_id, None)
        if self.active_pool_id == pool_id: self.active_pool_id = None
        self.selected = 0 if self.nodes else None
        self._render_subscriptions(); self._refresh_pool_filter(); self._update_home()
        self.status.set("已删除该节点池")

    def update_selected_subscription(self):
        pid = self.active_pool_id
        pool = self.pools.get(pid) if pid else None
        if not pool or not pool.get("url"):
            self.status.set("请先选择一个带订阅链接的订阅组")
            return
        pool["loading"] = True
        self._set_progress(f"正在更新订阅：{pool['name']}", 0, indeterminate=True)
        threading.Thread(target=self._fetch_subscription, args=(pool["url"], pid), daemon=True).start()

    def _refresh_pool_filter(self):
        names = ["全部节点池"] + [p["name"] for p in self.pools.values()]
        self.pool_filter.configure(values=names)
        if self.active_pool_id:
            pool = self.pools.get(self.active_pool_id)
            if pool: self.pool_filter.set(pool["name"]); return
        self.pool_filter.set("全部节点池")

    def _set_progress(self, text, value=None, indeterminate=False):
        self.progress_label.configure(text=text)
        if indeterminate:
            self.progress.configure(mode="indeterminate")
            self.progress.start()
        else:
            self.progress.stop()
            self.progress.configure(mode="determinate")
            self.progress.set(max(0, min(1, value if value is not None else 0)))

    def _render_pools(self):
        # Rebuild only after imports, deletes, or completed sorting. Never during each probe.
        for w in self.pool_scroll.winfo_children():
            w.destroy()
        self.row_widgets.clear()
        if not self.pools:
            ctk.CTkLabel(self.pool_scroll, text="还没有节点。请导入订阅 URL 或节点链接。",
                         text_color="gray").pack(pady=30)
            return
        self._refresh_pool_filter()
        for pool_id, pool in self.pools.items():
            if self.active_pool_id and pool_id != self.active_pool_id: continue
            group = ctk.CTkFrame(self.pool_scroll)
            group.pack(fill="x", pady=6)
            head = ctk.CTkFrame(group, fg_color=("gray82", "gray22"))
            head.pack(fill="x", padx=5, pady=(5, 2))
            title = f"▾  {pool['name']}   ·   {sum(1 for n in self.nodes if n.pool_id == pool_id)} 个节点"
            ctk.CTkLabel(head, text=title, anchor="w",
                         font=ctk.CTkFont(weight="bold")).pack(side="left", padx=10, pady=8)
            if pool.get("url"):
                ctk.CTkLabel(head, text="订阅", text_color="#70a9e8").pack(side="right", padx=10)
            for idx, node in enumerate(self.nodes):
                if node.pool_id != pool_id:
                    continue
                row = ctk.CTkFrame(group, fg_color=("#26384a" if idx == self.selected else "transparent"))
                row.pack(fill="x", padx=8, pady=2)
                row.bind("<Button-1>", lambda e, i=idx: self.select(i))
                vals = [
                    (node.name, 245),
                    (node.protocol.upper(), 100),
                    (f"{node.latency} ms" if node.latency is not None else "—", 90),
                    (node.ip or "—", 155),
                    (node.country or "—", 180),
                ]
                labels = []
                for value, width in vals:
                    lab = ctk.CTkLabel(row, text=value, width=width, anchor="w")
                    lab.pack(side="left", padx=5, pady=8)
                    lab.bind("<Button-1>", lambda e, i=idx: self.select(i))
                    labels.append(lab)
                self.row_widgets[idx] = (row, labels)
        if self.selected is not None and self.selected < len(self.nodes):
            self.show_details(self.nodes[self.selected])

    def _update_node_row(self, idx):
        widgets = self.row_widgets.get(idx)
        if not widgets or idx >= len(self.nodes):
            return
        node = self.nodes[idx]
        labels = widgets[1]
        values = [node.name, node.protocol.upper(), f"{node.latency} ms" if node.latency is not None else "—",
                  node.ip or "—", node.country or ("测速失败" if node.error else "—")]
        for label, value in zip(labels, values):
            label.configure(text=value)
        if self.selected == idx:
            self.show_details(node)

    def select(self, idx):
        old = self.selected
        self.selected = idx
        if old in self.row_widgets:
            self.row_widgets[old][0].configure(fg_color="transparent")
        if idx in self.row_widgets:
            self.row_widgets[idx][0].configure(fg_color="#26384a")
        self.show_details(self.nodes[idx]); self._update_home()

    def show_details(self, n):
        self.info_label.configure(text=f"{n.name}   |   {n.protocol.upper()}     ·     {n.server}:{n.port}\n"
                                  f"出口 IP：{n.ip or '尚未检测'}     国家/地区：{n.country or '尚未检测'}     "
                                  f"延迟：{str(n.latency)+' ms' if n.latency is not None else '尚未测速'}")

    def import_url(self):
        win = ctk.CTkInputDialog(text="粘贴订阅 URL：", title="导入订阅")
        url = win.get_input()
        if not url:
            return
        self.add_subscription_url(url.strip())

    def add_subscription_url(self, url):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            self.status.set("订阅地址应为 http:// 或 https:// 开头的完整网址")
            return
        pool_id = f"sub-{int(time.time() * 1000)}"
        name = parsed.hostname or "订阅"
        self.pools[pool_id] = {"name": name, "url": url, "loading": True}
        self.active_pool_id = pool_id
        self._render_pools(); self._render_subscriptions(); self._refresh_pool_filter()
        self._set_progress(f"正在下载订阅：{name}", 0, indeterminate=True)
        self.status.set("正在下载订阅…")
        threading.Thread(target=self._fetch_subscription, args=(url, pool_id), daemon=True).start()

    def _fetch_subscription(self, url, pool_id):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "PyProxy/1.0"})
            with urllib.request.urlopen(req, timeout=30) as response:
                total = int(response.headers.get("Content-Length") or 0)
                chunks, received = [], 0
                while True:
                    chunk = response.read(64 * 1024)
                    if not chunk:
                        break
                    chunks.append(chunk); received += len(chunk)
                    if total:
                        ratio = received / total
                        self.after(0, lambda r=ratio, got=received, t=total:
                                   self._set_progress(f"下载订阅… {got/1024:.0f} KB / {t/1024:.0f} KB", r))
                    else:
                        self.after(0, lambda got=received:
                                   self._set_progress(f"下载订阅… 已接收 {got/1024:.0f} KB", None, True))
            content = b"".join(chunks).decode("utf-8", "replace")
            self.after(0, lambda: self._set_progress("正在解析订阅节点…", 0.92))
            nodes = parse_subscription(content)
            self.after(0, lambda: self._finish_subscription(pool_id, nodes))
        except Exception as exc:
            self.after(0, lambda e=str(exc): self._subscription_failed(pool_id, e))

    def _finish_subscription(self, pool_id, nodes):
        pool = self.pools.get(pool_id)
        if pool is None:
            return
        pool["loading"] = False
        # Keep subscriptions isolated: identical nodes may legitimately appear in different pools.
        known = {json.dumps(n.config, sort_keys=True) for n in self.nodes if n.pool_id == pool_id}
        added = 0
        for node in nodes:
            key = json.dumps(node.config, sort_keys=True)
            if key in known:
                continue
            node.pool_id = pool_id
            self.nodes.append(node); known.add(key); added += 1
        pool["count"] = added
        pool_indexes = [i for i, n in enumerate(self.nodes) if n.pool_id == pool_id]
        if pool_indexes:
            self.selected = pool_indexes[0]
            self.active_pool_id = pool_id
        elif self.selected is None:
            self.selected = 0 if self.nodes else None
        self._render_pools(); self._render_subscriptions(); self._refresh_pool_filter(); self._update_home()
        self._set_progress(f"订阅导入完成：解析 {len(nodes)} 个，新增 {added} 个节点", 1)
        self.status.set(f"订阅导入完成：{added} 个新节点")

    def _subscription_failed(self, pool_id, error):
        self.pools.pop(pool_id, None)
        self._render_pools()
        self._set_progress("订阅下载失败", 0)
        self.status.set(f"订阅导入失败：{error}")

    def import_text(self):
        win = ctk.CTkInputDialog(text="粘贴代理节点链接（ss://、vmess://、vless://、trojan:// 等；每行一个）：", title="导入节点")
        value = win.get_input()
        if not value:
            return
        value = value.strip()
        # A lone HTTPS URL is almost always a subscription download address.
        # Route it to subscription fetching instead of parsing its website host as a proxy node.
        lines = [line.strip() for line in value.splitlines() if line.strip()]
        if len(lines) == 1 and lines[0].lower().startswith("https://"):
            self.add_subscription_url(lines[0])
            return
        nodes = parse_subscription(value)
        if not nodes:
            self.status.set("没有识别到代理节点。订阅网址请到「订阅」页添加；节点链接需以 ss://、vmess://、vless:// 或 trojan:// 等开头。")
            return
        pool_id = f"manual-{int(time.time() * 1000)}"
        self.pools[pool_id] = {"name": f"手动导入 {time.strftime('%H:%M:%S')}", "url": ""}
        for node in nodes:
            node.pool_id = pool_id
        self.nodes.extend(nodes)
        pool_indexes = [i for i, n in enumerate(self.nodes) if n.pool_id == pool_id]
        self.selected = pool_indexes[0] if pool_indexes else None
        self.active_pool_id = pool_id
        self._render_pools(); self._render_subscriptions(); self._refresh_pool_filter(); self._update_home()
        self.status.set(f"手动导入完成：{len(nodes)} 个节点")

    def delete_current_pool(self):
        if not self.pools:
            self.status.set("没有可删除的节点池")
            return
        pool_id = self.nodes[self.selected].pool_id if self.selected is not None and self.nodes else next(iter(self.pools))
        if self.proc and self.selected is not None and self.nodes[self.selected].pool_id == pool_id:
            self.stop_proxy()
        self.nodes = [n for n in self.nodes if n.pool_id != pool_id]
        self.pools.pop(pool_id, None)
        self.selected = 0 if self.nodes else None
        self._render_pools()
        self.status.set("已删除当前节点池")

    def toggle_connection(self):
        if self.proc:
            self.stop_proxy(); return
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
        except Exception as e:
            self.after(0, lambda: self.status.set(f"连接失败：{e}"))

    def _connected(self, port):
        try:
            set_windows_proxy(True, port)
            self.status.set(f"已连接 · 127.0.0.1:{port}")
            self.connect_btn.configure(text="断开连接")
            self._update_home()
        except Exception as e:
            self.status.set(f"核心已启动，但系统代理设置失败：{e}")

    def stop_proxy(self):
        try:
            set_windows_proxy(False)
        except Exception:
            pass
        if self.proc:
            self.proc.terminate()
            try: self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired: self.proc.kill()
            self.proc = None
        self.status.set("已断开")
        self.connect_btn.configure(text="连接所选节点")
        self._update_home()

    def test_all(self):
        if not self.nodes:
            self.status.set("请先导入节点")
            return
        if self._testing:
            self.status.set("测速正在进行，请稍候")
            return
        self._testing = True
        threading.Thread(target=self._test_all_worker, daemon=True).start()

    def _test_all_worker(self):
        total = len(self.nodes)
        self.after(0, lambda: self._set_progress(f"准备测速：共 {total} 个节点", 0))
        for i, node in enumerate(list(self.nodes)):
            self.after(0, lambda cur=i+1, nm=node.name:
                       self._set_progress(f"正在测速 {cur}/{total}：{nm}", (cur-1)/total))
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
                            with socket.create_connection(("127.0.0.1", port), timeout=.25):
                                break
                        except OSError:
                            time.sleep(.1)
                    body = http_via_proxy(port, "https://api.ipify.org", timeout=8).strip()
                    node.latency = int((time.perf_counter() - start) * 1000)
                    node.ip = body
                    try:
                        geo_req = urllib.request.Request(GEO_API.format(ip=body), headers={"User-Agent":"PyProxy/1.0"})
                        with urllib.request.urlopen(geo_req, timeout=5) as r:
                            geo = json.loads(r.read())
                        node.country = geo.get("country", "未知") + (f" · {geo.get('regionName')}" if geo.get("regionName") else "")
                    except Exception:
                        node.country = "定位失败"
                    node.error = ""
                finally:
                    p.terminate()
                    try: p.wait(timeout=2)
                    except subprocess.TimeoutExpired: p.kill()
                    try: tmp.unlink(missing_ok=True)
                    except Exception: pass
            except Exception as exc:
                node.latency = None
                node.error = str(exc)[:120]
            # Update only the changed labels in place: no list destruction/recreation/flicker.
            idx = next((j for j, item in enumerate(self.nodes) if item is node), None)
            if idx is not None:
                self.after(0, lambda j=idx: self._update_node_row(j))
            self.after(0, lambda done=i+1: self._set_progress(
                f"测速进度：{done}/{total}，已完成 {int(done/total*100)}%", done/total))
        self.nodes.sort(key=lambda n: n.latency if n.latency is not None else 10**9)
        self.selected = 0 if self.nodes else None
        self._testing = False
        self.after(0, self._render_pools)
        self.after(0, lambda: self._set_progress("测速完成", 1))
        self.after(0, lambda: self.status.set("测速完成 · 各节点池内按延迟排序"))

    def toggle_auto(self):
        if self.auto_enabled.get():
            self.schedule_auto()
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
        if self.auto_enabled.get() and not self._testing:
            self._testing = True
            def run():
                try: self._test_all_worker()
                finally:
                    self._testing = False
                    self.after(0, self.schedule_auto)
            threading.Thread(target=run, daemon=True).start()
        else:
            self.schedule_auto()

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
