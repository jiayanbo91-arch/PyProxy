# PyProxy — Windows Python 代理客户端

当前版本提供：
- 导入单个代理 URI：`ss://`、`vmess://`、`vless://`、`trojan://`、`socks://`、`socks5://`、`http://`、`https://`
- 从 URL 获取订阅文本，支持常见 Base64 包装的 URI 列表
- 使用 sing-box 作为代理核心
- Windows 用户级系统代理开关（WinINet）
- 通过实际代理请求测试延迟、出口 IP，并查询 IP 国家/地区
- 定时测速及按延迟排序

## 重要说明
这是可运行的首版工程，不是完整 VPN/TUN 客户端。它设置的是 Windows 用户级系统代理；不接管所有应用流量。需要全局接管流量时，后续应增加 sing-box TUN 入站、管理员权限和 DNS/路由保护。

订阅解析目前针对“Base64/明文 URI 节点列表”。尚未实现 Clash YAML、Surge、Quantumult X 等配置文件转换；不同机场的 URI 扩展参数也可能需要适配。VMess/VLESS/Reality 等字段以当前 sing-box 配置格式为准。

## 环境
- Windows 10/11 x64
- Python 3.10+
- sing-box Windows amd64 核心

## 运行
1. 安装 Python。
2. 在项目目录打开终端：
   ```powershell
   py -m pip install -r requirements.txt
   ```
3. 从 sing-box 官方 GitHub Releases 下载 Windows amd64 压缩包，将 `sing-box.exe` 放在 `main.py` 同目录。
4. 启动：
   ```powershell
   py main.py
   ```

官方核心发布页：https://github.com/SagerNet/sing-box/releases

## 打包 EXE
```powershell
py -m pip install pyinstaller
pyinstaller --noconfirm --onefile --windowed --name PyProxy --collect-all customtkinter main.py
```
打包后将 `sing-box.exe` 放在 `dist\PyProxy.exe` 同目录。也可以把核心放在 `dist\core\sing-box.exe`。

## 使用
- “导入订阅 URL”：粘贴订阅地址。
- “导入节点链接”：每行粘贴一个节点 URI。
- “测速全部节点”：逐个启动临时 sing-box 实例，通过该节点访问 IP 查询服务，测得真实代理请求耗时和出口 IP。
- 选中节点后点击“连接所选节点”，软件启动核心并启用 Windows 系统代理。
- 点击“断开连接”关闭系统代理并停止核心。

## 安全与隐私
- 订阅 URL 可能包含账号凭据，请勿分享日志或截图中的订阅地址。
- IP 地理位置由第三方 `ip-api.com` 查询；国家/地区结果可能存在误差。
- 代理流量经过你导入的代理服务商。请只导入可信节点。
- 当前版本断开时将 Windows 系统代理设为关闭；如果你原先有自定义系统代理配置，建议先记录原值。

## 自动生成 Windows EXE

本仓库包含 `.github/workflows/build-windows.yml`。由于 PyInstaller 不能在 Linux 上直接交叉编译 Windows EXE，可按 `BUILD_ON_GITHUB.md` 上传到 GitHub，并通过 Actions 在 Windows 构建机上生成便携版 ZIP（包含 PyProxy.exe 和官方 sing-box.exe）。
