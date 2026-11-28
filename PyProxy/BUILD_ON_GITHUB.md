# 如何生成真正的 Windows EXE

本项目当前运行环境是 Linux，PyInstaller 不能从 Linux 直接交叉编译 Windows EXE。因此项目附带了 GitHub Actions Windows 构建流程，使用微软托管的 Windows 构建机生成程序，并自动下载官方 sing-box Windows x64 核心。

1. 登录 GitHub，新建一个空仓库。
2. 将本项目文件（包括隐藏的 `.github` 文件夹）上传到仓库。
3. 打开仓库的 **Actions** 页面，启用 Actions。
4. 选择 **Build PyProxy for Windows** 工作流，点击 **Run workflow**。
5. 构建完成后打开本次运行记录，在 **Artifacts** 区域下载 `PyProxy-Windows-x64`。
6. 解压后双击 `PyProxy.exe`。`sing-box.exe` 必须与它放在同一目录。

工作流产物是 Windows x64 便携目录压缩包，包含 `PyProxy.exe`、`sing-box.exe` 和使用说明。首次连接时，Windows 防火墙可能询问网络访问权限。

注意：这是系统代理客户端，不是 TUN 全局 VPN。当前订阅解析主要支持 Base64/明文 URI 节点列表，尚未转换 Clash YAML 配置。
