# 灵犀之手 · lingxi-hand

> **设备支持说明｜仅支持 Android 安卓手机（推荐备用机），暂不支持 iOS / iPhone 作为桥接设备。当前构建最低 Android 11（API 30）。**

**主力机是 iPhone 也可以用。** 准备一台支持 Android 11 或更高版本的安卓备用机，接家里的 Wi-Fi 即可。桥接本身不需要 SIM 卡，目标应用若要登录，仍按应用自己的要求操作。可以用家里闲置的旧手机。选二手机时先核对系统版本和是否能启用无障碍服务。

灵犀之手让你在支持自定义插件的 ChatGPT 窗口里，授权助手短时使用自己的安卓手机。云端版已在日常 Chat 通过单机真机验收，覆盖小红书图文、横滑翻图、获授权的互动和跨 App 记笔记。[操作规范](skills/lingxi-hand-operator/SKILL.md)新增短视频单帧识读、长视频连续播放回读和番茄小说基础阅读。详见[验收记录](ACCEPTANCE.md)。手机与 ChatGPT 都能联网时，方案 A 无需电脑持续开机。

[下载签名 APK（构建 40）](https://github.com/Minimao666/lingxi-hand/releases/tag/v0.3.10-build40)。

## 方案 A · Render 云端通用版

### 1. 部署自己的 Render 中转

1. Fork 本仓库 `lingxi-hand` 到自己的 GitHub 账户。桥接服务端位于 `server/`。
2. 在 Render 选择 **New → Blueprint**，连接自己的 Fork 并部署根目录的 `render.yaml`。Blueprint 自动生成设备密钥和管理员密码，服务默认使用 Render 分配的 HTTPS 根地址。
3. 在 Render 的 **Environment** 页面核对下面三项。使用密码管理器生成并分别保存两把凭据。如果 Blueprint 已自动生成凭据，保存它生成的值即可。

   | 环境变量 | 填什么 |
   | --- | --- |
   | `PUBLIC_URL` | `<YOUR_RENDER_URL>`，可选覆盖值，默认使用 Render 分配的 HTTPS 根地址，末尾不加 `/mcp` |
   | `DEVICE_KEY` | `<YOUR_DEVICE_SECRET>`，至少 32 字符，稍后填到安卓端 |
   | `OWNER_PASSWORD` | `<YOUR_OWNER_PASSWORD>`，至少 20 字符，仅用于自己的 Render 授权页 |

4. 部署完成后，在浏览器打开 `<YOUR_RENDER_URL>/health`。能看到健康状态 JSON 就可以继续。如果免费实例刚从休眠恢复，等页面响应后再测手机。

每人部署自己的服务并管理自己的凭据。免费实例可能休眠，免费用量与账户资格以平台为准。需要重启后保留 OAuth 账户时，按服务端版本说明配置自己管理的 PostgreSQL。 [Render 免费服务说明](https://render.com/docs/free)

### 2. 安装安卓桥接端

1. 从 [GitHub Releases](https://github.com/Minimao666/lingxi-hand/releases/tag/v0.3.10-build40) 下载签名 APK。安装后，按 App 提示启用它的无障碍服务。
2. 打开 App 的**连接设置**。服务器根地址填 `<YOUR_RENDER_URL>`，设备密钥填 `<YOUR_DEVICE_SECRET>`。保存。
3. 首测只勾选小红书等你愿意授权的目标应用。点 App 里的**开始会话**，保持 Wi-Fi 在线。需要结束时，可在手机上停止会话。

### 3. 在 ChatGPT 挂载手机工具

1. 打开 ChatGPT 的插件设置，选择**添加自定义 MCP 服务器**。连接方式选**服务器 URL**，填 `<YOUR_RENDER_URL>/mcp`，身份验证选 **OAuth**。
2. 通过自己的 Render 授权页连接账户。确认浏览器地址属于 `<YOUR_RENDER_URL>`，按页面提示使用 `<YOUR_OWNER_PASSWORD>`。设备密钥留在手机与 Render 的环境配置中。
3. 回聊天窗口选中刚添加的手机插件。先发「只查手机状态，先别操作」，确认设备在线、心跳新鲜、会话有效。没有添加入口时，先核对账号和工作区是否支持自定义插件。 [ChatGPT 自定义 MCP 接入说明](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)

### 4. 带上操作规范，在 Chat 窗口试玩

打开本仓库的 [通用 SKILL.md](skills/lingxi-hand-operator/SKILL.md)。支持导入 Skill 的环境可导入该文件。普通 Chat 窗口可把正文复制到项目说明或当前对话，再选中已经连好的插件。

> **Chat 模式调用要求（重要）**：每次在 Chat 模式中使用手机，都必须在当前消息里显式 `@` 提及已经连接的手机插件，使用它在 ChatGPT 中显示的实际名称（例如 `@阿水的手机` 或 `@灵犀之手`），并在同一条消息中明确授权本次手机操作及任务范围。仅在文字里提到“手机”、仅连接了插件，或没有明确授权，都不代表允许调用。没有成功 `@` 到插件或授权不清楚时，助手应先停止操作并请用户补充，不得改用其他手机插件或入口代替。获得授权后，仍须先检查手机状态、会话有效期和目标应用授权，再开始操作。

首次试用可以说：

> 去玩手机吧。先查手机状态。在线后打开小红书，用文字读屏刷一下列表，再打开一篇图文看一张图。只浏览，完成后告诉我你实际看到了什么。

### 常见卡点

- 健康页还在加载：先等 Render 实例返回健康状态，再查手机。
- 健康页正常但手机离线：核对 App 的根地址、设备密钥、无障碍权限、Wi-Fi 和会话倒计时。
- 切屏后提示观察过期：先纯文字读屏，核对前台，用新观察 ID 继续。
- 短视频：先读字幕，按需取一帧。动态截图可能失败，允许暂停时可暂停后再看。
- 长视频：保持原页播放，按指定时间点核对同一视频的进度，不反复启动或连续截图。
- 番茄小说：打开指定作品、识读当前页、逐页翻阅。超时先核对是否已经翻页。
- 已导入旧版规则的用户请重新导入。此次为操作规则更新，不新增 APK 权限；可用范围以手机授权列表、客户端截图能力和宿主等待能力为准。

## 方案 B · 本机 ADB 极速直连版（Coming Soon）

计划提供本机 ADB 直连配置与验收指南。当前公开教程覆盖方案 A。
