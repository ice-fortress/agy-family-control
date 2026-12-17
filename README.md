> **办公室 HTTP 测试分支**　同事请按[独立安装、启动与绑定说明](./office-http/README.md)操作。仅供隔离测试，HTTP 明文传输有泄露风险。

<div align="center">
  <img src="./assets/logo.svg" alt="agy-family-control Emblem" width="76" height="76" />
  <h1>agy-family-control</h1>
  <p><strong>Antigravity 家庭配额管理插件与自托管看板</strong></p>
  <p><em>分开查看动态弹性份额与家庭余量，支持跨平台凭据库一键切号，跟踪 5 小时和每周用量并按需提额。</em></p>

  <p>
    <a href="./README.en.md"><img src="https://img.shields.io/badge/Docs-English%20README-2563EB?style=flat-square" alt="English README" /></a>
    <a href="https://github.com/Cunningham520/agy-family-control/releases/latest"><img src="https://img.shields.io/github/v/release/Cunningham520/agy-family-control?style=flat-square&amp;label=Release&amp;color=10B981" alt="最新正式版" /></a>
    <a href="#4-快速安装windows--macos--linux与自托管部署"><img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-0078D4?style=flat-square" alt="Platform Windows macOS Linux" /></a>
    <a href="#2-功能全景与实拍截图"><img src="https://img.shields.io/badge/Antigravity-Native%20Plugin%20%2B%20MCP%20App%20%2B%20CLI-0EA5E9?style=flat-square" alt="Antigravity Plugin" /></a>
    <a href="./PRIVACY.md"><img src="https://img.shields.io/badge/Privacy-Zero--Knowledge%20E2EE-6366F1?style=flat-square" alt="Zero-Knowledge E2EE" /></a>
    <a href="#44-云端与本地自托管部署cloudflare-workers--workersdev--docker--node-22"><img src="https://img.shields.io/badge/Self--Host-Cloudflare%20%7C%20Docker%20%7C%20Node%2022-F38020?style=flat-square" alt="Cloudflare or Docker Self-Hosting" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569?style=flat-square" alt="License MIT" /></a>
  </p>

  <p><strong>简体中文（默认）</strong> · <a href="./README.en.md">English</a> · <a href="./docs/04-操作手册-功能介绍与已知限制.md">操作手册与已知限制</a> · <a href="https://github.com/Cunningham520/agy-family-control/releases/latest">下载最新正式版</a> · <a href="./CHANGELOG.md">更新日志</a> · <a href="./PRIVACY.md">隐私白皮书</a> · <a href="./SECURITY.md">安全策略</a></p>
</div>

**[v0.8.1 正式版](https://github.com/Cunningham520/agy-family-control/releases/tag/v0.8.1)**
- **跨平台原生凭据库一键切号与添加账号（`Windows` CredMan / `macOS` Keychain / `Linux` Secret Service）**　支持一键安全切号与「+ 添加账号」自动备份、确定性账号归属及 `refreshHash` 防串号校验，并与同机 `agy-powertools` 单向本地脱敏互通（磁盘零明文邮箱、零令牌落盘）。
- **本地圆形头像、`Ultra 20x / 5x` 细分等级与全账号实况额度**　直接渲染本机 `GetUserStatus` 的 `data:image/*` Base64 头像（支持一键防窥模糊），精确区分 `Ultra 20x` 与 `Ultra 5x` 订阅徽章，在个人直通模式（`personal_bypass`）下本机融合实时额度（维持 0 字节外发），并将已过重置时刻的保存账号自动晋升显示为 `≈100%` 满额进度条。
- **看板全动态三段式弹性配额与智能满池校准（支持 `Ultra 20x`）**　所有阈值均支持管理员在网页控制台按成员或全员批量动态配置，并通过 WebSocket `POLICY_UPDATED`（无 WebSocket 的自托管 Node/Docker 端在前台活跃工作台约 60 秒内同步）实时同步至插件面板与输入框浮窗（绝不写死固定比例）。初始默认：**`25%` 保底份额** → 整池余量 `>= 60%` 放宽至 **`35%` 常规弹性上限** → 重置尾盘（5 小时末 `45 分钟` / 周末 `24 小时`）且整池余量 `> 50%` 放宽至 **`40%` 尾盘防浪费上限**，池紧自动退回 `25%` 保底。满池校准上限升至 **`$5,000`**（周池 `0.5%` / 5 小时池 `1.5%` 单段掉额即可采样，未校准默认 `$800` 周 / `$200` 5 小时，支持网页管理员手动锁定或重置美元基准），并启用**未归因差额隔离**，绝不把未监控/离线成员的掉额误摊给诚实上报的插件用户。

**自托管用户**　升级服务端前请同时一致备份主库与 `do-state` 家庭账本。v0.8.1 新增的非破坏性 `0007` 迁移会自动将未手动改过的旧版默认策略行平滑升级为 `25% / 35%（>=60%）/ 40%（尾盘 >50%）`，并实时按最新满池基准动态重估当前窗口进度。[v0.8.1 弹性配额与满池校准排查](./docs/07-问题记录与排查.md#v081-弹性配额满池校准与未归因隔离) · [v0.8.0 同版热更新](./docs/07-问题记录与排查.md#v080-同版本更新)

**已安装插件？** 打开「家庭配额控制」→「检查更新」→「一键更新」。插件会在对话空闲后安装，保留绑定、设置与系统凭据库中的多账号备份。

**[问题记录与排查](./docs/07-问题记录与排查.md)**　[v0.8.1 弹性配额、满池校准与差额隔离](./docs/07-问题记录与排查.md#v081-弹性配额满池校准与未归因隔离) · [v0.7.9 修复和待验收项](./docs/07-问题记录与排查.md#v079-修复与验证) · [停用、补记与对话浮窗排查](./docs/07-问题记录与排查.md#停用与重装问题清单)　[家庭组现行设计核查](./docs/07-问题记录与排查.md#现行设计专项)　[性能与流量验收](./docs/07-问题记录与排查.md#修复前后验收)　[文档导航](./docs/README.md)

**使用教程**　[中文成员指南 PDF](./docs/guides/member-zh-CN.pdf) · [English member guide PDF](./docs/guides/member-en.pdf)

第 2 页图解 Antigravity「插件 → 已安装」和启用状态，第 3 页开始绑定设备。网页和插件顶部都有「使用教程」。管理员用主号登录看板后，可下载中英文完整版。

### Antigravity 插件配置

[下载插件](https://github.com/Cunningham520/agy-family-control/releases/latest) 并按成员指南第 1 页安装。打开 **插件 → 已安装**，找到 **家庭配额与护栏控制（Family Control）**，点右侧三个点。看到「禁用」说明已启用，只有看到「启用」时才需要点击。

![Antigravity 已安装插件与启用状态示意图，离线演示](./docs/guides/antigravity-zh-CN.png)

<details>
<summary>展开查看教程入口和设备绑定配图</summary>

点击左侧「家庭配额控制」。顶部「使用教程」会跟随插件语言。

![插件顶部使用教程按钮](./docs/guides/guide-button-zh-CN.png)

在「绑定与安全」粘贴管理员发来的**设备邀请**，输入另行收到的**家庭共享口令**，点击「绑定设备」。每台设备使用独立邀请。需要排查连接时，再展开「设备名称和连接测试」。下图为旧版示例。

![一键加入字符串、家庭共享口令和绑定设备按钮](./docs/guides/enrollment-zh-CN.png)

</details>

**更新提醒**　从 v0.7.5 起，家庭同步服务可以在同步时提示有新版。插件向 GitHub 核实正式版本后，在已打开的面板显示提醒。默认安装也会每 6 小时检查一次。若宿主不支持热重载，可在安装完成后重新启用插件。

**切换账号**　Windows、macOS 和 Linux 桌面端均支持系统凭据库一键切号与「+ 添加账号」自动备份（磁盘零明文邮箱）。新账号可在「绑定与安全」使用对应家庭的设备邀请绑定，切回已绑定账号时自动恢复原家庭，切换到个人账号后立即进入本地直通模式（本机实时融合额度与头像，0 字节向家庭服务外发）。「家庭成员」中仍获授权的其他家庭用量仅供只读查看，只有当前账号参与上报和配额限制。

家庭策略仅对已绑定的家庭账号生效。切换到个人账号后，插件停止向家庭服务上报用量。可用 `/fc` 在本地查额，无需调用模型。插件单独跟踪付费 AI Credits，不包含 Flow 积分，也不会自动切换模型。

---

## 1. 为什么需要 `agy-family-control`？

Google One AI Pro / Ultra 家庭组在 Antigravity 中共享**同一套 5 小时短窗池 + 7 天周限额池**，日常多人合用常遇到五大痛点：

1. **黑盒合池，一人跑爆全组停摆**：看不到单人占比与实时余量，家人随时可能撞上 5 小时见底或数日周锁。
2. **`/swarm` 与长程 `/goal` 撞车烧额**：多人同时跑多代理或长任务，容易短时间内抽干共享池并频繁限流。
3. **付费积分误扣风险**：基础池见底后，若开启超额扣费，长循环可能在不知情下误扣付费积分。
4. **公私边界与隐私顾虑**：不希望个人号记录、邮箱、代码或对话内容泄露给服务器或他人。
5. **12 个月冷却期与续费分摊**：移除成员容易忽略 Google Play 12 个月换组冷却期，月费/年费分摊也缺乏顺手的记录工具。

---

## 2. 功能全景与实拍截图

> 以下全部为 **`v0.7.1` 云海星衡（Cloud & Tide）真实界面中文实拍**（使用脱敏演示数据，`agy.example.com` 占位域名）；全端支持 `中文 / English` 一键切换与暗色星空 / 亮色宣纸双主题，安静无打扰。查看全套英文文档与截图请切换 **[English README](./README.en.md)**。

### 2.1 配额星盘总览与综合对比图（暗色星空 / 亮色宣纸）

- **四窗口同屏直比**：把 Gemini 与 Claude / GPT 的 **5 小时**、**本周** 四个窗口整合到同一张对比标尺，直观显示已用比例、已过时间匀速参照、未归因斜纹差额、6 档状态与预计耗尽时间。
- **动态星盘与趋势联动**：右侧配额星盘随选中窗口实时联动；下方同屏汇总关键指标、近 7 天 / 30 天用量趋势与各成员保底 / 弹性上限占比。

| 网页管理后台 · 暗色星空主题 | 网页管理后台 · 亮色宣纸主题 |
| :---: | :---: |
| ![网页端总览暗色星空主题](./assets/preview-web-dark.png) | ![网页端总览亮色宣纸主题](./assets/preview-web-light.png) |
| *暗色星空总览：四窗口综合对比标尺、联动星盘、四项核心指标、7 天用量趋势与成员保底/上限占比* | *亮色日间主题：一键切换高对比明暗风格，信息高密度排布且清晰易读* |

---

### 2.2 模型配额刻度、付费防误扣与用量核对

- **双周期精细刻度**：清晰展示 4 个模型池余量、6 档预警色标、日均建议可用配速及具体重置时刻，并在 Claude / GPT 偏紧而 Gemini 充裕时给出温和切换建议（绝不自动降档）。
- **付费 AI Credits 分列防误扣**：单独监测付费积分余量，免费池临近见底（`<= 1%`）或积分异常减少时自动拦停防误扣。
- **个人进度、动态三段式弹性份额与家庭余量**分开显示。管理员可在网页看板按成员或全员自定义**保底份额**（默认 `25%`）、**常规弹性上限**（默认 `35%`，整池余量 `>= 60%` 时启用）与**尾盘防浪费放宽**（默认 `40%`，5 小时末 `45 分钟` / 周末 `24 小时` 且整池余量 `> 50%` 时启用），池紧自动退回保底并实时下发到客户端。当生效份额为整池的 25% 时，个人进度达到 100% 表示用完了这 25%（例如整池只用了 7.6124%，个人进度最多约为 30.45%）。
- **智能满池校准与未归因差额隔离**将官方整池消耗与成员上报的动态重估消耗对比（支持 `Google AI Ultra 20x` 最高 `$5,000` 校准上限、`$800` 周 / `$200` 5 小时初始基准及网页手动锁定/重置美元基准）。未监控或离线成员造成的掉额单独隔离在未归因差额中，绝不误摊到正常上报成员头上，也不会因 7 天滚动回血引起个人进度抖动。已确认的限额、零配额、账号限制和付费积分保护在采样中断时仍生效。

![模型配额刻度、付费防误扣与用量核对](./assets/preview-web-reconciliation.png)
*网页端模型配额与用量核对：左栏 28 格精密刻度与付费 AI Credits 护栏状态，右栏官方总已用 vs 成员回传对比标尺与未装插件提醒*

| Antigravity 右侧插件「配额」页 | 输入框点击展开详情浮层（可选） |
| :---: | :---: |
| ![插件侧栏配额星盘与状态](./assets/preview-mcp-app.png) | ![输入框展开详情浮层](./assets/preview-composer-popover.png) |
| *在 IDE 内直接查看云海星盘、双池余量、未归因差额、同伴 180 秒重任务提示与一键复制状态卡* | *点击输入框状态条展开云海星衡详情浮层：同伴租约提醒、四窗口刻度、上下文开关与快捷提额* |

---

### 2.3 重任务错峰排麦、公开异常记录与一键添加设备

- **180 秒租约与排麦队列**：运行 `/swarm` 或 `/goal` 等重任务时匿名展示占用倒计时与排队预约，支持发送礼貌交接请求，避免多人同时撞车。
- **全员公开异常记录**：越权使用尝试、异常掉额或插件文件改动均对全组只读公开（管理员也无法私自删除），确保公平透明。
- **添加设备**时，管理员为每台设备生成一份邀请。邀请不含家庭共享口令，请通过另一渠道发送口令。

![重任务租约与排麦队列、违规与异常记录及添加设备](./assets/preview-web-leases.png)
*总览下栏三联工作区：左侧 180 秒重任务租约与排麦队列，中间全员公开异常与违规记录，右侧一次性绑定码与加入串签发*

---

### 2.4 严格区分家庭号与个人号，护栏按需开关

- **跨平台一键切号与个人账号隔离**：支持 Windows Credential Manager、macOS Keychain 与 Linux Secret Service 一键安全切号及「+ 添加账号」，渲染本地 Base64 圆形头像（支持一键防窥模糊）与 `Ultra 20x` / `Ultra 5x` 订阅徽章，并与同机 `agy-powertools` 无感互通。识别为个人账号后停止向家庭服务上报用量（0 字节外发），同时在本机实时展示个人配额，不执行家庭限额。身份核对和 GitHub 更新检查见[隐私说明](./PRIVACY.md)。
- **安全护栏与自检**：在插件「绑定与安全」页一键控制付费防误扣硬锁、重任务低配额提醒、输入框配额浮窗、投票轻提醒，并可随时自查隐私边界与同步记录。

| 插件「账号」页 · 换号实时隔离 | 输入框行内余量条 & 左下角切号器 |
| :---: | :---: |
| ![插件账号隔离与个人直通](./assets/preview-mcp-personal.png) | ![输入框行内余量条与左下角切号器](./assets/preview-composer-hud.png) |
| *清晰标识「家庭共享」与「个人直通」，个人账号完全本地隔离不上传* | *输入框旁实时显示余量、租约与速率，左下角云海星衡切号浮层清晰区分家庭共享与个人独享* |

![插件绑定与安全护栏开关及隐私状态](./assets/preview-mcp-safety.png)
*插件「绑定与安全」页：集中管理防扣硬锁、低配额提醒、输入框浮窗、投票提醒与隐私保护状态，支持粘贴加入串快速入组*

---

### 2.5 单窗口临时提额投票与 6 人加密群聊

- **5 小时临时提额**　每个模型池的 5 小时窗口内，每位成员有一次自助提额机会，可将个人上限提高至整池的 50%。同一成员的多台设备共用这次机会。官方窗口刷新后，5 小时用量重置，周用量和周上限保持不变。
- **周额度提额**需要投票。投票前可以查看成员当前用量。获批的临时额度只在对应窗口内有效。
- **6 人端到端加密群聊**：支持大厅群与自定义私有小组，一键发送脱敏配额状态卡，网页端与插件侧栏实时同步。

| 网页端 · 临时提额民主表决 | 网页端 · 6 人家庭加密群聊 |
| :---: | :---: |
| ![网页端临时提额民主表决](./assets/preview-web-votes.png) | ![网页端家庭加密群聊](./assets/preview-web-chat.png) |
| *过半票数进度条与加密用途说明，支持同意、拒绝、撤回及主号直批* | *多群聊房间切换，支持一键发送脱敏配额卡，网页与插件实时互通* |

![插件端群聊与临时提额投票](./assets/preview-mcp-votes-chat.png)
*无需切出编辑器，直接在 Antigravity 插件「群聊投票」页发起提额申请、参与表决、生成免密网页链接并与家人加密沟通*

---

### 2.6 家庭 6 席位权限管理与成员明细下钻

- **席位与动态策略矩阵**：集中管理最多 6 个家庭席位，配置 Antigravity、Google One、YouTube、Gemini、Play 家庭库等 5 项权益标记、自定义标签，以及 4 窗口独立**保底 / 常规弹性 / 尾盘放宽**阈值（支持单席位微调或一键批量应用到全部授权成员，并可手动设定或重置各池满额美元基准，保存后实时下发至插件）。
- **点击下钻成员详情**：展开任意成员行即可查看 4 窗口用量策略、24 小时 / 7 天活跃柱状图、已绑定设备与版本健康度、异常提醒以及主号专属模型分布。

![家庭 6 席位权限矩阵与成员详情下钻](./assets/preview-web-seats-drilldown.png)
*成员席位矩阵与展开的 3 列明细面板：左侧 4 窗口配额与保底/上限，中间活跃节律与绑定设备，右侧安全提醒与模型分布*

![插件端家庭成员权限与插件状态同步](./assets/preview-mcp-family.png)
*插件「家庭成员」页：全员实时查看成员权限、插件在线与完整性状态、未装插件用量警醒及公平动态*

---

### 2.7 12 个月冷却期台账、家庭公约与温和话术

- **Google Play 冷却期与分摊台账**：登记成员入组日期后自动倒数 12 个月跨组冷却解锁日，记录按月 / 按年续费分摊金额与结清状态，支持 T-7 / T-3 / T-1 一键温和提醒。
- **共享公约与「先私后群」话术**：内置可编辑家庭共享公约与 5 种中性无指责提醒话术模板，一键复制或发到群聊，沟通更轻松。

![冷却期台账、家庭共享公约与温和提醒话术](./assets/preview-web-governance.png)
*台账与公约页：顶部家庭组避坑提示，左下席位冷却期与分摊续费台账，右侧家庭共享公约卡与温和沟通话术生成器*

---

### 2.8 多渠道离线通知与本地免打扰

- **6 平台离线推送**：支持 **Telegram、飞书、钉钉、企业微信、Discord** 与通用 HTTPS Webhook，离线也能收到提额投票、余量预警、账实差额、配额重置与续费提醒（仅推送状态，不含隐私内容）。
- **浏览器提醒与免打扰**：支持开启浏览器后台桌面提醒、设置夜间免打扰时段以及一键专注静音 1 小时。

![多渠道外部通知与浏览器免打扰设置](./assets/preview-web-notify.png)
*通知与免打扰页：左栏 6 平台外部推送渠道与事件订阅开关，右栏浏览器桌面提醒、免打扰时段与专注 1 小时静音*

---

### 2.9 主号专属洞察、趋势分析与客户端版本管理

- **成员与主号权限**　成员可在投票时查看当前用量。主号解锁后还可查看各成员的模型占比、30 天消耗对比和历史趋势，并导出 CSV 或 JSON 对账数据。
- **价目校准与版本要求**：支持在线同步或自定义模型参考单价、查看管理员操作记录，并可按需设置受信任插件指纹白名单与最低插件版本要求。

![主号专属洞察：各成员模型分布、30 天消耗对比与趋势曲线](./assets/preview-web-owner.png)
*洞察页：左栏统一比例的各成员模型分布与 30 天消耗排行榜，右栏平滑趋势曲线与周期均值线，下方支持筛选对账明细与导出*

---

### 2.10 本地密钥箱、双密钥轮换与首次 3 步引导

- **本地内存解密与自动锁定**：密钥仅保存在当前浏览器内存，可配置 15 / 30 / 60 分钟自动锁定；支持双密钥轮换、新加密纪元隔离、移交主号权限与一键注销全部网页会话。
- **首次部署 3 步引导**：全新自建站点首次打开自动展示 3 步开启流程，无需翻文档即可完成初始化与离线备份，并支持先点「打开离线演示」免配置体验。

| 本地密钥箱与双密钥安全设置 | 登录与首次部署 3 步开启引导 |
| :---: | :---: |
| ![本地密钥箱与双密钥管理](./assets/preview-web-keyring.png) | ![登录与首次部署 3 步引导](./assets/preview-web-bootstrap.png) |
| *集中管理自动锁定时长、私有群聊密钥、双密钥轮换、新加密纪元、主号移交与应急全员下线* | *清爽简洁的解锁入口：自动识别未初始化站点并引导 3 步启用，支持一键打开离线演示* |

---

### 2.11 聊天框 0-Token `/fc` 快捷指令与分池独立护栏

- **0-Token 秒查状态**：在 Antigravity 对话框直接输入 `/fc`、`/fc leases`、`/fc doctor`、`/fc open` 或 `/fc help`，本地立即返回余量、排麦与体检结果，**不消耗任何模型 Token**。
- **分池独立限流**：当仅 Claude 达到上限时只温和拦截 Claude，**Gemini 池仍可正常切换继续工作**。

![聊天框 0-Token /fc 快捷指令与分池独立护栏实测](./assets/preview-fc-commands.png)
*对话框 0-Token 本地指令输出：`/fc`、`/fc leases`、`/fc doctor` 秒回状态；单池锁定时原位温和提示切换 Gemini、发起提额或切至个人号*

---

### 2.12 全端统一 6 档预警刻度

个人份额用到 **80%、95% 和 100%** 时，插件在对应窗口的每个阈值提醒一次。下表说明配额条的颜色分档。

| 告警档位 | 已用比例 | 色标 | 行为说明 |
| :---: | :---: | :---: | :--- |
| **`L1 充裕`** | `0% – 49%` | 翠绿 (`#10B981`) | 正常使用，展示 7 天日均配速与缓存节省估算 |
| **`L2 正常`** | `50% – 69%` | 天蓝 (`#0EA5E9`) | 平稳消耗 |
| **`L3 注意`** | `70% – 84%` | 琥珀 (`#EAB308`) | 标出余量最低窗口（5 小时 vs 周限额）与预计耗尽时间 |
| **`L4 预警`** | `85% – 94%` | 橙色 (`#F97316`) | 同对话最多温和提醒一次，支持桌面提醒与 Gemini 余量建议 |
| **`L5 危急`** | `95% – 99%` | 警示红 (`#EF4444`) | 临近见底（`<= 1%` 自动激活付费防误扣硬锁），重型任务提示确认 |
| **`L6 已锁定`** | `100%` | 玫红 (`#BE123C`) | 仅对已绑定家庭号的锁定池 0-Token 原位拦截，提供切换可用池 / 发起提额 / 切换个人号三条出路 |

---

## 3. 架构透明度与隐私边界

| 运行层级 | 工作方式 | 是否使用 CDP | 是否改快捷方式 / 碰凭据 | 离线 / 关闭后表现 |
| :--- | :--- | :---: | :---: | :--- |
| **核心插件层**（MCP App「家庭配额控制」· Sidecar 侧栏 · 6 事件 Hooks · 本机只读接口 · 跨平台凭据库切号） | 标准用户态零提权，系统凭据库本地隔离备份多账号凭据（零明文落盘、零云端传输），事件驱动，按最近 30 分钟的对话判断在线状态 | **否（100% 零 CDP）** | **不改快捷方式；切号仅在进程退出后读写本机系统凭据库** | 可查看本机数据与本地切号。家庭同步、投票和聊天需要联网 |
| **可选输入框浮窗增强层**（`sidecars/monitor/composer-hud-bridge.mjs`） | 仅被动读取已开启的本机 Antigravity 页面，邮箱前 3 位脱敏 | **是（仅本机回环页面）** | **否（绝不改快捷方式、不碰登录凭据与 Cookie）** | 面板内可随时开关，关闭后静默退回核心模式，零功能损失 |

<details>
<summary>点击展开：系统架构图与 Monorepo 目录结构</summary>

```mermaid
flowchart TB
    subgraph LocalUser["Windows / macOS / Linux 标准用户态（零管理员权限 · 事件驱动）"]
        subgraph AgyHost["Antigravity Desktop / IDE / CLI"]
            LS["本机 Language Server（只读读取配额与付费积分）"]
            Logs["本机日志与只读会话快照"]
            NativeUI["原生面板 · MCP App 5 栏控制舱 · Sidecar 侧栏"]
            OptHUD["可选增强 · 输入框配额浮窗（可随时关闭）"]
        end

        subgraph Plugin["agy-family-control 原生插件"]
            Hooks["6 事件 Lifecycle Hooks + 0-Token /fc 指令 + 单对话去重"]
            Core["核心引擎 (packages/core) · 账号隔离 · 6 档预警 · 燃速预测 · 自检 · 台账"]
            Sidecar["Monitor Sidecar · 系统桌面通知与投票轻弹窗"]
            Crypto["端到端加密与隐私过滤 · 系统凭据库 · 本地同步自查日志"]
            MCP["本地 MCP Server (fc) · 模型工具与面板专用工具"]
        end

        LS <--> Core
        Logs --> Core
        Hooks <--> Core
        Core <--> Sidecar
        Core <--> MCP
        MCP <--> NativeUI
        Sidecar <--> NativeUI
        Sidecar -.-> OptHUD
        Core --> Crypto
    end

    subgraph BypassGate["公私账号隔离边界"]
        Probe{"是否命中已绑定家庭席位？"}
        Silent["个人号 / 未绑定单机 · 不执行家庭限流或家庭用量上报"]
    end

    Crypto --> Probe
    Probe -->|"未命中"| Silent

    subgraph CloudHub["可选自托管中枢（Cloudflare Workers 免费层 / Docker / Node 22）"]
        SubUI["Web 控制台 (agy.example.com) · 浏览器本地解密 · 严格同源 CSP"]
        SubAPI["设备同步接口 (agy-api.example.com) · 设备签名校验 + 限流"]
        DO["实时协同层 · 实时推送 · 180s 租约排麦 · 投票与群聊"]
        DB[("Cloudflare D1 或 Node 22 SQLite · 零明文邮箱 · 零 IP")]
        Notify["外部异步提醒 · 6 平台（Webhook / Telegram / 飞书 / 钉钉 / 企微 / Discord）"]
    end

    Probe -->|"命中家庭号"| SubAPI
    SubUI --> DO
    SubAPI --> DO
    DO <--> DB
    DO --> Notify
```

| 路径 | 职责与产出 |
| :--- | :--- |
| `packages/core` | 核心运行时、端到端加密、多端只读校准、账号隔离、6 档预警与燃速预测、付费防误扣、台账与健康体检 |
| `packages/hooks` → `dist/hooks/` | 6 事件原生 Hooks（`hook-runner.mjs`、`sync-detached.mjs`）、严格家庭号限定拦截、单对话去重与 0-Token `/fc` 指令 |
| `packages/mcp-app` → `dist/mcp-app/` | 本地 MCP Server（`fc`）与零外链单文件 5 栏控制面板（`app.html`） |
| `packages/cf-hub` | 自托管 Cloudflare Workers + Durable Objects + D1 服务端与云海星衡双主题 Web 控制台 |
| `packages/server-node` | 零依赖 Node 22 `node:sqlite` + Docker 私有化服务端（无需 Cloudflare 账号） |
| `packages/cli` | 零依赖跨平台统一 CLI（`status` / `doctor` / `join` / `deploy` / `open` / `host` / `install`） |
| `sidecars/monitor` | 跨平台侧栏、原生系统通知、投票轻弹窗与可选输入框配额浮窗 |
| `rules/` & `skills/` | 原生插件规则 `rules/AGENTS.md`、双语技能 `skills/family-control/SKILL.md` 与周报模板 |
| `scripts/` | 完整性清单、版本同步、免编译安装脚本、Cloudflare 部署向导、备份校验与开源隐私门禁 |

</details>

---

## 4. 快速安装（Windows / macOS / Linux）与自托管部署

> **系统要求**：Windows 10/11、macOS 或 Linux；**Node.js `>= 22.5.0`**（推荐 Node 24 LTS：`winget install OpenJS.NodeJS.LTS` 或 `brew install node`）；Antigravity `2.38+`。

### 4.1 方式一：免 Git / 免编译一键安装（推荐，附 SHA-256 与 SLSA 校验）

**Windows（PowerShell）：**

```powershell
$base = "https://github.com/Cunningham520/agy-family-control/releases/latest/download"
Invoke-WebRequest -Uri "$base/install-from-release.ps1" -OutFile .\install-from-release.ps1
Invoke-WebRequest -Uri "$base/SHA256SUMS.txt" -OutFile .\SHA256SUMS.txt

# 核对脚本哈希后自动下载校验并安装：
(Get-FileHash -LiteralPath .\install-from-release.ps1 -Algorithm SHA256).Hash.ToLowerInvariant()
Select-String -Pattern "install-from-release\.ps1" -Path .\SHA256SUMS.txt
powershell -ExecutionPolicy Bypass -File .\install-from-release.ps1 -Force

# 如需在安装时暂存设备邀请，可改用以下命令。请将示例替换为本机邀请。
# powershell -ExecutionPolicy Bypass -File .\install-from-release.ps1 -JoinPackage "agy-join://v1/..." -Force
```

**macOS / Linux（Bash）：**

```bash
BASE="https://github.com/Cunningham520/agy-family-control/releases/latest/download"
curl -fsSLO "$BASE/install.sh" && curl -fsSLO "$BASE/SHA256SUMS.txt"

grep "install.sh" SHA256SUMS.txt && (sha256sum install.sh 2>/dev/null || shasum -a 256 install.sh)
bash ./install.sh --from-release --force
```

**完整性**　已安装设备出现状态告警时，先按设备核对版本与校验时间，再在“绑定与安全”中重新核验。[排查步骤](./docs/07-问题记录与排查.md#已安装与本地状态校验)

**Linux Remote-SSH**　远端显示待采样时，在远端运行 `/fc doctor`。若出现 `remote_ls_auth_missing`，请从已登录的窗口重连并核对宿主提供的连接。安装时找不到 SHA-256 条目，请核对安装脚本与清单是否配套。见[远端连接与安装校验](./docs/07-问题记录与排查.md#linux-remote-ssh-与安装校验)。

### 4.2 聊天框 0-Token `/fc` 指令与统一 CLI

安装后可直接在 Antigravity 对话框输入 `/fc`、`/fc status`、`/fc leases`、`/fc doctor`、`/fc open`、`/fc help`（消耗 **0 LLM Token**）；如需加入家庭组，打开右侧 **「家庭配额与护栏控制」** → **「绑定与安全」** 粘贴 `agy-join://v1/...` 与管理员另行告知的 **家庭共享口令** 即可。

```bash
node ./packages/cli/bin/agy-family-control.mjs status    # 查看配额模式、分池余量与后台同步状态
node ./packages/cli/bin/agy-family-control.mjs doctor    # 环境体检与插件文件完整性校验
node ./packages/cli/bin/agy-family-control.mjs join "agy-join://v1/..."
node ./packages/cli/bin/agy-family-control.mjs open      # 打开当前家庭 Web 管理后台
```

### 4.3 方式二：开发者源码构建与卸载

```bash
pnpm install && pnpm build && pnpm typecheck && pnpm version:check && pnpm test && pnpm check:oss
```

```powershell
# Windows 本机安装 / 卸载（加 -PurgeData -PurgeCredentials 彻底清理状态与密钥）
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Force
# 仅在需要卸载时单独执行
# powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\agy-family-control\uninstall.ps1"
```

```bash
# macOS / Linux 本机安装 / 卸载
bash ./scripts/install.sh --force
# 如需卸载并保留本地数据，单独执行下一行
# bash ./scripts/install.sh --uninstall
```

### 4.4 云端与本地自托管部署（Cloudflare Workers / `workers.dev` / Docker / Node 22）

单机可查看本地数据。正式安装版会检查 GitHub 更新。家庭同步支持以下三种自托管方式。

1. **Cloudflare Workers + D1 + Durable Objects（双子域）**：
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\setup-cloudflare.ps1
   ```
2. **Cloudflare 免域名轻量版（`*.workers.dev`）**：复制 `packages/cf-hub/wrangler.workers-dev.jsonc.example` 为本地 `packages/cf-hub/wrangler.jsonc` 部署即可。
3. **Docker / Node 22 SQLite 自托管（无需 Cloudflare 账号）**：
   ```bash
   docker compose up -d --build
   ```

---

## 5. 文档索引

| 文档 | 内容说明 |
| :--- | :--- |
| [README.en.md](./README.en.md) | English README & full English `v0.7.1` screenshot showcase（英文版文档与截图） |
| [docs/04-操作手册-功能介绍与已知限制.md](./docs/04-操作手册-功能介绍与已知限制.md) | 完整用户操作手册、分步上手指南、排障速查与已知限制说明 |
| [docs/05-切号与多家庭只读查询.md](./docs/05-切号与多家庭只读查询.md) | 切号隔离、多家庭只读授权查询与设备回执说明 |
| [docs/06-ui.md](./docs/06-ui.md) | 云海星衡（Cloud & Tide）界面设计规范与校验说明 |
| [CHANGELOG.md](./CHANGELOG.md) | 完整版本更新记录 |
| [PRIVACY.md](./PRIVACY.md) | 隐私边界、零隐私外泄清单与退出清除机制说明 |
| [SECURITY.md](./SECURITY.md) | 安全架构、漏洞披露与构建校验说明 |
| [维护接续说明](./AI-MAINTENANCE.md) | 源码、文档、验收与持续记录的对应关系 |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | 开发者贡献指南与质量门禁 |

---

## 6. 合规红线与免责声明

> **代码级零触碰合规红线**
> 1. 永不提取、导出、跨机分发或云端托管 Google OAuth Token、Refresh Token 或浏览器 Cookie。
> 2. 绝不搭建反代网关、商业拼车号池或无人值守多号轮换调度。
> 3. 绝不改写 Antigravity 内部 SQLite 会话数据库。
> 4. 绝不实现定时发空消息抢跑 5 小时重置窗（`auto wakeup`）。
> 5. 绝不远程强杀他人正在运行的会话，绝不擅自自动降档用户选择的模型。

- 本项目为社区独立开源作品（MIT 协议），与 Google LLC 或 Cloudflare, Inc. 无隶属或背书关系。
- 适用于 Google 官方允许的家庭组（最多 6 名成员，各自使用独立家庭邮箱；不支持多人共用同一邮箱）。
- 面板中的等效费用、缓存节省、耗尽预测与重置估算仅供参考，不代表官方计费账单。
