# 办公室 HTTP 临时测试

仅用于已隔离、可信的办公室测试网。**HTTP 没有传输保密性或完整性。** 同网段观察者可能截获并重放管理令牌、登录证明、会话及绑定码。能篡改页面的人可直接窃取输入的密钥和明文。保留客户端加密算法无法防止这些攻击。只用一次性凭据、虚构成员和全新浏览器配置，勿接入真实数据、正式客户端、外网端口映射或反向代理。

## 安装 Antigravity 桌面测试插件

同事从 fork 的这个分支安装。需要 Node 24 和 Git，客户端使用已提交的运行包，无须安装开发依赖。先退出 Antigravity，避免系统把新窗口转交给正在运行的实例。请用独立的测试系统用户或虚拟机，仅登录专用测试账号。启动器分离配置路径，无法保证所有版本的宿主都遵守目录设置。

```sh
git clone --single-branch --branch test/office-http https://github.com/ice-fortress/agy-family-control.git
cd agy-family-control
node office-http/install-plugin.mjs --office-http 192.168.10.2 18787
```

把示例地址、端口换成管理员提供的私网服务。安装器拒绝覆盖已有测试目录，不替换原插件。安装结束后按其提示运行 `node` 加启动器路径。macOS 默认路径为 `~/Library/Application Support/agy-fc-office-test/launch.mjs`，Windows 为 `%LOCALAPPDATA%\agy-fc-office-test\launch.mjs`。Windows 请在已登录的桌面会话运行，SSH 会话可能无法写入凭据管理器。macOS 可能需要本人批准系统钥匙串访问。

1. 在插件管理器确认 `agy-fc-test`（家庭配额控制 · HTTP 隔离测试）已启用。插件位于测试目录的 `home/.gemini/config/plugins/agy-fc-test`，配置在 `state`，桌面数据在 `desktop`。若出现原账号、原会话或找不到测试插件，立即退出。不要向普通插件粘贴 HTTP 邀请。
2. 在看板登记与测试宿主登录名一致的专用测试成员，签发单设备邀请。打开「家庭配额控制 → 绑定与安全」，核对 HTTP 风险提示及地址，粘贴完整 `agy-join://v1/...`，测试连接，输入单独交付的临时家庭密钥并绑定。也支持手动填写相同地址、家庭 UUID 和绑定码。请勿在聊天中输入密钥。
3. 保持宿主和 MCP 进程运行。核对看板的设备、客户端版本和最近同步时间，再从测试账号发起一轮无敏感内容的调用，核对加密用量。桌面插件使用真实身份探测与增量扫描，后台 Hook 触发同步。测试服务禁用 WebSocket，MCP 在上次尝试后约 30 秒重新鉴权并发送心跳，已入队的事件按核心退避规则补传。身份无法确认时暂停上报，不能保证补录身份不明期间的记录。
4. 退出测试宿主，移走测试目录内 `state/office-http-origin.txt` 即撤销 HTTP 许可。再次测试前需恢复同一地址并重新启动。结束后清理本次测试目录和仅属于 `agy-family-control-office` 的系统凭据。不要清理普通插件数据。

仅允许本机配置的单一 RFC1918 IPv4 和端口，拒绝域名、重定向、代理探测和跨地址邀请。开放范围为健康检查、注册、密钥信封、身份探测、名册和同步。聊天、投票、网页交接等不开放 HTTP。普通安装默认维持 HTTPS。没有测试专用 Google 账号时，可运行下方的协议工具或容器测试，不能据此判定桌面宿主已通过验收。

## 启动临时服务端与独立协议工具

在全新检出的分支根目录使用 Node 24.22.2、pnpm 和 npm。示例中的地址须替换成测试机专用的 RFC1918 IPv4。先用防火墙把端口限制在获准的办公室测试终端，私有 IP 本身不能识别可信设备。

```sh
pnpm install --frozen-lockfile --ignore-scripts
npm ci --prefix office-http --ignore-scripts
node office-http/start.mjs 192.168.10.2 18787
```

1. 在新的临时浏览器配置里打开 `http://192.168.10.2:18787`。页面应有 HTTP 风险提示。终端会显示临时管理令牌，避免共享终端或记录输出。
2. 用临时管理令牌进入控制台，填入以 `@example.invalid` 结尾的虚构邮箱和昵称（如 `admin@example.invalid`），初始化后生成并确认家庭密钥和管理员密钥。分别在新的浏览器会话里登录验证。
3. 为该测试成员签发一次性设备绑定码。每台测试机都用单独的绑定码，在本分支根目录安装依赖后启动下列客户端。命令行地址是服务端的私网 IPv4，端口须与服务端一致。

```sh
node office-http/device.mjs --office-http 192.168.10.2 18787
```

4. 按提示输入家庭 UUID、上述虚构邮箱、临时家庭密钥（不要使用管理员密钥）、原始 `agy-enroll-v1-` 绑定码。**输入会回显**，只在私有终端操作。不要将凭据放到命令参数、聊天或截图中。绑定后显示设备 ID。首轮应显示 `Pulse OK` 和 `events synced 1`，随后的空心跳显示 `events synced 0`。在控制台核对同一成员的不同设备和汇总用量。
5. 客户端每 15 秒发一次签名心跳并接收策略版本，每分钟生成一条 3 token 的虚构加密事件。可在保持服务端进程运行时临时断开一台测试机网络，等出现重连提示再恢复，观察积压事件随队列退避到期补传。认证失败或成员不匹配时停止。绑定码已消费或进程重启时需重新签发。
6. 两端按 Ctrl+C 结束。服务端数据库和客户端私钥仅驻留内存。每个客户端使用独立临时目录，保存本轮 SQLite 队列和包含绑定请求的审计日志，正常退出会清除。强制终止后请检查本次残留的 `office-device-*` 目录。清理临时浏览器配置、凭据和测试备份。

## 独立协议工具的边界

这是复用插件核心库的独立 Node 测试客户端。它执行真实的设备注册、Ed25519 签名取回密钥信封、家庭密钥解包、账号盲标识计算、加密事件入队及 `/api/v1/sync/pulse` 双向同步。只使用合成用量，不启动 Antigravity、不读取 Google 账号、聊天记录或现有数据库，不执行桌面策略和 WebSocket 推送。正式插件、普通 CLI 和二维码加入流程仍要求 HTTPS（保留原有回环例外）。

只有显式传入 `--office-http` 才能启动此入口。协议工具仅调用注册、取密钥、同步三条路径。请关闭 Node 环境代理。HTTP 下签名和事件加密仍无法保证服务端身份、响应完整性或元数据保密性。不要在生产环境启用。

## 范围与验证

独立入口仅绑定指定私网 IPv4，校验请求来源 IP 和目标地址、端口，不信任代理头。默认端口 18787，拒绝 8787。常规启动、Docker 和 Cloudflare 路径没有启用此模式。

兼容层只作用于测试页面的模块作用域，浏览器缺少 SubtleCrypto 时使用本地打包的 Noble 库和原生随机源。保留 600000 轮 PBKDF2、HKDF、HMAC、AES-256-GCM、AAD、P-256 ECDH 和密文格式。仅支持当前页面用到的算法和密钥编码，JavaScript 密钥句柄无法提供原生 CryptoKey 的隔离保证。该分支未经过独立安全审计。

运行 `npm test --prefix office-http` 需要本机已安装 Chrome 和 OpenSSL。测试使用回环监听、动态端口、内存库、一次性证书和全新浏览器上下文。将 office.test 映射到回环以触发真实 HTTP 非安全上下文，同时验证 HTTPS 脚本与上游原文一致。覆盖初始化、双密钥登录、设备签名和绑定码复用拒绝、两端互解与错误 AAD 拒绝。客户端测试将指定私网源映射到回环端口，验证两台设备并发同步、重放及篡改拒绝、TCP 中断后真实队列退避补传、HTTPS 证书校验和服务端汇总（4 条事件共 12 token）。浏览器 HTTPS 测试对一次性证书忽略错误，Node HTTPS 客户端只临时信任测试证书。未覆盖实际办公网防火墙、跨物理机器访问或其他浏览器。

运行 `node --test packages/cf-hub/test/*.test.ts packages/server-node/test/*.test.mjs` 可执行上游回归，其中 Cloudflare 向导的 DryRun 需要 PowerShell 7。

### 打包插件回归

在仓库根目录安装上面的依赖并执行 `pnpm build`。以下命令使用隔离的 Docker 网络、临时 HOME、内存 Hub 和模拟的宿主身份与会话 API，运行实际安装后的 MCP stdio 及 detached Hook。验证邀请限制、绑定、签名鉴权、加密事件解密、断线重连、服务端汇总和撤销授权。一次约需 30 至 70 秒。

```sh
net=$(docker network create --internal "agy-office-$(uuidgen)")
docker run --rm --network "$net" -v "$PWD:/work:ro" -w /work -e OFFICE_TEST_CONTAINER=1 node:24.22.2-bookworm-slim node office-http/plugin-test.mjs
docker network rm "$net"
```
