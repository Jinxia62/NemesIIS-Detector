# NemesIIS 检测台

**中文** · [English](README.en.md)

**CVE-2026-142748** 的检测与验证工具。IIS + ASP.NET（.NET Framework）预认证远程代码执行，CVSS 3.1 9.8。

一个本地 Web 界面的作业流水线：排查 → 验证 → 主机核查 → 日志狩猎 → 出报告。零第三方依赖，装个 Python 就能跑。

---

## 免责声明

**仅限已获得书面授权的资产。** 工具内置授权确认开关，未勾选不会发出任何验证请求。
使用者需自行承担因未授权使用产生的全部法律责任。

---

## 界面

![命令执行台](docs/screenshot.png)

验证打通后的命令执行台。`whoami` 返回 IIS 应用程序池身份，`net user`、`systeminfo` 正常回显，
说明代码确实运行在 `w3wp.exe` 的宿主进程里。截图中的主机名与账户名已做替换处理。

---

## 这个漏洞是什么

ASP.NET 在解析请求路径时，对含 Unicode 字符的虚拟路径做规范化处理的顺序有缺陷。
攻击者可以把 VB.NET 源码塞进**文件名**，让编译管道把它当成页面代码编译执行，从而在**认证之前**拿到代码执行权限。

三个前置条件同时成立才可能打通：

| 条件 | 说明 |
|---|---|
| .NET Framework 版本低于修复基线 | 本工具比对 `System.Web.dll` 版本判定 |
| 站点 `debug="false"` | `debug="true"` 会生成 `#ExternalChecksum` 行，注入链被编译错误阻断 |
| 存在可编译的 `.aspx` 页面 | 作为注入宿主，`samples/probe.aspx` 是现成的 |

---

## 功能

- **批量排查**：并发指纹识别，区分「疑似暴露 / 已修复 / ASP.NET Core（不受影响）」
- **分层验证**：L2 路径穿越、L3 代码注入各自独立出证据，任何一层失败都不会伪报成功
- **命令执行台**：验证成功后即为交互式通道，任意命令原样回显
- **主机核查**：比对本机 `System.Web.dll` 版本与修复基线，检查站点 `debug` 配置
- **日志狩猎**：扫描 IIS / HTTPERR 日志，识别注入特征并归因来源 IP
- **取证报告**：一键生成可归档的 HTML 报告

---

## 快速开始

```bash
# 需要 Python 3.9+，无需 pip install
python server.py
```

或双击 `启动工具.bat`（Windows）。浏览器会自动打开 `http://127.0.0.1:18765`。

常用参数：

```bash
python server.py --port 18765          # 指定端口，0 为自动选择
python server.py --no-browser          # 只起服务，不开窗口
```

访问令牌默认每次启动随机生成，会自动拼在打开的地址栏 `?t=` 参数里。
需要固定令牌时用环境变量传入：

```bash
# Windows PowerShell
$env:NEMESIIS_TOKEN="mytoken"; python server.py

# Linux / macOS
NEMESIIS_TOKEN=mytoken python server.py
```

界面与报告中显示的主机名默认脱敏（只保留前六位）。需要完整主机名时：

```bash
$env:NEMESIIS_SHOW_HOST="1"; python server.py
```

导出的报告会包含本机主机名与 IIS 站点物理路径，对外发送前请自行处理。

---

## 目标侧准备

验证需要目标站点上存在一个可编译的 ASP.NET 页面作为注入宿主。把 `samples/` 里的两个文件放到站点根目录：

```
probe.aspx    诊断页，会回显路径规范化结果，用来确认前置条件
web.config    确认 compilation debug="false" 与 targetFramework
```

`probe.aspx` 是只读诊断页，不含任何危险逻辑，验证完可以直接删除。
如果目标已有自己的 `.aspx` 页面，也可以直接指定它为宿主，不必上传任何文件。

---

## 目录结构

```
NemesIIS-Detector/
├── server.py              入口与 HTTP 服务
├── 启动工具.bat            Windows 一键启动
├── core/
│   ├── fingerprint.py     指纹识别与版本判定
│   ├── chain.py           分层验证（L2 穿越 / L3 注入）
│   ├── rce.py             代码注入器（含实测参数与失败归因）
│   ├── payload.py         请求构造与原始 socket 收发
│   ├── hostcheck.py       本机补丁基线与站点配置核查
│   ├── loghunt.py         日志特征狩猎
│   └── report.py          HTML 取证报告
├── ui/                    本地界面（原生 HTML/CSS/JS）
└── samples/               目标侧探针与配置样例
```

---

## 实测踩过的坑

这些是复现过程中确认过的边界，写在这里省得别人再撞一遍。

**长度窗口很窄。** 解码后的物理路径长度必须落在 **259 ~ 295** 之间。小于 259 会落入 `IsSuspiciousPhysicalPath` 的严格校验被判可疑，超过 295 被 HTTP.sys 直接拒绝（400）。落窗外一律拿不到响应。

**代码里不能出现正斜杠。** 注入段拼在 URL 路径里，`/` 是路径分隔符，会把文件名结构切碎导致 404。需要 `/c` 时用 `Chr(47)` 拼接。

**必须保留 `#End ExternalSource`。** 省略会报 `BC30580`：指令不能嵌套。

**弯引号可以作字符串定界符，但只能成对用。** `U+201C` 作开始、`U+201D` 作结束，编译器接受；单独用 `U+201D` 开头会报 `BC30648`。

**`debug="true"` 下这条链无解。** 生成的源码首行会多出 `#ExternalChecksum("文件", guid, hash)`，它要求三个字符串参数，注入串把第二个参数变成整数，直接 `BC30217`。

**别在代码里做额外字符串拼接。** 实测 `“A” + expr + “B”` 这种加围栏的写法会让整个路径被判可疑而 404，只能让 `Response.Write` 直接输出单个表达式。

常见编译错误对照：

| 错误码 | 含义 |
|---|---|
| `BC30217` | 站点开着 `debug="true"`，`#ExternalChecksum` 参数类型不符 |
| `BC30196` | 应为逗号，引号已闭合但结构错位 |
| `BC30648` | 字符串必须以双引号结束 |
| `BC30580` | `#ExternalSource` 指令嵌套 |
| `BC30451` | 未声明的符号 |

---

## 已知限制

- 仅覆盖 .NET Framework 上的 ASP.NET，ASP.NET Core 不受影响，工具会直接标注
- 需要目标站点存在可编译的 `.aspx` 宿主页
- 命令执行身份是 IIS 应用程序池账号，权限受该账号约束
- Windows PowerShell 下 `w3wp.exe` 启动 `vbc.exe` 会触发主流 EDR 的现成规则，这是行为本身的特征，不是工具的问题

---

## 更新记录

**v2.2.2**

- 修复命令回显重复。目标端会把注入代码渲染两次，`ipconfig`、`systeminfo`、`tasklist` 这类长输出原先会把两份完整结果一起吐出来。旧逻辑靠「两半行内容相等」对折，但两份之间的空行数量不一致，且 `systeminfo` 的可用内存、运行时长每次都在变，永远不相等。改为按空白归一化后用开头特征串的第二次出现定位切点。
- `dir`、`ver`、`set`、`cd` 等 cmd 内置命令改为调用前拦截并说明原因，不再发出请求后返回 HTTP 500。`WScript.Shell.Exec` 只能启动可执行文件；试过用 `"cmd" & Chr(47) & "c dir"` 在 VB 层包装，但 `&` 会破坏注入段的文件名结构，直接被 HTTP.sys 判 400，所以只能在入口拦下来。

**v2.2.1**

- 修复命令执行台在「先分层验证、后执行命令」路径下的空指针：`state.poc` 为空时取 `state.poc.target` 抛异常，界面显示「已就绪」但点执行只返回 `Cannot read properties of null`。目标取值改为 `state.poc` → `state.chain` → 输入框三级回退。
- 命令台、验证按钮不再用 `disabled` 静默拦截，改为点击后给出明确提示：未勾选授权、未完成验证、命令为空，各有对应文案。

---

## 授权

MIT License，详见 [LICENSE](LICENSE)。
