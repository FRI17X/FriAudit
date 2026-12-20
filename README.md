# FriAudit

**Windows 终端合规自查工具** · Rust + GPUI · Windows x64 · 预览版

FriAudit helps Windows users review local files, password-saving policies and listening ports. It runs locally and exports a redacted summary. The interface is in Simplified Chinese.

![FriAudit 在 Windows 10 上的自查概览](docs/overview.png)

## 开始自查

[下载 Windows x64 预览版](https://github.com/FRI17X/FriAudit/actions/runs/50606508155/artifacts/17357803085)（需登录 GitHub，构建产物有保留期限）。也可从 [Windows 构建记录](https://github.com/FRI17X/FriAudit/actions/workflows/windows.yml) 选择最新成功构建的 `FriAudit-Windows-x64`。解压并双击 `friaudit.exe`。预览版未签名。启动时不会自动扫描。

提交 `6432fe3` 的 MSVC 版已在 Windows 10 22H2 上验证启动。解压后 EXE 的 SHA-256 为 `2dec010940356ae5f5951bc402d1b60e3c13e31f4adb93b4a8858847bb041a9a`。请使用 MSVC 构建，实验性 GNU 构建在测试环境中出现启动崩溃。

1. 先用「选择目录」检查一个有权查看的本地文件夹。选择「全盘自查」并确认后，才会遍历有盘符的本地固定盘并检查当前用户和系统状态。
2. 在「检查结果」按分类或状态筛选。可定位到本机文件，核实命中项。系统凭据和浏览器存量密码需本人在相应管理界面核对并记录结果。
3. 在「报告与复查」导出 HTML / TXT 汇总，或保存 JSON 基准。整改后用相同范围和规则复查。基准以路径等信息的哈希作匹配，仍应作为内部资料保管。

## 覆盖范围

| 检查项 | 内容与限制 |
| --- | --- |
| 文档与台账 | 文件名线索、文本赋值、分隔表头及数据行、Word 正文和 Excel 工作表等。支持 UTF-8、带 BOM 的 UTF-16 和 GBK。表格定位使用提取后的行号。 |
| 开发配置 | Maven XML、MySQL、Redis、连接串、环境文件、脚本及常见配置。变量引用、部分注释和加密包装提示复核。 |
| 加密与归档 | 识别 Office 加密容器、KDBX 文件头与 ZIP 加密成员。检查 ZIP 内支持的明文成员。工作表保护不等于文件级加密。标记不能证明加密强度或组织批准状态。 |
| 系统和浏览器 | 检查 Edge / Chrome 本地保存策略。用户人工核验 Windows 凭据和浏览器已有记录。不会解密、尝试登录、读取浏览器登录库或提取历史记录。 |
| 端口与打印 | 只观察本机监听、打印共享和后台打印服务快照。默认禁止 TCP 515、631、9100，另列常见服务为待复核。可配置 UDP 和回环规则。端口监听不能证明外网可达。 |

在「规则模板」导出 JSON，按单位要求调整文件名关键词、端口列表和文件大小上限，再载入。默认值为示例。全盘专项使用系统自带的 Windows PowerShell，受限或超时会记录未能检查。

## 减少误报

纯环境变量引用、已识别的取值调用、示例文件或注释中的典型示例值不进入复查。程序组件和配置文件不会仅凭文件名触发告警。仍检查支持的文件内容，保留普通配置中直接写入的值、带默认值的表达式和示例目录里非示例的值。规则更新后请重新建立复查基准。

## 隐私与边界

- 仅在授权范围使用。扫描不会主动上传、修改文件、删除凭据或关闭端口。本地明细可能包含敏感文件名，分享时请使用脱敏摘要。
- 默认单文件上限 16 MiB。跳过重解析点和离线占位文件。旧版 DOC / XLS、PDF、RAR、7z 和嵌套 ZIP 等暂不解析。非目标格式只统计和检查名称线索。
- 规则可能误报、漏报，尤其是无标签口令、图片、复杂表格及自定义格式。请核对未能检查、非目标格式和中断状态。界面明细有上限，摘要另计总数。未检出不能证明全机合规。

## 本地构建

Windows x64，稳定版 Rust MSVC、Visual Studio C++ Build Tools 和含 `fxc.exe` 的 Windows SDK。可通过 `GPUI_FXC_PATH` 指定编译器。测试仅使用合成样例。

```powershell
cargo fmt --check
cargo test --locked --release
cargo build --locked --release
```

可执行文件位于 `target/release/friaudit.exe`。
