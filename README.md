# GitHub 一键发布

给不懂 Git 的人用的中文 GitHub 发布向导。Windows 桌面软件，使用 Rust 和 eframe / egui 编写，编译后只有一个 exe，不需要额外安装运行库。

## 主要功能

- **扫描本地软件文件夹**：自动把文件分成「将上传 / 可上传 / 已跳过 / 需注意」，自动跳过构建产物、缓存、日志、安装包和敏感文件
- **内容检查**：提示疑似包含私钥、GitHub 令牌、本机绝对路径的文件，并提供「生成 AI 处理提示词」功能，方便交给 AI 智能体帮忙修复
- **项目识别**：自动识别 Rust / Node.js / Python / Go / C# 项目，读取版本号并推荐仓库名
- **补全项目文件**：缺少 README / LICENSE / .gitignore 时可以一键生成模板，也支持导入 AI 整理的上传清单
- **登录 GitHub**：令牌使用 Windows 加密保存在本机，不写入项目文件
- **创建仓库并上传**：一步步确认仓库名和简介后上传源码，支持查看进度和取消
- **发布 Release**：填写版本号、标题和更新说明，选择安装包作为附件上传；支持检测附件是否与已有 Release 重复
- **编辑已有仓库文件**：直接查看、修改、上传、删除仓库里的文件，新建文件夹
- **本地与仓库对比**：一键替换本地更新过的文件、添加本地新文件、删除仓库里多余的旧文件

## 使用方法

1. 打开软件，选择（或拖入）要发布的软件文件夹，点击「开始扫描」
2. 在「确认清单」里检查将上传的文件，处理「需注意」里的提醒
3. 按提示登录 GitHub 账号
4. 确认仓库名称和简介，创建仓库并上传源码
5. 进入第 5 步，填写版本信息并发布 Release

软件会自动记住上次扫描的文件夹，下次启动时自动重新扫描一次。

## 构建

环境要求：

- Windows 10 / 11 x64
- Rust 工具链
- Visual Studio 2022（安装「使用 C++ 的桌面开发」）

在项目根目录执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

编译完成后会在项目根目录生成 `GitHub一键发布.exe`。只做语法检查可以加 `-Check` 参数。

运行测试：

```powershell
cargo test
```

## 运行环境说明

- 程序只依赖 Windows 系统自带的 DLL，C 运行库采用静态链接，不需要另外安装 VC++ 运行库或 .NET
- 访问 GitHub 时调用 Windows 自带的 `curl.exe`（Windows 10 1803 及以上版本自带）
- 界面字体使用圆体（Resource Han Rounded CN），许可证见 `assets/ResourceHanRoundedCN-LICENSE.txt`

## 开源许可证

本项目使用 GNU General Public License v3.0（GPL-3.0）开源许可证，详见 [LICENSE](LICENSE)。