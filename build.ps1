# 重新编译「GitHub 一键发布」并复制发布版 exe 到项目根目录。
# 用法：powershell -ExecutionPolicy Bypass -File .\build.ps1
#        powershell -ExecutionPolicy Bypass -File .\build.ps1 -Check    # 只做语法检查，不生成 exe
param(
    [switch]$Check
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$vcvars = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path -LiteralPath $vcvars)) {
    throw "未找到 MSVC 环境脚本：$vcvars。请确认已安装 Visual Studio 2022（C++ 生成工具）。"
}
Push-Location -LiteralPath $root
try {
    if ($Check) {
        cmd.exe /c "call `"$vcvars`" >nul && cd /d `"$root`" && cargo check"
    } else {
        cmd.exe /c "call `"$vcvars`" >nul && cd /d `"$root`" && cargo build --release"
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build 失败，退出码：$LASTEXITCODE"
        }
        $built = Join-Path $root 'target\release\github-publisher.exe'
        $target = Join-Path $root 'GitHub一键发布.exe'
        Copy-Item -LiteralPath $built -Destination $target -Force
        Write-Host "编译完成：$target"
    }
}
finally {
    Pop-Location
}