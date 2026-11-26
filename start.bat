@echo off
chcp 65001 >nul
setlocal

rem 小皮面板自带的 PHP 8.2.9（如路径不同请自行修改）
set "PHP=D:\xiaopi\Extensions\php\php8.2.9nts\php.exe"
if not exist "%PHP%" set "PHP=php"

cd /d "%~dp0"

echo ============================================
echo   PHP Web 漏洞靶场
echo   命令执行 / 代码执行 / 文件上传 / 文件包含
echo   地址: http://127.0.0.1:8099
echo   仅限本地学习，请勿暴露到公网
echo   按 Ctrl+C 停止
echo ============================================
echo.

"%PHP%" -S 127.0.0.1:8099 -t "%~dp0"

endlocal
