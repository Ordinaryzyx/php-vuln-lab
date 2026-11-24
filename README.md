# PHP 命令执行 / 代码执行 漏洞靶场

> ⚠️ **免责声明**：本项目中的漏洞代码是**故意保留**的，仅用于本地隔离环境下的学习与教学演示。
> 请只在 `127.0.0.1` 或自己的实验内网运行，**不要部署到公网，不要用于任何未授权的测试**。

一个最小化的 PHP 靶场，覆盖两类最常见的 RCE 入口：**命令执行（Command Injection）** 与 **代码执行（Code Injection）**。
6 个递进关卡 + 3 组修复对照，每关都有可复现的 payload 与对应的安全写法；站内自带 **Writeup 通关手册**（`/wp.php`），给出每关真实回显与完整利用链。

## 界面预览

![首页](docs/preview-home.png)

![命令执行 L1](docs/preview-level1.png)

![Writeup 通关手册](docs/preview-writeup.png)

## 运行环境

- PHP **8.2.9**（小皮面板自带：`D:\xiaopi\Extensions\php\php8.2.9nts\php.exe`）
- 项目路径：`D:\codeing\php-vuln-lab`
- 无需数据库、无需 Composer，纯原生 PHP

## 启动方式

### 方式一：命令行内置服务器（推荐，改动最小）

双击 `start.bat`，或手动执行：

```bat
D:\xiaopi\Extensions\php\php8.2.9nts\php.exe -S 127.0.0.1:8099 -t D:\codeing\php-vuln-lab
```

浏览器打开 <http://127.0.0.1:8099>。

### 方式二：小皮面板建站

1. 打开小皮面板 → 网站 → 创建网站
2. 域名：`lab.test`（或任意本地域名），根目录：`D:\codeing\php-vuln-lab`
3. PHP 版本选择 **8.2**，保存后重启站点，访问 `http://lab.test`

> 注意：以站点方式运行时，页面里的 `/assets/style.css`、`/rce/...` 都是根路径，必须把**靶场目录本身**设为站点根目录。

### 建议的 PHP 配置（小皮面板 → PHP 设置）

| 配置项 | 值 | 原因 |
| --- | --- | --- |
| `display_errors` | `On` | 便于看到报错，教学更直观 |
| `disable_functions` | 清空 | 默认配置禁用了 `system` / `exec` / `shell_exec`，不清空则命令执行关卡无法回显 |
| `allow_url_include` | `Off` | 保持关闭，L3 的 `data://` / `php://input` payload 需要它开启才能生效（可在演示时临时打开） |

## 目录结构

```
php-vuln-lab/
├── index.php                 # 首页：关卡导航 + 环境信息
├── wp.php                    # Writeup 通关手册（每关解法 + 真实回显 + 利用链）
├── config.php                # 公共框架：页面头尾、日志、跨平台 ping 参数
├── logs.php                  # 执行日志查看（logs/attack.log）
├── start.bat                 # 一键启动内置服务器
├── assets/style.css
├── rce/                      # 漏洞关卡
│   ├── cmd-level1.php        # 命令执行 L1：system() 无过滤
│   ├── cmd-level2.php        # 命令执行 L2：黑名单绕过
│   ├── cmd-level3.php        # 命令执行 L3：无回显盲执行
│   ├── code-level1.php       # 代码执行 L1：eval()
│   ├── code-level2.php       # 代码执行 L2：call_user_func 动态回调
│   ├── code-level3.php       # 代码执行 L3：include 文件包含
│   └── pages/                # L3 的正常业务页面
├── fix/                      # 安全实现对照
│   ├── index.php             # 防御清单
│   ├── cmd-ping.php          # 白名单 + escapeshellarg()
│   ├── code-eval.php         # 结构化替代 eval + 回调白名单
│   ├── code-include.php      # 白名单键 + realpath 边界校验
│   └── pages/
├── docs/preview-*.png        # 界面截图
└── logs/attack.log           # 运行时生成，记录全部 payload
```

## 关卡速查

| 关卡 | 漏洞点 | 示例 payload |
| --- | --- | --- |
| 命令执行 L1 | `system('ping ' . $_GET['ip'])` | `127.0.0.1 & whoami`（Win） / `127.0.0.1; whoami`（Linux） |
| 命令执行 L2 | 黑名单删掉了 `;` `&&` `|` `` ` `` | `example.com & whoami`、`example.com%0awhoami` |
| 命令执行 L3 | `exec()` 输出被丢弃（无回显） | `127.0.0.1 & ping -n 8 127.0.0.1` 看耗时 |
| 代码执行 L1 | `eval('echo ' . $code . ';')` | `1;phpinfo()`、`1;system('whoami')` |
| 代码执行 L2 | `call_user_func($_GET['fn'], $arg)` | `fn=system&arg=whoami` |
| 代码执行 L3 | `include $_GET['page']` | `php://filter/convert.base64-encode/resource=../config.php` |

日志页：<http://127.0.0.1:8099/logs.php>，每发一次 payload 都会记录「实际执行的命令 / 代码 + 输出」。

## 站内 Writeup（/wp.php）

导航栏的 **Writeup** 是完整的通关手册，适合直接投屏讲课或自学：

- **0 · 环境自检**：先确认 `system` / `exec` / `shell_exec` 没被禁用
- **每关一节**：目标 → 分步操作 → 关键 payload → **真实回显** → 原理 → 修复指向
- **完整利用链**：盲命令执行 → 写 `shell.php` → POST 执行命令，一条链走通
- **防御清单**：命令执行 / eval / 文件包含 / 纵深防御 四类对照表

页面里的 payload 按当前系统自动生成（Windows 用 `&`，Linux 用 `;`），回显均来自本机实测。

## 修复要点

**命令执行**

1. 能不用 shell 就不用：连通性检测改用 `fsockopen()` / `curl`，不要调 `ping`。
2. 必须调用时，参数一律 `escapeshellarg()`，不要手动拼引号。
3. 输入做白名单校验（IP 用 `filter_var(..., FILTER_VALIDATE_IP)`）。
4. 关掉 `system` / `exec` / `shell_exec` / `passthru` / `popen` / `proc_open`。

**代码执行**

1. 禁止 `eval` / `assert`（字符串模式）/ `create_function`；`preg_replace` 的 `/e` 修饰符在 PHP 7 已被移除。
2. 动态函数、动态包含、动态实例化，全部走白名单映射，不要黑名单。
3. 关闭 `allow_url_include`，设置 `open_basedir`，上传目录禁止解析 PHP。

两个版本可以直接对照看：`/rce/cmd-level1.php` ↔ `/fix/cmd-ping.php`，`/rce/code-level3.php` ↔ `/fix/code-include.php`。

## 常见问题

| 现象 | 原因 / 处理 |
| --- | --- |
| 命令执行关卡没有任何回显 | 小皮面板的 `disable_functions` 默认禁用 `system` / `exec` / `shell_exec`，到 PHP 设置里清空后重启 |
| 命令回显是乱码 | Windows 的 cmd.exe 用 GBK 输出，页面已内置 GBK→UTF-8 转码（`out_text()`）；若仍乱码请确认 `mbstring` 扩展已开启 |
| 域名查询关卡报 `DNS request timed out` | 离线环境下 `nslookup` 解析超时属正常，注入依然有效（看 whoami 那几行输出即可） |
| 8099 端口被占用 | 改 `start.bat` 里的端口，或直接 `php -S 127.0.0.1:8100 -t D:\codeing\php-vuln-lab` |
| 以站点方式访问，样式错乱 | 站点根目录必须指到 `D:\codeing\php-vuln-lab` 本身，不能指到它的上级目录 |
| 想在命令行里测 payload | `&` 在 URL 里要写成 `%26`，例如 `curl "http://127.0.0.1:8099/rce/cmd-level1.php?ip=127.0.0.1%20%26%20whoami"` |

## 实验后清理

练习写 webshell 类 payload 时，文件会落在站点目录下，实验结束请手动删除：

```bat
del /q D:\codeing\php-vuln-lab\shell.php
del /q D:\codeing\php-vuln-lab\logs\poc.txt
```

`logs/attack.log` 里可能含有 `<?php` 片段，如果想彻底清空，访问 `http://127.0.0.1:8099/logs.php?clear=1`。
