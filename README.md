# PHP Web 漏洞靶场

一个**四类 Web 漏洞**的教学靶场，用原生 PHP 8 写成，无框架、无数据库、无依赖：下载即跑。

覆盖 **命令执行 / 代码执行 / 文件上传 / 文件包含** 四条最常见通往 RCE 的路径，共 **14 个递进关卡 + 5 组修复对照 + 站内 Writeup**。

> ⚠️ 本项目**故意包含真实可利用的漏洞代码**，仅供本地隔离环境学习与授权测试。
> 请勿部署到公网，请勿用于任何未授权的测试。

## 界面预览

首页：四类关卡 + 环境自检 + 两条利用链

![首页](docs/preview-home.png)

命令执行关卡（`whoami` 回显已做 GBK→UTF-8 转码，Windows 下不会乱码）

![命令执行 L1](docs/preview-rce.png)

文件上传 L4（白名单 + `getimagesize()`，单关打不动）

![文件上传 L4](docs/preview-upload.png)

文件包含 L3 加载图片马：前面是 JPEG 二进制、末尾的命令回显照常输出

![文件包含 L3](docs/preview-lfi.png)

## 为什么把四类放在一个靶场里

它们看起来是四个漏洞，其实是同一个错误的四种表现形式：**用户可控的数据被送进了「有特殊含义的位置」**。

| 类别 | 数据流 | 危险 sink |
| --- | --- | --- |
| 命令执行 | 用户输入 → 拼进命令行字符串 | `system` / `exec` / `shell_exec` |
| 代码执行 | 用户输入 → 当作 PHP 代码解析 | `eval` / `call_user_func` / 动态 `include` |
| 文件上传 | 用户文件 → 落到可执行目录且后缀可控 | `move_uploaded_file` + 不校验 |
| 文件包含 | 用户输入 → 决定 include 哪个文件 | `include` / `require` |

放在一起的价值在于**两条利用链**：一条从盲执行写 webshell（命令执行 L3 → getshell），一条从上传图片马到包含加载（上传 L4 + 包含 L3）。单看每个功能都「有防护」，串起来就是完整入口 —— 这是审计时最容易漏掉的部分。

## 关卡一览

### 命令执行（`rce/cmd-level*.php`）

| 关卡 | 漏洞点 | 演示 payload（Windows） |
| --- | --- | --- |
| L1 | `system('ping ' . $_GET['ip'])` 完全无过滤 | `127.0.0.1 & whoami` |
| L2 | 黑名单删了 `;` `&&` `\|`，漏掉单个 `&` | `127.0.0.1 & whoami` |
| L3 | `exec()` 输出被丢弃（无回显盲执行） | `127.0.0.1 & ping -n 6 127.0.0.1` 看耗时 |

### 代码执行（`rce/code-level*.php`）

| 关卡 | 漏洞点 | 演示 payload |
| --- | --- | --- |
| L1 | `eval('echo ' . $code . ';')` | `1;system('whoami')` |
| L2 | `call_user_func($_GET['fn'], $arg)` | `fn=system&arg=whoami` |
| L3 | `include $_GET['page']` | `php://filter/convert.base64-encode/resource=../config.php` |

### 文件上传（`upload/up-level*.php`）

| 关卡 | 漏洞点 | 打法 |
| --- | --- | --- |
| L1 | 后缀 / 类型 / 内容全不校验 | 直接传 `shell.php` → `/uploads/shell.php?c=whoami` |
| L2 | 只信 `$_FILES['type']` | `curl -F "file=@shell.php;filename=l2.php;type=image/png"` |
| L3 | `str_replace('php','')` 只删一次 | 双写 `l3.pphphp` → 过滤后变 `l3.php` |
| L4 | 白名单 + `getimagesize()` | 传图片马 `poc.jpg`（真 JPEG + 尾部 PHP），单关打不动 |

### 文件包含（`lfi/lfi-level*.php`）

| 关卡 | 漏洞点 | 打法 |
| --- | --- | --- |
| L1 | 直接 `include` | `../logs/attack.log`、`C:/Windows/win.ini`、`php://filter` |
| L2 | `str_replace('../','')` 只替换一次 | `....//` 双写、Windows 反斜杠 `..\` |
| L3 | `basename()` + 固定前缀 `uploads/` | 包含上传 L4 得到的图片马 → 回显 `DELL` |
| L4 | `include($_GET['url'])` 无过滤 | `php://filter` 可用；`data://` / `php://input` 需 `allow_url_include=On` |

### 修复对照（`fix/`）

| 文件 | 对应关卡 | 关键手段 |
| --- | --- | --- |
| `cmd-ping.php` | 命令执行 L1~L3 | 白名单正则 + `escapeshellarg()` |
| `code-eval.php` | 代码执行 L1~L2 | 结构化解析替代 eval、回调白名单 |
| `code-include.php` | 代码执行 L3 | 白名单键 + `realpath()` 边界校验 |
| `upload.php` | 上传 L1~L4 | 后缀白名单 + `finfo_file()` + 随机名 + 目录不可执行 |
| `include.php` | 包含 L1~L4 | 白名单键 + `realpath()` 边界校验 |

## 启动

### 方式一：`start.bat`（推荐）

双击 `start.bat`，访问 <http://127.0.0.1:8099>。脚本里已写好小皮面板 PHP 8.2.9 的绝对路径，路径不同请自行修改。

### 方式二：小皮面板建站

- 网站根目录填本项目目录
- PHP 选 8.2
- ⚠️ 小皮默认 `disable_functions` 禁用了 `system` / `exec` / `shell_exec`，**不清空的话命令执行关卡没有回显**（首页的「运行环境」会直接告诉你当前是否可用）
- 包含 L4 的 `data://` / `php://input` 需要 `allow_url_include=On`（默认 Off 是安全的，做实验时临时开）

## 目录结构

```
php-web-vuln-lab/
├── index.php                  # 首页：四类关卡导航 + 环境自检
├── config.php                 # 公共框架：页面头尾、日志、上传辅助、跨平台适配
├── logs.php                   # 执行日志 + 上传目录内容
├── wp.php                     # Writeup 总览（共同模型 / 两条链 / 方法论 / 通用防御）
├── wp-rce.php                 # Writeup 专题：命令执行 / 代码执行（6 关）
├── wp-upload-lfi.php          # Writeup 专题：文件上传 / 文件包含（8 关）
├── start.bat                  # 一键启动（PHP 8.2 / 8099）
├── rce/                       # 命令执行 3 关 + 代码执行 3 关
│   └── pages/                 # 供包含关卡使用的静态页面
├── upload/                    # 文件上传 4 关
├── lfi/                       # 文件包含 4 关
│   └── pages/
├── fix/                       # 5 个安全实现 + 共用 pages/
├── uploads/                   # 上传落地目录（.gitkeep 占位）
├── assets/style.css           # 全站样式
├── docs/demo.jpg              # 图片马素材（真 JPEG）
└── logs/attack.log            # 运行时生成，记录全部 payload
```

## 实验后清理

```bat
del /q uploads\* 2>nul
del /q logs\attack.log 2>nul
del /q shell.php 2>nul
```

`logs.php` 页面上也有一键清空日志的入口，并会列出 `uploads/` 当前文件。

## 与之前两个独立靶场的关系

本项目由两个独立靶场合并而来：

| 原项目 | 对应目录 |
| --- | --- |
| `php-vuln-lab`（命令执行 / 代码执行） | `rce/` + 三个 fix |
| `php-upload-lfi-lab`（文件上传 / 文件包含） | `upload/` + `lfi/` + 两个 fix |

合并做的是**收公共层**而不是拼目录：两边原本各有一份 `config.php`（`h()` / `lab_log()` / `out_text()` / `lab_header()` 完全同构）、各有一份 `index.php` / `logs.php` / `wp.php` / `start.bat`。现在公共函数取并集、导航统一为八项、端口统一 8099、Writeup 拆成「总览 + 两个专题」。关卡代码本身**一行未改**，只把 `upload/up-level4.php` 里一处指向 `/wp.php#chain` 的链接改成了专题页。

## 环境要求

- PHP 8.0+（在 8.2.9 / Windows 实测；无框架、无 Composer 依赖）
- 需要 `mbstring`（日志转码），上传关卡可选 `fileinfo` / `gd`（首页与上传页会显示实际可用性）
- 跨平台：Windows 用 `&` 分隔命令，Linux/macOS 用 `;` 或 `|`，页面里的 payload 会按当前系统自动生成
