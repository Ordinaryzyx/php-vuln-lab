<?php
/**
 * PHP 漏洞靶场 · 公共配置与页面框架
 *
 * 安全声明：本项目故意保留命令执行 / 代码执行漏洞，仅供本地隔离环境教学演示。
 * 请勿部署到公网，请勿用于任何未授权的测试。
 */

declare(strict_types=1);

const LAB_ROOT = __DIR__;
const LAB_WIN  = PHP_OS_FAMILY === 'Windows';

/** 输出任何用户输入到页面时都必须经过它 */
function h($value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** 把 payload 与执行结果写入 logs/attack.log，方便课堂复盘 */
function lab_log(string $type, string $payload, string $result = ''): void
{
    $dir = LAB_ROOT . '/logs';
    if (!is_dir($dir)) {
        @mkdir($dir, 0777, true);
    }

    $squash = static fn (string $s): string => trim(preg_replace('/\s+/', ' ', $s) ?? '');
    $line = sprintf(
        "[%s] %-10s payload=%s | result=%s\n",
        date('Y-m-d H:i:s'),
        $type,
        $squash($payload),
        mb_substr($squash($result), 0, 200)
    );

    @file_put_contents($dir . '/attack.log', $line, FILE_APPEND | LOCK_EX);
}

/** 当前系统对应的 ping 参数（Windows 用 -n，其他用 -c） */
function ping_prefix(): string
{
    return LAB_WIN ? 'ping -n 2 ' : 'ping -c 2 ';
}

/**
 * 命令回显转码：Windows 的 cmd.exe 默认用 GBK(cp936) 输出，
 * 直接塞进 UTF-8 页面会变乱码，这里做一次兜底转换。
 */
function out_text(string $raw): string
{
    if ($raw === '' || !LAB_WIN) {
        return $raw;
    }

    // 已经是合法 UTF-8 就原样返回
    if (@preg_match('//u', $raw) === 1) {
        return $raw;
    }

    return (string) @mb_convert_encoding($raw, 'UTF-8', 'GB18030');
}

function lab_header(string $title, string $subtitle = ''): void
{
    ?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= h($title) ?> · PHP 漏洞靶场</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<header class="topbar">
  <div class="wrap">
    <a class="brand" href="/">PHP<span>Vuln</span>Lab</a>
    <nav>
      <a href="/">首页</a>
      <a href="/rce/cmd-level1.php">命令执行</a>
      <a href="/rce/code-level1.php">代码执行</a>
      <a href="/fix/">修复对照</a>
      <a href="/wp.php">Writeup</a>
      <a href="/logs.php">执行日志</a>
    </nav>
  </div>
</header>
<main class="wrap">
  <div class="alert">⚠️ 本页面包含<strong>真实可利用</strong>的漏洞代码，仅限本地隔离环境学习，禁止部署到公网或用于未授权测试。</div>
  <h1><?= h($title) ?></h1>
  <?php if ($subtitle !== ''): ?>
  <p class="sub"><?= h($subtitle) ?></p>
  <?php endif; ?>
    <?php
}

function lab_footer(): void
{
    ?>
</main>
<footer class="wrap foot">
  PHP <?= h(PHP_VERSION) ?> · <?= h(PHP_OS_FAMILY) ?> · 执行记录：<code>logs/attack.log</code>
</footer>
</body>
</html>
    <?php
}

/** 可折叠通关提示，$html 为可信的静态标记 */
function lab_hint(string $html): void
{
    echo '<details class="hint"><summary>通关思路与关键 payload（点击展开）</summary>';
    echo '<div class="hint-body">' . $html . '</div></details>';
}
