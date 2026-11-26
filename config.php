<?php
/**
 * PHP Web 漏洞靶场 · 公共配置与页面框架
 *
 * 覆盖四类最常见的 Web 漏洞入口：
 *   命令执行 / 代码执行（rce/）  文件上传 / 文件包含（upload/、lfi/）
 *
 * 安全声明：本项目故意保留真实可利用的漏洞代码，仅供本地隔离环境教学演示。
 * 请勿部署到公网，请勿用于任何未授权的测试。
 */

declare(strict_types=1);

const LAB_ROOT   = __DIR__;
const LAB_WIN    = PHP_OS_FAMILY === 'Windows';
const UPLOAD_DIR = LAB_ROOT . '/uploads';
const UPLOAD_URL = '/uploads';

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
 * 命令回显 / 文件内容转码：Windows 的 cmd.exe 与部分文本文件是 GBK(cp936)，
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

/** 确保上传目录存在且可写 */
function upload_dir(): string
{
    if (!is_dir(UPLOAD_DIR)) {
        @mkdir(UPLOAD_DIR, 0777, true);
    }
    return UPLOAD_DIR;
}

/** 取原始文件名（只保留 basename，避免越级写入覆盖项目文件） */
function upload_basename(array $file): string
{
    return basename(str_replace('\\', '/', (string) ($file['name'] ?? '')));
}

/**
 * 保存上传文件，返回 [是否成功, 消息, 相对 URL]
 * $saveName 可以带后缀处理结果，最终仍会做一次 basename 兜底
 */
function store_upload(array $file, string $saveName): array
{
    $dir  = upload_dir();
    $name = basename(str_replace('\\', '/', $saveName));
    $path = $dir . '/' . $name;

    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        return [false, '上传失败：' . upload_error_text((int) $file['error']), ''];
    }

    if (!move_uploaded_file((string) $file['tmp_name'], $path)) {
        return [false, 'move_uploaded_file 失败：目录不可写或文件名非法', ''];
    }

    return [true, '已保存到 ' . $path, UPLOAD_URL . '/' . rawurlencode($name)];
}

function upload_error_text(int $code): string
{
    return [
        UPLOAD_ERR_INI_SIZE   => '超过 upload_max_filesize',
        UPLOAD_ERR_FORM_SIZE  => '超过表单 MAX_FILE_SIZE',
        UPLOAD_ERR_PARTIAL    => '只上传了一部分',
        UPLOAD_ERR_NO_FILE    => '没有选择文件',
        UPLOAD_ERR_NO_TMP_DIR => '缺少临时目录',
        UPLOAD_ERR_CANT_WRITE => '写入磁盘失败',
        UPLOAD_ERR_EXTENSION  => '被扩展中断',
    ][$code] ?? ('未知错误 ' . $code);
}

/**
 * 判断上传后的文件是否会被 PHP 解析，返回 [能否执行, 说明]
 * 说明：只有 .php 在所有环境下都会解析；其余后缀取决于 Web 服务器的解析配置。
 */
function parse_hint(string $filename): array
{
    $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

    if ($ext === 'php') {
        return [true, '<code>.php</code> 一定会被 PHP 解析'];
    }
    if (in_array($ext, ['phtml', 'php3', 'php4', 'php5', 'pht', 'phar'], true)) {
        return [false, '<code>.' . h($ext) . '</code> 需要服务器配置 <code>AddHandler/SetHandler</code> 才会解析，本机默认不解析'];
    }
    if ($ext === '') {
        return [false, '文件没有后缀（Windows 下尾点/尾空格会被自动去掉，可能变回 <code>.php</code>）'];
    }
    return [false, '<code>.' . h($ext) . '</code> 不会被 PHP 解析，只能当静态文件访问'];
}

function lab_header(string $title, string $subtitle = ''): void
{
    ?>
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><?= h($title) ?> · PHP Web 漏洞靶场</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
<header class="topbar">
  <div class="wrap">
    <a class="brand" href="/">Web<span>Vuln</span>Lab</a>
    <nav>
      <a href="/">首页</a>
      <a href="/rce/cmd-level1.php">命令执行</a>
      <a href="/rce/code-level1.php">代码执行</a>
      <a href="/upload/up-level1.php">文件上传</a>
      <a href="/lfi/lfi-level1.php">文件包含</a>
      <a href="/fix/">修复对照</a>
      <a href="/wp.php">Writeup</a>
      <a href="/logs.php">日志</a>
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
  PHP <?= h(PHP_VERSION) ?> · <?= h(PHP_OS_FAMILY) ?> · 上传目录：<code>uploads/</code> · 执行记录：<code>logs/attack.log</code>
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

/** 上传结果卡片 */
function upload_card(array $result, string $savedName = ''): void
{
    [$ok, $msg, $url] = $result;
    ?>
<section class="card">
  <h2>上传结果</h2>
  <?php if (!$ok): ?>
  <p class="err"><?= h($msg) ?></p>
  <?php else: ?>
  <p class="ok">✔ <?= h($msg) ?></p>
  <table class="tbl">
    <tr><th style="width:130px">访问地址</th><td><a href="<?= h($url) ?>" target="_blank"><?= h($url) ?></a></td></tr>
    <tr><th>磁盘路径</th><td><code><?= h(UPLOAD_DIR . DIRECTORY_SEPARATOR . $savedName) ?></code></td></tr>
    <?php [$canRun, $why] = parse_hint($savedName); ?>
    <tr><th>能否执行</th><td><?= $canRun ? '<span class="ok">可以 —— 直接访问就能执行</span>' : $why ?></td></tr>
  </table>
  <?php endif; ?>
</section>
    <?php
}
