<?php
/**
 * 安全版 · 文件包含修复示范
 * 对应漏洞关卡：/rce/code-level3.php
 *
 * 核心思路：入参只是「键」，真正的路径由服务端决定，用户拿不到路径的控制权。
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

// 白名单映射：键 => 服务端固定路径（绝对路径，避免相对路径穿越）
$pages = [
    'about' => __DIR__ . '/pages/about.php',
    'help'  => __DIR__ . '/pages/help.php',
];

$key      = (string) ($_GET['page'] ?? 'about');
$output   = '';
$rejected = '';

if (!isset($pages[$key])) {
    $rejected = '非法页面标识：' . $key . '（只允许 about / help）';
} else {
    $file = $pages[$key];

    // 双保险：解析真实路径，确认它仍在 pages 目录内
    $real     = realpath($file);
    $baseDir  = realpath(__DIR__ . '/pages');

    if ($real === false || $baseDir === false || strpos($real, $baseDir) !== 0) {
        $rejected = '文件不在允许的目录内，已拒绝';
    } else {
        ob_start();
        include $real;
        $output = (string) ob_get_clean();
    }
}

lab_header('修复对照 · 文件包含', '入参变成白名单键，路径由服务端决定，路径穿越与伪协议同时失效');
?>

<section class="card">
  <h2>安全实现</h2>
<pre class="code">$pages = [
    'about' => __DIR__ . '/pages/about.php',
    'help'  => __DIR__ . '/pages/help.php',
];

if (!isset($pages[$key])) {
    exit('非法页面标识');
}

// 双保险：真实路径必须在 pages 目录内
$real = realpath($pages[$key]);
if (strpos($real, realpath(__DIR__ . '/pages')) !== 0) {
    exit('拒绝包含');
}
include $real;</pre>
</section>

<section class="card">
  <h2>试一试</h2>
  <p class="meta" style="margin-bottom:12px">
    <a href="?page=about">?page=about</a> ·
    <a href="?page=help">?page=help</a> ·
    <a href="?page=../../config.php">?page=../../config.php</a> ·
    <a href="?page=php://filter/convert.base64-encode/resource=../config.php">?page=php://filter/...</a>
  </p>
  <?php if ($rejected !== ''): ?>
  <p class="err">已拦截：<?= h($rejected) ?></p>
  <?php endif; ?>
  <pre class="out"><?= h($output === '' ? '（无输出）' : $output) ?></pre>
</section>

<section class="card">
  <h2>为什么这样就安全了</h2>
  <table class="tbl">
    <tr><th style="width:170px">攻击手法</th><th>修复后结果</th></tr>
    <tr><td><code>../../config.php</code></td><td>不是合法键 → <code>isset()</code> 直接拒绝</td></tr>
    <tr><td><code>php://filter/...</code></td><td>伪协议不在映射表里，无法进入 include</td></tr>
    <tr><td><code>/etc/passwd</code> 绝对路径</td><td>同上，且 realpath 校验会挡住越界</td></tr>
    <tr><td>包含日志拿 shell</td><td>路径不可控，日志永远不会被 include</td></tr>
  </table>
  <p class="meta">
    额外加固：<code>open_basedir</code> 限制可访问目录、<code>allow_url_include=Off</code> 关闭远程包含、
    上传目录禁止 PHP 解析（<code>php_flag engine off</code>）。
  </p>
</section>

<p class="meta"><a href="/rce/code-level3.php">← 回到漏洞关卡</a> · <a href="/fix/">修复对照目录</a></p>

<?php lab_footer(); ?>
