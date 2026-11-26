<?php
/**
 * 安全版 · 文件包含修复示范
 * 对应漏洞关卡：/lfi/lfi-level1.php ~ lfi-level4.php
 *
 * 两条防线：
 *   1. 白名单映射：入参是「键」，路径由服务端决定（用户拿不到路径控制权）
 *   2. realpath 边界校验：解析真实路径，确认仍在允许目录内
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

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
    $file    = $pages[$key];
    $real    = realpath($file);
    $baseDir = realpath(__DIR__ . '/pages');

    if ($real === false || $baseDir === false || strpos($real, $baseDir) !== 0) {
        $rejected = '文件不在允许目录内，已拒绝';
    } else {
        ob_start();
        include $real;
        $output = (string) ob_get_clean();
    }
}

lab_header('修复对照 · 文件包含', '入参变成白名单键，路径由服务端决定，穿越与伪协议同时失效');
?>

<section class="card">
  <h2>安全实现</h2>
<pre class="code">$pages = [
    'about' => __DIR__ . '/pages/about.php',
    'help'  => __DIR__ . '/pages/help.php',
];

if (!isset($pages[$key])) {          // 1. 白名单映射：只认键，不认路径
    exit('非法页面标识');
}

$real = realpath($pages[$key]);      // 2. 边界校验：真实路径必须在 pages 内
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
    <a href="?page=<?= h(urlencode('php://filter/convert.base64-encode/resource=../config.php')) ?>">?page=php://filter/...</a> ·
    <a href="?page=<?= h(urlencode('data://text/plain,<?php phpinfo();?>')) ?>">?page=data://...</a>
  </p>
  <?php if ($rejected !== ''): ?>
  <p class="err">已拦截：<?= h($rejected) ?></p>
  <?php endif; ?>
  <pre class="out"><?= h($output === '' ? '（无输出）' : $output) ?></pre>
</section>

<section class="card">
  <h2>为什么这样就安全了</h2>
  <table class="tbl">
    <tr><th style="width:180px">攻击手法</th><th>修复后的结果</th></tr>
    <tr><td><code>../../config.php</code></td><td>不是合法键 → <code>isset()</code> 直接拒绝，路径从未参与拼接</td></tr>
    <tr><td><code>....//config.php</code></td><td>同上，连过滤逻辑都不需要了</td></tr>
    <tr><td><code>php://filter/...</code></td><td>不在映射表里，无法进入 include</td></tr>
    <tr><td><code>data://</code> / 远程文件</td><td>同上；再叠加 <code>allow_url_include=Off</code> 双保险</td></tr>
    <tr><td>图片马（uploads 内文件）</td><td>路径不可控，攻击者无法让 include 指向自己上传的文件</td></tr>
  </table>
  <p class="meta">
    额外加固：<code>open_basedir</code> 限制可读目录、<code>allow_url_include=Off</code>、
    上传目录不可执行 —— 三层叠加后，单个功能被绕过也不至于直接 RCE。
  </p>
</section>

<p class="meta"><a href="/lfi/lfi-level1.php">← 回到包含关卡</a> · <a href="/fix/">修复对照目录</a></p>

<?php lab_footer(); ?>
