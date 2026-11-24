<?php
/**
 * 安全版 · 命令执行修复示范
 * 对应漏洞关卡：/rce/cmd-level1.php、/rce/cmd-level2.php、/rce/cmd-level3.php
 *
 * 两条防线：
 *   1. 输入白名单校验：只接受 IP / 域名合法字符（挡掉所有 shell 元字符）
 *   2. escapeshellarg()：即使校验被绕过，参数也会被当作单个字符串传递
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$ip     = (string) ($_GET['ip'] ?? '');
$cmd    = '';
$output = '';
$error  = '';
$code   = 0;

if ($ip !== '') {
    // 第一道防线：白名单
    if (!preg_match('/^[A-Za-z0-9.\-]{1,64}$/', $ip)) {
        $error = '非法输入：只允许字母、数字、点、连字符，长度 1-64。'
               . '注意 payload <code>' . h($ip) . '</code> 连第一道校验都过不了。';
    } else {
        // 第二道防线：转义（不依赖上一步是否完美）
        $cmd = ping_prefix() . escapeshellarg($ip);

        ob_start();
        system($cmd . ' 2>&1', $code);
        $output = out_text((string) ob_get_clean());
    }
}

lab_header('修复对照 · 命令执行', '同样的 Ping 功能，加上白名单校验与 escapeshellarg 之后无法再注入');
?>

<section class="card">
  <h2>安全实现</h2>
<pre class="code">$ip = (string) $_GET['ip'];

// 1. 白名单：只允许 IP / 域名字符
if (!preg_match('/^[A-Za-z0-9.\-]{1,64}$/', $ip)) {
    exit('非法输入');
}

// 2. 转义：交给 shell 的永远是「一个参数」，不是一段命令
$cmd = '<?= h(ping_prefix()) ?>' . escapeshellarg($ip);
system($cmd . ' 2>&1');</pre>
</section>

<section class="card">
  <h2>试一试</h2>
  <form method="get" class="form">
    <label for="ip">目标 IP / 域名（可用漏洞关卡里的 payload 攻击这里）</label>
    <div class="row">
      <input id="ip" type="text" name="ip" value="<?= h($ip) ?>" placeholder="127.0.0.1 或 127.0.0.1 &amp; whoami" autocomplete="off">
      <button type="submit">执行 Ping</button>
    </div>
  </form>
</section>

<?php if ($error !== ''): ?>
<section class="card">
  <h2>已拦截</h2>
  <p class="err"><?= $error ?></p>
</section>
<?php endif; ?>

<?php if ($output !== ''): ?>
<section class="card">
  <h2>命令回显</h2>
  <pre class="out"><?= h($output) ?></pre>
  <p class="meta">实际执行的命令：<code><?= h($cmd) ?></code> · 退出码：<?= (int) $code ?></p>
</section>
<?php endif; ?>

<section class="card">
  <h2>为什么这样就安全了</h2>
  <table class="tbl">
    <tr><th style="width:180px">防线</th><th>作用</th><th>被绕过会怎样</th></tr>
    <tr><td>白名单正则</td><td>输入里出现 <code>;</code> <code>&amp;</code> <code>|</code> <code>$</code> 等一律拒绝</td><td>正则写漏 → 靠第二道防线</td></tr>
    <tr><td><code>escapeshellarg()</code></td><td>把参数包成单个 shell 单词，元字符失去语法意义</td><td>几乎不可绕过（Windows 下对 <code>%</code> 仍需额外注意）</td></tr>
  </table>
  <p class="meta">
    更彻底的做法：不用 shell。例如用 <code>filter_var($ip, FILTER_VALIDATE_IP)</code> 校验后，
    改用 <code>fsockopen()</code> / <code>curl</code> 做连通性检测，从根上消除命令注入面。
  </p>
</section>

<p class="meta"><a href="/rce/cmd-level1.php">← 回到漏洞关卡</a> · <a href="/fix/">修复对照目录</a></p>

<?php lab_footer(); ?>
