<?php
/**
 * 命令执行 · Level 1：system() 直接拼接，无任何过滤
 * 场景：主机面板上的「网络连通性检测」小工具
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$ip     = (string) ($_GET['ip'] ?? '');
$cmd    = '';
$output = '';
$code   = 0;

if ($ip !== '') {
    // ================== 漏洞点 ==================
    // 用户输入未经任何处理直接拼接进 shell 命令。
    // shell 会把 ; & | && || 换行 等视为命令分隔符，于是 data 变成了 code。
    // ============================================
    $cmd = ping_prefix() . $ip;

    ob_start();
    system($cmd . ' 2>&1', $code);
    $output = out_text((string) ob_get_clean());

    lab_log('CMDI-L1', $cmd, $output);
}

lab_header('命令执行 · Level 1：无过滤拼接', '场景：运维面板的 Ping 检测功能，用户输入直接拼进 system()');
?>

<section class="card">
  <h2>漏洞代码</h2>
<pre class="code">$ip  = $_GET['ip'];
$cmd = '<?= h(ping_prefix()) ?>' . $ip;   // ← 用户输入直接拼接
system($cmd . ' 2>&1');</pre>
  <p class="meta">本关卡命令前缀按当前系统自动生成：<code><?= h(ping_prefix()) ?></code></p>
</section>

<section class="card">
  <h2>功能入口</h2>
  <form method="get" class="form">
    <label for="ip">目标 IP / 域名</label>
    <div class="row">
      <input id="ip" type="text" name="ip" value="<?= h($ip) ?>" placeholder="127.0.0.1" autocomplete="off">
      <button type="submit">执行 Ping</button>
    </div>
  </form>
</section>

<?php if ($output !== ''): ?>
<section class="card">
  <h2>命令回显</h2>
  <pre class="out"><?= h($output) ?></pre>
  <p class="meta">实际执行的命令：<code><?= h($cmd) ?></code> · 退出码：<?= (int) $code ?></p>
</section>
<?php endif; ?>

<?php
lab_hint(<<<'HTML'
<p>在输入框里试试把「命令」拼在 IP 后面，观察回显变化：</p>
<table class="tbl">
  <tr><th style="width:130px">系统</th><th>payload</th><th>说明</th></tr>
  <tr><td>Windows</td><td><code>127.0.0.1 &amp; whoami</code></td><td>最基本的命令拼接</td></tr>
  <tr><td>Windows</td><td><code>127.0.0.1 &amp;&amp; dir C:\</code></td><td>逻辑与，ping 成功后才执行</td></tr>
  <tr><td>Linux / macOS</td><td><code>127.0.0.1; whoami</code></td><td>分号顺序执行</td></tr>
  <tr><td>Linux / macOS</td><td><code>127.0.0.1 | id</code></td><td>管道，前一条命令的输出被丢弃</td></tr>
  <tr><td>通用</td><td><code>127.0.0.1 &amp; ping -n 1 127.0.0.1</code></td><td>多条命令串联</td></tr>
</table>
<p>进阶：把 whoami 换成 <code>ipconfig</code> / <code>ifconfig</code>、<code>net user</code> / <code>cat /etc/passwd</code>，就是在做信息收集。</p>
HTML);
?>

<section class="card">
  <h2>思考</h2>
  <p class="sub" style="margin-bottom:0">
    Ping 功能的本意是「检查某个主机通不通」，它的参数本质上是一个<strong>数据</strong>。
    一旦这个数据被拼进命令行，它就有了<strong>代码</strong>的身份 —— 这就是命令注入的本质。
    修复思路见 <a href="/fix/cmd-ping.php">修复对照 · 命令执行</a>。
  </p>
</section>

<?php lab_footer(); ?>
