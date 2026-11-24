<?php
/**
 * 修复对照目录：每个漏洞点对应的安全实现
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$items = [
    ['/fix/cmd-ping.php', '命令执行修复', '白名单正则 + escapeshellarg() 双保险', '对应关卡 L1 / L2 / L3'],
    ['/fix/code-eval.php', 'eval / 动态回调修复', '结构化解析替代 eval，回调函数收敛为白名单', '对应关卡 代码执行 L1 / L2'],
    ['/fix/code-include.php', '文件包含修复', '入参变白名单键 + realpath 边界校验', '对应关卡 代码执行 L3'],
];

lab_header('修复对照', '漏洞版与安全版并排看：同样一个功能，改哪几行就能堵住漏洞');
?>

<section class="card">
  <div class="grid">
    <?php foreach ($items as [$url, $title, $desc, $scope]): ?>
    <a class="item" href="<?= h($url) ?>">
      <h3><?= h($title) ?></h3>
      <p><?= h($desc) ?></p>
      <p class="meta" style="margin-top:8px"><?= h($scope) ?></p>
    </a>
    <?php endforeach; ?>
  </div>
</section>

<section class="card">
  <h2>命令执行防御清单</h2>
  <ul class="hint-body" style="margin:0">
    <li>能不用 shell 就不用：探测连通性用 <code>fsockopen</code> / <code>curl</code>，别去调 <code>ping</code>。</li>
    <li>必须调用时，参数一律 <code>escapeshellarg()</code>，不要手动拼引号。</li>
    <li>输入先做白名单校验（IP、域名、文件名各有明确字符集）。</li>
    <li>禁用 <code>system</code> / <code>exec</code> / <code>shell_exec</code> / <code>passthru</code> / <code>popen</code> / <code>proc_open</code> 等函数。</li>
    <li>Web 进程用低权限账户运行，避免一条 <code>whoami</code> 变成 <code>root</code>。</li>
  </ul>
</section>

<section class="card">
  <h2>代码执行防御清单</h2>
  <ul class="hint-body" style="margin:0">
    <li>禁止 <code>eval</code>、<code>assert</code>（字符串模式）、<code>create_function</code>、<code>preg_replace</code> 的 <code>/e</code> 修饰符（PHP 7 起已移除）。</li>
    <li>动态调用函数、动态包含文件、动态实例化类，全部走白名单映射。</li>
    <li><code>unserialize()</code> 只反序列化可信数据，优先用 JSON。</li>
    <li>关闭 <code>allow_url_include</code>，设置 <code>open_basedir</code>，上传目录禁止解析 PHP。</li>
  </ul>
</section>

<p class="meta"><a href="/">← 返回首页</a></p>

<?php lab_footer(); ?>
