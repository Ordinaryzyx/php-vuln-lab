<?php
/**
 * 修复对照目录：四类漏洞各自的安全实现
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$items = [
    ['/fix/cmd-ping.php', '命令执行修复', '白名单正则 + escapeshellarg() 双保险', '对应关卡 命令执行 L1 / L2 / L3'],
    ['/fix/code-eval.php', 'eval / 动态回调修复', '结构化解析替代 eval，回调函数收敛为白名单', '对应关卡 代码执行 L1 / L2'],
    ['/fix/code-include.php', '文件包含修复（RCE 场景）', '入参变白名单键 + realpath 边界校验', '对应关卡 代码执行 L3'],
    ['/fix/upload.php', '文件上传修复', '后缀白名单 + finfo 真实类型 + 随机文件名 + 目录不可执行', '对应关卡 上传 L1 ~ L4'],
    ['/fix/include.php', '文件包含修复（LFI 场景）', '入参变白名单键 + realpath 边界校验', '对应关卡 包含 L1 ~ L4'],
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

<section class="card">
  <h2>文件上传防御清单</h2>
  <ul class="hint-body" style="margin:0">
    <li>后缀走<strong>白名单映射</strong>（<code>['jpg' =&gt; 'image/jpeg']</code>），不要用黑名单。</li>
    <li>类型判断用服务端读字节的 <code>finfo_file()</code> / <code>getimagesize()</code>，永远不要相信 <code>$_FILES['type']</code>。</li>
    <li>文件名由服务端生成（UUID / 随机串），只保留白名单后缀，不用用户原名。</li>
    <li><strong>上传目录禁止解析 PHP</strong>，且尽量与站点主目录分离、走独立域名或对象存储。</li>
    <li>限制大小与数量，图片做二次处理（重新编码）能顺带洗掉图片马里藏的代码。</li>
  </ul>
</section>

<section class="card">
  <h2>文件包含防御清单</h2>
  <ul class="hint-body" style="margin:0">
    <li>不把用户输入当路径：用<strong>白名单映射</strong>（键 → 固定路径），或干脆用路由表。</li>
    <li>必须动态拼接时，<code>realpath()</code> 后校验前缀，确认仍在允许目录内。</li>
    <li><code>allow_url_include=Off</code>（默认值，务必保持），<code>allow_url_fopen</code> 按需关闭。</li>
    <li>设置 <code>open_basedir</code>，把可读范围压到业务目录。</li>
    <li>日志、缓存、上传目录不要放在能被执行/被包含的位置。</li>
  </ul>
</section>

<section class="card">
  <h2>为什么「上传 + 包含」总是成对出现</h2>
  <p class="sub" style="margin-bottom:0">
    上传提供「内容可控的文件」，包含提供「执行任意文件的能力」。
    审计时如果只盯着单个功能，很容易得出「上传有白名单，没问题」「包含有前缀，没问题」的结论；
    真正要看的是<strong>两者之间的连接</strong>：上传目录能不能被 include 到。
  </p>
</section>

<p class="meta"><a href="/">← 返回首页</a></p>

<?php lab_footer(); ?>
