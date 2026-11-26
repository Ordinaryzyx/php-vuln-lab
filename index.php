<?php
/**
 * 靶场首页：四类漏洞入口 + 环境自检
 */

declare(strict_types=1);

require __DIR__ . '/config.php';

$groups = [
    [
        'id'    => 'rce-cmd',
        'name'  => '命令执行 · Command Injection',
        'desc'  => '用户输入被拼接进 shell 命令，system / exec / shell_exec 等函数不区分「数据」与「命令」。',
        'items' => [
            ['/rce/cmd-level1.php', 'L1 · Ping 检测（无过滤）', 'system() 直接拼接，最典型的注入入口', 'easy', '易'],
            ['/rce/cmd-level2.php', 'L2 · 域名查询（黑名单绕过）', '过滤了 ; && | ，但漏掉 & 与换行符', 'mid', '中'],
            ['/rce/cmd-level3.php', 'L3 · 任务提交（无回显盲执行）', '结果不返回页面，只能靠时间差或写文件验证', 'hard', '难'],
        ],
    ],
    [
        'id'    => 'rce-code',
        'name'  => '代码执行 · Code Injection',
        'desc'  => '用户输入被当作 PHP 代码解析执行：eval / 动态回调 / 文件包含，三条通往 RCE 的常见路径。',
        'items' => [
            ['/rce/code-level1.php', 'L1 · 在线计算器（eval）', 'eval 直接执行用户提交的任意 PHP 代码', 'easy', '易'],
            ['/rce/code-level2.php', 'L2 · 动态回调（call_user_func）', '函数名与参数全来自用户，等于任意函数调用', 'mid', '中'],
            ['/rce/code-level3.php', 'L3 · 模板切换（include 文件包含）', '包含路径可控，可读源码也可包含日志拿 shell', 'hard', '难'],
        ],
    ],
    [
        'id'    => 'upload',
        'name'  => '文件上传 · Unrestricted File Upload',
        'desc'  => '核心问题只有一句话：服务器能不能保证「用户传上来的文件」既不是可执行脚本、又不在可执行目录里。',
        'items' => [
            ['/upload/up-level1.php', 'L1 · 无任何校验', '前端不过滤、后端不检查，直接落盘', 'easy', '易'],
            ['/upload/up-level2.php', 'L2 · 只校验 Content-Type', 'Content-Type 由客户端发送，抓包即可伪造', 'easy', '易'],
            ['/upload/up-level3.php', 'L3 · 过滤只做一次', 'str_replace 删 php 只删一遍，双写 pphphp 就还原', 'mid', '中'],
            ['/upload/up-level4.php', 'L4 · 白名单 + 图片头校验', '传不上马，但当「图片马」传给文件包含关卡时就不一样了', 'hard', '难'],
        ],
    ],
    [
        'id'    => 'lfi',
        'name'  => '文件包含 · Local/Remote File Inclusion',
        'desc'  => 'include 一个路径可控的文件，等于让攻击者决定「执行哪个文件的代码」。',
        'items' => [
            ['/lfi/lfi-level1.php', 'L1 · 直接包含', 'page 参数原样进 include，可读任意文件', 'easy', '易'],
            ['/lfi/lfi-level2.php', 'L2 · 单次替换 ../', '只替换一次，....// 就能还原', 'mid', '中'],
            ['/lfi/lfi-level3.php', 'L3 · 固定前缀 uploads/', '不能穿越，但可以包含你刚上传的图片马', 'hard', '难'],
            ['/lfi/lfi-level4.php', 'L4 · 伪协议（php:// / data://）', '不需要落盘，直接从请求体或内联数据执行代码', 'hard', '难'],
        ],
    ],
];

$writable = is_writable(upload_dir()) ? '可写' : '不可写（需给 uploads 目录写权限）';
$total    = array_sum(array_map(static fn (array $g): int => count($g['items']), $groups));

lab_header('PHP Web 漏洞靶场', '四类入口 · ' . $total . ' 个递进关卡 + 5 组修复对照：从注入点识别到 getshell 的完整链路');
?>

<section class="card">
  <h2>运行环境</h2>
  <table class="tbl">
    <tr><th style="width:190px">PHP 版本</th><td><code><?= h(PHP_VERSION) ?></code>（<?= h(PHP_OS_FAMILY) ?>）</td></tr>
    <tr><th>站点根目录</th><td><code><?= h(LAB_ROOT) ?></code></td></tr>
    <tr><th>危险函数</th><td><code>system()</code> 已<?= function_exists('system') ? '可用' : '被禁用' ?> ·
        <code>exec()</code> 已<?= function_exists('exec') ? '可用' : '被禁用' ?> ·
        <code>shell_exec()</code> 已<?= function_exists('shell_exec') ? '可用' : '被禁用' ?>
        ——<?= function_exists('system') ? '命令执行关卡可以直接打' : '被 <code>disable_functions</code> 拦住了，命令关卡没有回显' ?></td></tr>
    <tr><th>上传大小限制</th><td><code>upload_max_filesize=<?= h((string) ini_get('upload_max_filesize')) ?></code> ·
        <code>post_max_size=<?= h((string) ini_get('post_max_size')) ?></code></td></tr>
    <tr><th>上传目录</th><td><code><?= h(UPLOAD_DIR) ?></code> —— <?= h($writable) ?> ·
        访问地址 <code><?= h(UPLOAD_URL) ?>/文件名</code></td></tr>
    <tr><th>远程包含</th><td><code>allow_url_include=<?= h(ini_get('allow_url_include') ? 'On' : 'Off') ?></code>
        <?= ini_get('allow_url_include') ? '' : '—— 影响包含 L4 的 <code>data://</code> 与 <code>php://input</code>，需要时临时打开' ?></td></tr>
    <tr><th>open_basedir</th><td><code><?= h(ini_get('open_basedir') ?: '(未设置)') ?></code>
        <?= ini_get('open_basedir') ? '—— 会限制包含/读取的文件范围' : '' ?></td></tr>
  </table>
  <p class="meta">提示：命令类 payload 因系统而异 —— Windows 用 <code>&amp;</code> 分隔命令，Linux/macOS 用 <code>;</code> 或 <code>|</code>；上传与包含关卡只依赖 PHP 本身。</p>
</section>

<?php foreach ($groups as $group): ?>
<section class="card" id="<?= h($group['id']) ?>">
  <h2><?= h($group['name']) ?></h2>
  <p class="sub" style="margin-bottom:14px"><?= h($group['desc']) ?></p>
  <div class="grid">
    <?php foreach ($group['items'] as [$url, $title, $desc, $cls, $label]): ?>
    <a class="item" href="<?= h($url) ?>">
      <h3><?= h($title) ?><span class="tag <?= h($cls) ?>"><?= h($label) ?></span></h3>
      <p><?= h($desc) ?></p>
    </a>
    <?php endforeach; ?>
  </div>
</section>
<?php endforeach; ?>

<section class="card">
  <h2>两条利用链（真正值得练的部分）</h2>
  <table class="tbl">
    <tr><th style="width:70px">链路</th><th>从「一个可控输入」到「可反复控制的入口」</th><th style="width:80px">解法</th></tr>
    <tr>
      <td><strong>链 A</strong></td><td>盲执行 → 写 webshell → 执行命令</td>
      <td><a href="/wp-rce.php#chain">Writeup</a></td>
    </tr>
    <tr>
      <td><strong>链 B</strong></td><td>上传图片马（L4）→ 文件包含加载它（L3）→ RCE</td>
      <td><a href="/wp-upload-lfi.php#chain">Writeup</a></td>
    </tr>
  </table>
  <p class="meta" style="margin-bottom:0">两条链的共同点：单看每个功能都「有防护」，串起来就是一个完整入口。</p>
</section>

<section class="card">
  <h2>通关手册</h2>
  <p class="sub" style="margin-bottom:0">
    <?= $total ?> 个关卡的完整解法、真实回显与原理分析：<a href="/wp.php">打开 Writeup 总览</a>，
    或直接看 <a href="/wp-rce.php">命令 / 代码执行</a>、<a href="/wp-upload-lfi.php">上传 / 包含</a>。
  </p>
</section>

<section class="card">
  <h2>修复对照</h2>
  <p class="sub" style="margin-bottom:0">
    每个漏洞点都对应一份安全实现：<a href="/fix/">前往修复对照</a>。
    命令执行靠「白名单校验 + <code>escapeshellarg()</code>」，代码执行靠「不 eval、不动态包含用户可控路径」，
    上传靠「白名单 + 内容校验 + 随机文件名 + 目录不可执行」，包含靠「键值映射 + 真实路径校验」。
  </p>
</section>

<?php lab_footer(); ?>
