<?php
/**
 * 靶场首页：关卡导航
 */

declare(strict_types=1);

require __DIR__ . '/config.php';

$groups = [
    [
        'name' => '命令执行 · Command Injection',
        'desc' => '用户输入被拼接进 shell 命令，system / exec / shell_exec 等函数不区分「数据」与「命令」。',
        'items' => [
            ['/rce/cmd-level1.php', 'L1 · Ping 检测（无过滤）', 'system() 直接拼接，最典型的注入入口', 'easy', '易'],
            ['/rce/cmd-level2.php', 'L2 · 域名查询（黑名单绕过）', '过滤了 ; && | ，但漏掉 & 与换行符', 'mid', '中'],
            ['/rce/cmd-level3.php', 'L3 · 任务提交（无回显盲执行）', '结果不返回页面，只能靠时间差或写文件验证', 'hard', '难'],
        ],
    ],
    [
        'name' => '代码执行 · Code Injection',
        'desc' => '用户输入被当作 PHP 代码解析执行：eval / 动态回调 / 文件包含，三条通往 RCE 的常见路径。',
        'items' => [
            ['/rce/code-level1.php', 'L1 · 在线计算器（eval）', 'eval 直接执行用户提交的任意 PHP 代码', 'easy', '易'],
            ['/rce/code-level2.php', 'L2 · 动态回调（call_user_func）', '函数名与参数全来自用户，等于任意函数调用', 'mid', '中'],
            ['/rce/code-level3.php', 'L3 · 模板切换（include 文件包含）', '包含路径可控，可读源码也可包含日志拿 shell', 'hard', '难'],
        ],
    ],
];

lab_header('PHP 命令执行 / 代码执行 漏洞靶场', '本地教学用靶场：6 个递进关卡 + 3 组修复对照，覆盖从注入点识别到 getshell 的完整链路');
?>

<section class="card">
  <h2>运行环境</h2>
  <table class="tbl">
    <tr><th style="width:180px">PHP 版本</th><td><code><?= h(PHP_VERSION) ?></code></td></tr>
    <tr><th>操作系统</th><td><code><?= h(PHP_OS_FAMILY) ?></code> — 本靶场的 ping 参数已自动适配（<?= LAB_WIN ? '-n' : '-c' ?>）</td></tr>
    <tr><th>站点根目录</th><td><code><?= h(LAB_ROOT) ?></code></td></tr>
    <tr><th>危险函数</th><td><code>system()</code> 已<?= function_exists('system') ? '可用' : '被禁用' ?> ·
        <code>exec()</code> 已<?= function_exists('exec') ? '可用' : '被禁用' ?> ·
        <code>shell_exec()</code> 已<?= function_exists('shell_exec') ? '可用' : '被禁用' ?></td></tr>
  </table>
  <p class="meta">提示：payload 因系统而异。Windows 用 <code>&amp;</code> 分隔命令，Linux/macOS 用 <code>;</code> 或 <code>|</code>。</p>
</section>

<?php foreach ($groups as $group): ?>
<section class="card">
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
  <h2>通关手册</h2>
  <p class="sub" style="margin-bottom:0">
    6 个关卡的完整解法、真实回显与原理分析（含「盲执行 → webshell」完整利用链）：<a href="/wp.php">打开 Writeup</a>。
  </p>
</section>

<section class="card">
  <h2>修复对照</h2>
  <p class="sub" style="margin-bottom:0">
    每个漏洞点都对应一份安全实现：<a href="/fix/">前往修复对照</a>。
    核心原则只有两条 —— 命令执行靠「白名单校验 + <code>escapeshellarg()</code>」，代码执行靠「不要 eval、不要动态包含用户可控路径」。
  </p>
</section>

<?php lab_footer(); ?>
