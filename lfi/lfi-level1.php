<?php
/**
 * 文件包含 · Level 1：page 参数直接进 include
 * 场景：多页面模板切换
 *
 * 注意：include 放在页面后半段执行 —— 万一被包含的文件（比如本项目的 config.php）
 * 触发 Fatal（函数重复声明），前面的说明和表单已经输出，页面不会整页白屏。
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$requested = (string) ($_GET['page'] ?? '');
$page      = $requested !== '' ? $requested : 'pages/about.php';

lab_header('文件包含 · Level 1：直接包含', '场景：模板切换器，?page= 原样交给 include');
?>

<section class="card">
  <h2>漏洞代码</h2>
<pre class="code">$page = $_GET['page'];
include $page;   // ← 包含路径完全可控</pre>
  <p class="meta">include / include_once / require / require_once 是同一类问题。</p>
</section>

<section class="card">
  <h2>功能入口</h2>
  <div class="row" style="margin-bottom:14px">
    <a class="item" style="flex:1" href="?page=pages/about.php"><h3>关于本站</h3><p>pages/about.php</p></a>
    <a class="item" style="flex:1" href="?page=pages/help.php"><h3>使用帮助</h3><p>pages/help.php</p></a>
  </div>
  <form method="get" class="form">
    <label for="page">页面路径</label>
    <div class="row">
      <input id="page" type="text" name="page" value="<?= h($requested) ?>" placeholder="pages/help.php" autocomplete="off">
      <button type="submit">加载</button>
    </div>
  </form>
  <p class="meta">当前工作目录：<code><?= h(str_replace('\\', '/', getcwd() ?: '')) ?></code> · 实际包含：<code><?= h($page) ?></code></p>
</section>

<?php
// ---------------- 到这里才开始执行 include ----------------
$output = '';
$error  = '';

ob_start();
try {
    // ================== 漏洞点 ==================
    // 包含哪个文件完全由用户决定：可以跨目录（../）、可以绝对路径（C:/...）、
    // 也可以用 PHP 自己的流封装器（php://filter）。
    // ============================================
    $ok     = @include $page;
    $output = (string) ob_get_clean();

    if ($ok === false && $requested !== '') {
        $error = 'include 失败：' . $page . ' 不存在或无法被包含';
    }
} catch (Throwable $e) {
    ob_end_clean();
    $error = get_class($e) . ': ' . $e->getMessage();
}

if ($requested !== '') {
    lab_log('LFI-L1', $page, $output !== '' ? $output : $error);
}
?>

<section class="card">
  <h2>包含结果</h2>
  <?php if ($error !== ''): ?>
  <p class="err"><?= h($error) ?></p>
  <?php endif; ?>
  <pre class="out"><?= h($output === '' ? '（无输出）' : $output) ?></pre>
</section>

<?php
lab_hint(
    '<table class="tbl">'
    . '<tr><th style="width:170px">目的</th><th>payload</th><th>说明</th></tr>'
    . '<tr><td>读文本文件</td><td><code>../logs/attack.log</code></td>'
    . '<td>相对路径基于脚本 cwd，<code>lfi/</code> 上一级就是靶场根目录</td></tr>'
    . '<tr><td>读系统文件</td><td><code>C:/Windows/win.ini</code> 或 <code>/etc/passwd</code></td>'
    . '<td>直接给绝对路径即可</td></tr>'
    . '<tr><td>读 PHP 源码</td><td><code>php://filter/convert.base64-encode/resource=../config.php</code></td>'
    . '<td>直接包含 .php 会被执行，用 filter 编码后才能原样看到源码</td></tr>'
    . '<tr><td>执行代码</td><td><code>data://text/plain,&lt;?php system(\'whoami\');?&gt;</code></td>'
    . '<td>需要 <code>allow_url_include=On</code></td></tr>'
    . '</table>'
    . '<p>直接包含 <code>../config.php</code> 会看到 <code>Cannot redeclare h()</code> 的 Fatal —— '
    . '这不是靶场写错了，而是恰好证明了<strong>文件真的被 include 执行了</strong>（函数被定义了两次）。'
    . '要看源码请用上面的 <code>php://filter</code>。</p>'
);
?>

<section class="card">
  <h2>思考</h2>
  <p class="sub" style="margin-bottom:0">
    包含本身不是漏洞，「路径可控」才是。只读文件时它的危害常被低估 ——
    但只要能包含到「内容里带 <code>&lt;?php</code> 的文件」（日志、上传的图片、session 文件），读文件就升级成执行代码。
  </p>
</section>

<?php lab_footer(); ?>
