<?php
/**
 * 代码执行 · Level 2：call_user_func() 动态回调
 * 场景：插件化的「字符串处理工具」，函数名与参数都来自 URL
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$fn     = (string) ($_GET['fn'] ?? '');
$arg    = (string) ($_GET['arg'] ?? '');
$output = '';
$error  = '';
$called = '';

if ($fn !== '') {
    // ================== 漏洞点 ==================
    // 函数名来自用户输入，等于把「调用哪个函数」的决定权交给了攻击者。
    // call_user_func / array_map / usort 回调 / 变量函数 $fn($arg) 都是同类问题。
    // ============================================
    $called = $fn . '(' . var_export($arg, true) . ')';

    if (!is_callable($fn)) {
        $error = '函数 ' . $fn . ' 不存在或不可调用';
    } else {
        ob_start();
        try {
            call_user_func($fn, $arg);
            $output = (string) ob_get_clean();
        } catch (Throwable $e) {
            ob_end_clean();
            $error = get_class($e) . ': ' . $e->getMessage();
        }
    }

    lab_log('RCE-CALLBACK', $called, $output !== '' ? $output : $error);
}

lab_header('代码执行 · Level 2：动态回调', '场景：字符串处理小工具，函数名和参数都能在 URL 里改');
?>

<section class="card">
  <h2>漏洞代码</h2>
<pre class="code">$fn  = $_GET['fn'];
$arg = $_GET['arg'];
call_user_func($fn, $arg);   // ← 函数名完全可控</pre>
  <p class="meta">等价写法：<code>$fn($arg);</code>（变量函数）、<code>array_map($fn, [$arg])</code>、<code>usort($arr, $fn)</code>。</p>
</section>

<section class="card">
  <h2>功能入口</h2>
  <form method="get" class="form">
    <label for="fn">要调用的函数</label>
    <div class="row" style="margin-bottom:12px">
      <input id="fn" type="text" name="fn" value="<?= h($fn) ?>" placeholder="strtoupper" autocomplete="off">
    </div>
    <label for="arg">参数</label>
    <div class="row">
      <input id="arg" type="text" name="arg" value="<?= h($arg) ?>" placeholder="hello" autocomplete="off">
      <button type="submit">调用</button>
    </div>
  </form>
  <p class="meta">正常用法：<code>fn=strtoupper&amp;arg=hello</code> → HELLO</p>
</section>

<?php if ($output !== ''): ?>
<section class="card">
  <h2>调用结果</h2>
  <pre class="out"><?= h($output) ?></pre>
  <p class="meta">实际调用：<code><?= h($called) ?></code></p>
</section>
<?php endif; ?>

<?php if ($error !== ''): ?>
<section class="card">
  <h2>调用失败</h2>
  <p class="err"><?= h($error) ?></p>
  <p class="meta">实际调用：<code><?= h($called) ?></code></p>
</section>
<?php endif; ?>

<?php
lab_hint(<<<'HTML'
<table class="tbl">
  <tr><th style="width:110px">目标</th><th>fn</th><th>arg</th></tr>
  <tr><td>命令执行</td><td><code>system</code></td><td><code>whoami</code></td></tr>
  <tr><td>命令执行</td><td><code>shell_exec</code></td><td><code>ipconfig</code> / <code>id</code></td></tr>
  <tr><td>信息泄露</td><td><code>phpinfo</code></td><td>任意</td></tr>
  <tr><td>读文件</td><td><code>file_get_contents</code></td><td><code>C:/Windows/win.ini</code></td></tr>
  <tr><td>任意代码</td><td><code>create_function</code></td><td>PHP 7.0–7.4 可用，PHP 8 已移除</td></tr>
  <tr><td>任意代码</td><td><code>assert</code></td><td>PHP 7 中可执行字符串代码，PHP 8 已移除</td></tr>
</table>
<p>注意两点：</p>
<ul>
  <li>PHP 8 下 <code>assert</code> 不再把字符串当代码执行，<code>create_function</code> 也被删除，payload 需要按版本调整。</li>
  <li>本关只传一个参数，若目标代码是 <code>call_user_func_array($fn, $args)</code> 则可用数组传参，危害更大。</li>
</ul>
HTML);
?>

<section class="card">
  <h2>思考</h2>
  <p class="sub" style="margin-bottom:0">
    与 L1 的区别：这里没有 <code>eval</code>，代码里也看不到任何危险函数，
    危险来自「调用目标可控」这一层间接性 —— 审计时这类写法很容易被漏掉。
    修复方式是把可调用函数收敛成白名单，见 <a href="/fix/code-eval.php">修复对照</a>。
  </p>
</section>

<?php lab_footer(); ?>
