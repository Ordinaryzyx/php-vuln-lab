<?php
/**
 * 安全版 · 代码执行修复示范（eval / 动态回调）
 * 对应漏洞关卡：/rce/code-level1.php、/rce/code-level2.php
 *
 * 核心思路：把「字符串代码」换回「结构化数据」。
 *   - 计算器：正则只放行 数字 运算符 数字，然后用 PHP 自己运算，完全不用 eval
 *   - 动态回调：函数名必须命中白名单
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

// ---------- 场景一：计算器（不使用 eval） ----------
$expr   = trim((string) ($_POST['expr'] ?? ''));
$result = '';
$error  = '';

if ($expr !== '') {
    if (!preg_match('/^(\d{1,9})\s*([+\-*\/])\s*(\d{1,9})$/', $expr, $m)) {
        $error = '只支持「数字 运算符 数字」的形式，例如 12*34';
    } else {
        $a  = (int) $m[1];
        $b  = (int) $m[3];
        $op = $m[2];

        if ($op === '/' && $b === 0) {
            $error = '除数不能为 0';
        } else {
            switch ($op) {
                case '+': $result = (string) ($a + $b); break;
                case '-': $result = (string) ($a - $b); break;
                case '*': $result = (string) ($a * $b); break;
                default:  $result = (string) ($a / $b);
            }
        }
    }
}

// ---------- 场景二：字符串处理（函数名白名单） ----------
$allowed = ['strtoupper', 'strtolower', 'strrev', 'strlen', 'ucfirst'];
$fn      = (string) ($_GET['fn'] ?? 'strtoupper');
$arg     = (string) ($_GET['arg'] ?? 'hello');
$fnOut   = '';

if (in_array($fn, $allowed, true)) {
    ob_start();
    call_user_func($fn, $arg);
    $fnOut = (string) ob_get_clean();
} else {
    $fnOut = '函数 ' . $fn . ' 不在白名单内，已拒绝调用';
}

lab_header('修复对照 · 代码执行', '同一批功能，去掉 eval、把可调用函数收敛成白名单之后无法再执行任意代码');
?>

<section class="card">
  <h2>场景一：计算器（不用 eval）</h2>
<pre class="code">// 只用正则把输入解析成「数字 + 运算符 + 数字」，运算交给 PHP 自己
if (!preg_match('/^(\d{1,9})\s*([+\-*\/])\s*(\d{1,9})$/', $expr, $m)) {
    exit('只支持 数字 运算符 数字');
}
$a = (int) $m[1]; $b = (int) $m[3];

switch ($m[2]) {
    case '+': $r = $a + $b; break;
    case '-': $r = $a - $b; break;
    case '*': $r = $a * $b; break;
    default:  $r = $b === 0 ? null : $a / $b;
}</pre>
  <form method="post" class="form" style="margin-top:14px">
    <label for="expr">算式（格式：数字 运算符 数字）</label>
    <div class="row">
      <input id="expr" type="text" name="expr" value="<?= h($expr) ?>" placeholder="12*34" autocomplete="off">
      <button type="submit">计算</button>
    </div>
  </form>
  <?php if ($result !== ''): ?>
  <p class="meta ok">结果：<code><?= h($expr) ?> = <?= h($result) ?></code></p>
  <?php endif; ?>
  <?php if ($error !== ''): ?>
  <p class="meta err" style="margin-top:12px"><?= h($error) ?></p>
  <?php endif; ?>
  <p class="meta">试着提交 <code>1;phpinfo()</code>：正则不匹配，直接拒绝，代码从未进入执行层。</p>
</section>

<section class="card">
  <h2>场景二：回调函数白名单</h2>
<pre class="code">$allowed = ['strtoupper', 'strtolower', 'strrev', 'strlen', 'ucfirst'];
if (!in_array($fn, $allowed, true)) {
    exit('拒绝调用');
}
call_user_func($fn, $arg);</pre>
  <form method="get" class="form" style="margin-top:14px">
    <label for="fn2">函数名（只允许白名单内的）</label>
    <div class="row" style="margin-bottom:12px">
      <input id="fn2" type="text" name="fn" value="<?= h($fn) ?>" placeholder="strtoupper" autocomplete="off">
    </div>
    <label for="arg">参数</label>
    <div class="row">
      <input id="arg" type="text" name="arg" value="<?= h($arg) ?>" autocomplete="off">
      <button type="submit">调用</button>
    </div>
  </form>
  <p class="meta">输出：<code><?= h($fnOut) ?></code></p>
  <p class="meta">试着把 fn 换成 <code>system</code>：不在白名单，直接拒绝。</p>
</section>

<section class="card">
  <h2>防御清单</h2>
  <ul class="hint-body" style="margin:0">
    <li>能不用 <code>eval</code> / <code>assert</code> / <code>create_function</code> 就绝不用，它们没有安全的用法。</li>
    <li>可调用函数、可包含文件、可执行命令，全部收敛为<strong>固定白名单</strong>，而不是黑名单。</li>
    <li>打开 <code>open_basedir</code>、<code>disable_functions</code>，把 Web 进程权限降到最低。</li>
    <li><code>allow_url_include=Off</code>：关掉远程文件包含，能挡掉一大半 LFI → RCE 的链。</li>
  </ul>
</section>

<p class="meta"><a href="/rce/code-level1.php">← 回到漏洞关卡</a> · <a href="/fix/">修复对照目录</a></p>

<?php lab_footer(); ?>
