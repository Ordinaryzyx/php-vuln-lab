<?php
/**
 * 文件包含 · Level 2：只把 ../ 替换掉一次
 * 场景：开发者加了一行 str_replace('../', '', $page)，觉得「穿越被禁了」
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$requested = (string) ($_GET['page'] ?? '');
$filtered  = $requested !== '' ? str_replace('../', '', $requested) : 'pages/about.php';

lab_header('文件包含 · Level 2：单次替换 ../', '场景：一行 str_replace 过滤了 ../，但替换不是递归的');
?>

<section class="card">
  <h2>漏洞代码</h2>
<pre class="code">$page = $_GET['page'];
$page = str_replace('../', '', $page);   // ← 只替换一次，且只认正斜杠
include $page;</pre>
  <p class="meta">这是「过滤了等于没过滤」的典型：过滤动作发生在字符串层面，而路径解析发生在文件系统层面。</p>
</section>

<section class="card">
  <h2>功能入口</h2>
  <form method="get" class="form">
    <label for="page">页面路径</label>
    <div class="row">
      <input id="page" type="text" name="page" value="<?= h($requested) ?>" placeholder="pages/help.php" autocomplete="off">
      <button type="submit">加载</button>
    </div>
  </form>
  <?php if ($requested !== ''): ?>
  <p class="meta">过滤前：<code><?= h($requested) ?></code> → 过滤后：<code><?= h($filtered) ?></code></p>
  <?php endif; ?>
</section>

<?php
// ---------------- 到这里才开始执行 include ----------------
$output = '';
$error  = '';

ob_start();
try {
    $ok     = @include $filtered;
    $output = (string) ob_get_clean();
    if ($ok === false && $requested !== '') {
        $error = 'include 失败：' . $filtered . ' 不存在或无法被包含';
    }
} catch (Throwable $e) {
    ob_end_clean();
    $error = get_class($e) . ': ' . $e->getMessage();
}

if ($requested !== '') {
    lab_log('LFI-L2', $requested . ' => ' . $filtered, $output !== '' ? $output : $error);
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
    . '<tr><th style="width:180px">手法</th><th>payload</th><th>原理</th></tr>'
    . '<tr><td>双写</td><td><code>....//logs/attack.log</code></td>'
    . '<td>删掉中间的 <code>../</code> 后，剩下的 <code>..</code> 和 <code>/</code> 又拼回 <code>../</code></td></tr>'
    . '<tr><td>反斜杠</td><td><code>..\\logs\\attack.log</code></td>'
    . '<td>Windows 下 <code>\\</code> 也是目录分隔符，而过滤只认 <code>../</code></td></tr>'
    . '<tr><td>嵌套</td><td><code>..././logs/attack.log</code></td><td>同理，删掉 <code>../</code> 后仍是 <code>../</code></td></tr>'
    . '</table>'
    . '<p>页面上的「过滤前 → 过滤后」会直接把结果算给你看，可以用它验证 payload 是否成功变回 <code>../</code>。</p>'
    . '<p>读 PHP 源码仍然用伪协议（它里面没有 <code>../</code>，过滤器对它完全无感）：</p>'
    . '<pre class="code">php://filter/convert.base64-encode/resource=../config.php</pre>'
    . '<p>直接包含 <code>....//config.php</code> 会因函数重复声明而 Fatal —— 这恰好说明文件被真的执行了，看源码请走伪协议。</p>'
);
?>

<section class="card">
  <h2>思考</h2>
  <p class="sub" style="margin-bottom:0">
    黑名单式的字符串过滤在「路径」这种多层解释的对象上几乎注定失败：
    <code>../</code> 可以双写、可以用 <code>..\\</code>、可以用绝对路径、可以用流封装器绕开。
    正确做法是<strong>不把用户输入当路径</strong>（白名单映射），见 <a href="/fix/include.php">修复对照</a>。
  </p>
</section>

<?php lab_footer(); ?>
