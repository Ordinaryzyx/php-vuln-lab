<?php
/**
 * 文件上传 · Level 3：字符串过滤只做一次（把 php 关键字删掉）
 * 场景：开发者不用黑名单，改成「把文件名里的 php 删掉」，感觉很聪明
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$result = null;
$saved  = '';
$error  = '';
$raw    = '';
$after  = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_FILES['file'])) {
    $raw = upload_basename($_FILES['file']);

    // ================== 漏洞点 ==================
    // str_replace('php', '', $name) 只做「一次」替换，而且区分大小写。
    // 双写（pphphp）删掉中间那段之后，剩下的字符又拼回 php。
    // ============================================
    $after = str_replace('php', '', $raw);
    $ext   = strtolower(pathinfo($after, PATHINFO_EXTENSION));

    if ($ext === '') {
        $error = '处理后后缀为空，拒绝：' . $raw . ' → ' . $after;
        lab_log('UPLOAD-L3', $raw . ' => ' . $after, 'REJECT empty-ext');
    } else {
        lab_log('UPLOAD-L3', $raw . ' => ' . $after, 'PASS ext=' . $ext);
        $result = store_upload($_FILES['file'], $after);
        $saved  = $after;
    }
}

lab_header('文件上传 · Level 3：过滤只做一次', '场景：用 str_replace 把文件名里的 php 删掉 —— 但替换不是递归的');
?>

<section class="card">
  <h2>漏洞代码</h2>
<pre class="code">$name = basename($_FILES['file']['name']);
$name = str_replace('php', '', $name);        // ← 只删一次，且区分大小写
if (pathinfo($name, PATHINFO_EXTENSION) === '') {
    exit('后缀为空');
}
move_uploaded_file($_FILES['file']['tmp_name'], UPLOAD_DIR . '/' . $name);</pre>
  <p class="meta">一个字符串替换就想干掉后缀攻击，问题在于：过滤后的名字会<strong>重新拼出</strong>被过滤的东西。</p>
</section>

<section class="card">
  <h2>上传入口</h2>
  <form method="post" enctype="multipart/form-data" class="form">
    <label for="file">选择文件</label>
    <div class="row">
      <input id="file" type="file" name="file" style="flex:1;padding:8px 0;border:0;background:transparent">
      <button type="submit">上传</button>
    </div>
  </form>
  <?php if ($raw !== ''): ?>
  <p class="meta">原始文件名：<code><?= h($raw) ?></code> → 处理后：<code><?= h($after) ?></code></p>
  <?php endif; ?>
</section>

<?php if ($error !== ''): ?>
<section class="card">
  <h2>已拦截</h2>
  <p class="err"><?= h($error) ?></p>
</section>
<?php endif; ?>

<?php if ($result !== null): ?>
<?php upload_card($result, $saved); ?>
<?php endif; ?>

<?php
lab_hint(
    '<h3>核心手法：双写</h3>'
    . '<p><code>shell.pphphp</code> 里含有 <code>php</code> 字样，但被删掉中间那一段后，剩下的字符正好重新拼成 <code>php</code>：</p>'
    . '<pre class="code">shell.pphphp   →  删掉中段 php  →  shell.php</pre>'
    . '<p>命令行测试（浏览器可能会「帮」你修文件名，走 curl 更可靠）：</p>'
    . '<pre class="code">curl -F "file=@shell.php;filename=shell.pphphp" http://127.0.0.1:8099/upload/up-level3.php</pre>'
    . '<p>页面上的「原始 → 处理后」会实时显示过滤结果，可以直接拿它验证你的 payload 有没有还原成 <code>.php</code>。</p>'
    . '<h3>为什么「尾点」在本机不灵（实测结论）</h3>'
    . '<p>很多教程会教你用 <code>shell.php.</code> 绕过黑名单 —— 原理是 Windows 会去掉结尾的点，'
    . '于是「校验看到 . 号结尾、落盘变成 .php」。这个手法在 <strong>old Apache + 老版本 PHP</strong> 上有效，'
    . '但在本机（Windows + PHP 8.2）实测会被 <code>move_uploaded_file()</code> 直接拒绝，报「文件名非法」。</p>'
    . '<p>所以实验时别死磕尾点，走双写这条路。</p>'
    . '<h3>其他方向的绕过（取决于服务器配置）</h3>'
    . '<table class="tbl">'
    . '<tr><th style="width:150px">手法</th><th>文件名</th><th>说明</th></tr>'
    . '<tr><td>大小写</td><td><code>shell.PHP</code></td><td>本关 <code>str_replace</code> 区分大小写，能过；能否执行取决于服务器（Windows 上多数不区分）</td></tr>'
    . '<tr><td>冷门后缀</td><td><code>shell.phtml</code> / <code>.php5</code></td><td>能过过滤，但需要 Apache 配 <code>AddHandler</code> 才会解析</td></tr>'
    . '<tr><td>NTFS 数据流</td><td><code>shell.php::$DATA</code></td><td>Windows 特有，落盘仍是 <code>shell.php</code></td></tr>'
    . '<tr><td>二次上传覆盖</td><td>先传 <code>.htaccess</code> 再传图片</td><td>把目录改成「所有文件都当 PHP 解析」，属于更高阶思路</td></tr>'
    . '</table>'
);
?>

<section class="card">
  <h2>思考</h2>
  <p class="sub" style="margin-bottom:0">
    这个关卡想说明的是一类通病：<strong>过滤发生在字符串层面，而「危险」体现在解释层面</strong>。
    把 <code>php</code> 删掉一次，攻击者就让结果里再出现一次；
    同理，删 <code>../</code> 一次可以用 <code>....//</code> 还原（见文件包含 L2）。
    修复方向永远是白名单 + 服务端重新生成文件名。
  </p>
</section>

<?php lab_footer(); ?>
