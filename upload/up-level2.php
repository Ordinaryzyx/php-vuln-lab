<?php
/**
 * 文件上传 · Level 2：只校验 Content-Type
 * 场景：开发者以为 $_FILES['file']['type'] 是服务器判断出来的
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$result = null;
$saved  = '';
$error  = '';
$gotType = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_FILES['file'])) {
    $allowed = ['image/jpeg', 'image/png', 'image/gif'];

    // ================== 漏洞点 ==================
    // $file['type'] 是浏览器（客户端）在 multipart 里自己填的字段，
    // 改一个字符串就能变成 image/jpeg —— 它从来不是「服务器检测出来的」。
    // ============================================
    $gotType = (string) ($_FILES['file']['type'] ?? '');
    $name    = upload_basename($_FILES['file']);

    if (!in_array($gotType, $allowed, true)) {
        $error = '类型不允许：' . $gotType . '（只接受 ' . implode(' / ', $allowed) . '）';
        lab_log('UPLOAD-L2', $name, 'REJECT type=' . $gotType);
    } else {
        lab_log('UPLOAD-L2', $name, 'PASS type=' . $gotType);
        $result = store_upload($_FILES['file'], $name);
        $saved  = $name;
    }
}

lab_header('文件上传 · Level 2：只校验 Content-Type', '场景：后端检查了 $_FILES[...][type]，看起来「有校验」');
?>

<section class="card">
  <h2>漏洞代码</h2>
<pre class="code">$allowed = ['image/jpeg', 'image/png', 'image/gif'];
if (!in_array($_FILES['file']['type'], $allowed)) {
    exit('类型不允许');
}
move_uploaded_file($_FILES['file']['tmp_name'], UPLOAD_DIR . '/' . $name);   // 后缀仍然不管</pre>
  <p class="meta">
    <code>$_FILES['file']['type']</code> 来自请求头 <code>Content-Type: multipart/form-data</code> 里的
    <code>Content-Type</code> 字段，<strong>完全由客户端决定</strong>，服务端只是把它读出来而已。
  </p>
</section>

<section class="card">
  <h2>上传入口</h2>
  <form method="post" enctype="multipart/form-data" class="form">
    <label for="file">选择图片文件</label>
    <div class="row">
      <input id="file" type="file" name="file" accept="image/*" style="flex:1;padding:8px 0;border:0;background:transparent">
      <button type="submit">上传</button>
    </div>
  </form>
  <p class="meta">直接传 <code>shell.php</code> 会被拦下（浏览器给的 type 是 <code>application/x-php</code> 或 <code>text/plain</code>）。</p>
</section>

<?php if ($error !== ''): ?>
<section class="card">
  <h2>已拦截</h2>
  <p class="err"><?= h($error) ?></p>
  <p class="meta">注意：拦截理由是「客户端自称的类型」不合法 —— 这个判断本身就可以被客户端改掉。</p>
</section>
<?php endif; ?>

<?php if ($result !== null): ?>
<?php upload_card($result, $saved); ?>
<?php endif; ?>

<?php
$cmd = "curl -F \"file=@shell.php;filename=shell.php;type=image/png\" http://127.0.0.1:8099/upload/up-level2.php";
lab_hint(
    '<p>思路：把 multipart 里的 <code>Content-Type</code> 改成 <code>image/png</code>，后缀保持 <code>.php</code>。</p>'
    . '<h3>方法一：curl 直接改</h3>'
    . '<pre class="code">' . h($cmd) . '</pre>'
    . '<h3>方法二：Burp 抓包改</h3>'
    . '<p>打开 Burp 代理，浏览器上传时拦截请求，把文件那段里的</p>'
    . '<pre class="code">Content-Disposition: form-data; name="file"; filename="shell.php"\r\n'
    . 'Content-Type: application/x-php</pre>'
    . '<p>改成 <code>Content-Type: image/png</code>，放行即可。</p>'
    . '<p>上传成功后访问 <code>/uploads/shell.php?c=whoami</code>。</p>'
    . '<p>顺带一提：<code>accept="image/*"</code> 这种前端属性只是给用户看的，抓包时毫无约束力。</p>'
);
?>

<section class="card">
  <h2>思考</h2>
  <p class="sub" style="margin-bottom:0">
    正确的类型判断只能由服务端做：<code>finfo_file()</code> 读文件真实字节、<code>getimagesize()</code> 尝试按图片解析，
    并且<strong>结论要落到「后缀 + 存储位置」上</strong>，而不是停留在判断通过就完事。
  </p>
</section>

<?php lab_footer(); ?>
