<?php
/**
 * 安全版 · 文件上传修复示范
 * 对应漏洞关卡：/upload/up-level1.php ~ up-level4.php
 *
 * 四层防线（本页只演示前三层，第四层是服务器配置，无法用 PHP 代码实现）：
 *   1. 后缀白名单（映射表，不用黑名单）
 *   2. 用 finfo 读真实字节判断类型（不看客户端 Content-Type）
 *   3. 服务端生成随机文件名 + 只保留白名单后缀
 *   4. 【部署层面】上传目录禁止解析 PHP，且与站点主目录分离
 */

declare(strict_types=1);

require __DIR__ . '/../config.php';

$ok      = null;
$error   = '';
$saved   = '';
$url     = '';
$reasons = [];

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && isset($_FILES['file'])) {
    $allowed = ['jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif'];

    $orig = upload_basename($_FILES['file']);
    $ext  = strtolower(pathinfo($orig, PATHINFO_EXTENSION));

    // 第 1 层：后缀白名单
    if (!array_key_exists($ext, $allowed)) {
        $error = '后缀不在白名单内：' . ($ext === '' ? '(空)' : '.' . $ext);
    } else {
        // 第 2 层：真实类型（读文件头字节），完全忽略 $_FILES['type']
        $mime = '';
        if (class_exists('finfo')) {
            $fi   = new finfo(FILEINFO_MIME_TYPE);
            $mime = (string) $fi->file((string) $_FILES['file']['tmp_name']);
        }

        if ($mime === '') {
            $error = '无法识别文件类型（finfo 扩展不可用）';
        } elseif ($mime !== $allowed[$ext]) {
            $error = '文件真实类型是 ' . $mime . '，与后缀 .' . $ext . ' 不符';
        } else {
            // 第 3 层：随机文件名 + 后缀来自白名单（不采信用户输入）
            $newName = bin2hex(random_bytes(8)) . '.' . $ext;
            [$ok, $msg, $url] = store_upload($_FILES['file'], $newName);
            $saved = $newName;

            if (!$ok) {
                $error = $msg;
            } else {
                $reasons = [
                    '后缀白名单：.' . $ext . ' ✅',
                    'finfo 真实类型：' . $mime . ' ✅',
                    '随机文件名：' . $newName . '（不可预测，无法被外部引用）✅',
                ];
            }
        }
    }

    lab_log('FIX-UPLOAD', $orig, $error !== '' ? 'REJECT ' . $error : 'PASS ' . $saved);
}

lab_header('修复对照 · 文件上传', '同样的上传功能，白名单 + 真实类型 + 随机名之后，攻击面还剩什么');
?>

<section class="card">
  <h2>安全实现</h2>
<pre class="code">$allowed = ['jpg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif'];
$ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));

if (!array_key_exists($ext, $allowed)) {          // 1. 后缀白名单
    exit('后缀不允许');
}

$fi   = new finfo(FILEINFO_MIME_TYPE);            // 2. 真实类型（读字节）
$mime = $fi->file($_FILES['file']['tmp_name']);
if ($mime !== $allowed[$ext]) {
    exit('类型与后缀不符');
}

$newName = bin2hex(random_bytes(8)) . '.' . $ext; // 3. 随机名 + 白名单后缀
move_uploaded_file($_FILES['file']['tmp_name'], UPLOAD_DIR . '/' . $newName);</pre>
</section>

<section class="card">
  <h2>试一试（用漏洞关卡的 payload 攻击这里）</h2>
  <form method="post" enctype="multipart/form-data" class="form">
    <label for="file">选择文件</label>
    <div class="row">
      <input id="file" type="file" name="file" style="flex:1;padding:8px 0;border:0;background:transparent">
      <button type="submit">上传</button>
    </div>
  </form>
</section>

<?php if ($error !== ''): ?>
<section class="card">
  <h2>已拦截</h2>
  <p class="err"><?= h($error) ?></p>
</section>
<?php endif; ?>

<?php if ($ok === true): ?>
<section class="card">
  <h2>上传成功</h2>
  <p class="ok">✔ 通过了全部三道代码层校验</p>
  <ul class="steps">
    <?php foreach ($reasons as $r): ?><li><?= h($r) ?></li><?php endforeach; ?>
  </ul>
  <p class="meta">访问地址：<a href="<?= h($url) ?>" target="_blank"><?= h($url) ?></a>（只是个图片，不会被解析）</p>
</section>
<?php endif; ?>

<section class="card">
  <h2>但请注意：这三层仍然挡不住「图片马」</h2>
  <p class="sub">
    把 <code>demo.jpg</code> 和 <code>shell.php</code> 拼起来（<code>copy /b demo.jpg + shell.php poc.jpg</code>），
    它能完整通过上面的全部校验 —— 因为它的<strong>后缀是 jpg、文件头是合法 JPEG、finfo 也认它是 image/jpeg</strong>。
  </p>
  <p class="sub" style="margin-bottom:0">
    这就是为什么第 4 层（部署层面）不可省略：<strong>上传目录必须禁止解析 PHP</strong>。
    只要上传目录不解析脚本，图片马就是一张图片；一旦它还能被 <code>include</code>（见文件包含关卡），风险又回来了。
  </p>
</section>

<section class="card">
  <h2>第 4 层：把上传目录变成「只能存不能跑」</h2>
  <table class="tbl">
    <tr><th style="width:120px">环境</th><th>做法</th></tr>
    <tr><td>Apache</td><td>上传目录放 <code>.htaccess</code>：<code>php_flag engine off</code>，或 <code>RemoveHandler .php .phtml</code></td></tr>
    <tr><td>Nginx</td><td><code>location ~ ^/uploads/.*\.(php|phtml|php5)$ { deny all; }</code></td></tr>
    <tr><td>小皮面板</td><td>站点设置里给 <code>/uploads</code> 单独关掉 PHP 解析，或把上传目录挪到站点根目录之外</td></tr>
    <tr><td>通用</td><td>上传目录与站点分离（独立域名 / 对象存储），文件另存并随机命名，下载走鉴权接口</td></tr>
  </table>
</section>

<p class="meta"><a href="/upload/up-level1.php">← 回到上传关卡</a> · <a href="/fix/">修复对照目录</a></p>

<?php lab_footer(); ?>
