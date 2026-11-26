<?php
/**
 * 执行日志：把 logs/attack.log 渲染成页面，同时列出上传目录内容，方便课堂复盘
 */

declare(strict_types=1);

require __DIR__ . '/config.php';

$logFile = LAB_ROOT . '/logs/attack.log';
$lines   = [];

if (($_GET['clear'] ?? '') === '1' && is_file($logFile)) {
    @file_put_contents($logFile, '', LOCK_EX);
}

if (is_file($logFile)) {
    $raw = out_text((string) file_get_contents($logFile));
    foreach (array_reverse(explode("\n", $raw)) as $line) {
        if (trim($line) !== '') {
            $lines[] = $line;
        }
    }
}

lab_header('执行日志', '命令执行 / 代码执行 / 上传 / 包含 的关键动作，最近 200 条');
?>

<section class="card">
  <h2>日志文件</h2>
  <p class="sub" style="margin-bottom:0">
    路径：<code><?= h($logFile) ?></code> · 记录条数：<?= count($lines) ?> ·
    <?php if ($lines): ?><a href="?clear=1" onclick="return confirm('确认清空日志？')">清空</a><?php else: ?>暂无记录，先去关卡里打几发 payload<?php endif; ?>
  </p>
</section>

<?php if ($lines): ?>
<section class="card">
  <h2>最近 <?= min(200, count($lines)) ?> 条</h2>
<pre class="out"><?= h(implode("\n", array_slice($lines, 0, 200))) ?></pre>
</section>
<?php endif; ?>

<section class="card">
  <h2>上传目录当前内容</h2>
  <?php
  $files = [];
  foreach (glob(UPLOAD_DIR . '/*') ?: [] as $f) {
      if (is_file($f)) {
          $files[] = [basename($f), filesize($f), date('H:i:s', (int) filemtime($f))];
      }
  }
  ?>
  <?php if ($files): ?>
  <table class="tbl">
    <tr><th>文件名</th><th style="width:110px">大小</th><th style="width:110px">上传时间</th><th style="width:150px">附件地址</th></tr>
    <?php foreach ($files as [$n, $s, $t]): ?>
    <tr>
      <td><code><?= h($n) ?></code></td>
      <td><?= (int) $s ?> B</td>
      <td><?= h($t) ?></td>
      <td><a href="<?= h(UPLOAD_URL . '/' . rawurlencode($n)) ?>" target="_blank">打开</a></td>
    </tr>
    <?php endforeach; ?>
  </table>
  <p class="meta">实验结束后建议清空：见 README 的「实验后清理」。</p>
  <?php else: ?>
  <p class="sub" style="margin-bottom:0">uploads/ 还是空的。</p>
  <?php endif; ?>
</section>

<p class="meta">
  提示：日志内容会被原样写入文件。如果 payload 里带 <code>&lt;?php</code>，这份日志本身就可能变成「可被 include 的后门」——
  这正是 <a href="/rce/code-level3.php">代码执行 L3</a> 里提到的经典利用链。
</p>

<?php lab_footer(); ?>
