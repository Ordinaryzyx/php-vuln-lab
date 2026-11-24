<?php
/**
 * 执行日志：把 logs/attack.log 渲染成页面，方便课堂复盘 payload
 */

declare(strict_types=1);

require __DIR__ . '/config.php';

$logFile = LAB_ROOT . '/logs/attack.log';
$lines   = [];

if (($_GET['clear'] ?? '') === '1' && is_file($logFile)) {
    @file_put_contents($logFile, '', LOCK_EX);
}

if (is_file($logFile)) {
    $raw = (string) file_get_contents($logFile);
    foreach (array_reverse(explode("\n", $raw)) as $line) {
        if (trim($line) !== '') {
            $lines[] = $line;
        }
    }
}

lab_header('执行日志', '每次命令执行 / 代码执行的 payload 与实际结果，最近 200 条');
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

<p class="meta">
  提示：日志内容会被原样写入文件，如果 payload 里带 <code>&lt;?php</code>，这份日志本身就可能变成「可被 include 的后门」——
  这正是 <a href="/rce/code-level3.php">代码执行 L3</a> 里提到的经典利用链。
</p>

<?php lab_footer(); ?>
