<?php
/**
 * Writeup · 总览
 * 四类漏洞的共同模型、两条利用链、实战方法与通用防御；
 * 逐关细节见 wp-rce.php 与 wp-upload-lfi.php。
 */

declare(strict_types=1);

require __DIR__ . '/config.php';

$topics = [
    [
        'url'   => '/wp-rce.php',
        'title' => '命令执行 / 代码执行 · 6 关',
        'desc'  => 'system 拼接、黑名单绕过、盲执行、eval、动态回调、include —— 从回显到 getshell 的完整链',
        'tags'  => ['#setup', '#cmd-l1', '#chain'],
    ],
    [
        'url'   => '/wp-upload-lfi.php',
        'title' => '文件上传 / 文件包含 · 8 关',
        'desc'  => '无校验、Content-Type 伪造、双写绕过、图片马、路径穿越、伪协议 —— 上传与包含拼成的组合链',
        'tags'  => ['#setup', '#up1', '#chain'],
    ],
];

$model = [
    ['命令执行', '用户输入 → 被拼进命令行字符串', 'system / exec / shell_exec / popen', '127.0.0.1 & whoami'],
    ['代码执行', '用户输入 → 被当作 PHP 代码解析', 'eval / call_user_func / assert / 动态 include', "1;system('whoami')"],
    ['文件上传', '用户文件 → 落到可执行目录且后缀可控', 'move_uploaded_file + 不校验', 'shell.php / 图片马'],
    ['文件包含', '用户输入 → 决定 include 哪个文件', 'include / require / include_once', '....//config.php、php://filter'],
];

lab_header('Writeup · 总览', '四类漏洞一张图看懂：入口在哪、危险在哪里、两条链怎么串起来');
?>

<section class="card">
  <h2>目录</h2>
  <div class="toc">
    <a href="#model">1 · 四类漏洞的共同模型</a>
    <a href="#chains">2 · 两条利用链</a>
    <a href="#method">3 · 实战方法论</a>
    <a href="#pitfall">4 · 实战翻车点</a>
    <a href="#defense">5 · 通用防御</a>
    <a href="/wp-rce.php">→ RCE 专题</a>
    <a href="/wp-upload-lfi.php">→ 上传/包含专题</a>
  </div>
  <p class="meta">
    本页讲「跨关卡的共性」；每个关卡的具体输入、真实回显、逐行分析，在
    <a href="/wp-rce.php">命令 / 代码执行 Writeup</a> 与 <a href="/wp-upload-lfi.php">上传 / 包含 Writeup</a> 里。
    所有回显均为本机 <code>PHP <?= h(PHP_VERSION) ?></code> / <code><?= h(PHP_OS_FAMILY) ?></code> 实测。
  </p>
</section>

<section class="card" id="model">
  <h2>1 · 四类漏洞的共同模型</h2>
  <p class="sub">看起来是四个漏洞，其实是同一个错误：<strong>把用户可控的数据，送进了「有特殊含义的位置」</strong>。</p>
  <table class="tbl">
    <tr><th style="width:100px">类别</th><th>数据流</th><th>危险 sink</th><th style="width:190px">最小验证 payload</th></tr>
    <?php foreach ($model as [$name, $flow, $sink, $demo]): ?>
    <tr>
      <td><strong><?= h($name) ?></strong></td>
      <td><?= h($flow) ?></td>
      <td><code><?= h($sink) ?></code></td>
      <td><code><?= h($demo) ?></code></td>
    </tr>
    <?php endforeach; ?>
  </table>
  <p class="meta" style="margin-bottom:0">
    命令执行和代码执行的区别只是「解释器」不同：一个是 shell 解释你拼进去的字符串，一个是 PHP 引擎解释你传进来的代码。
    上传和包含的区别是「代码从哪来」：一个由攻击者上传落盘，一个由攻击者指定路径。因此它们的<strong>验证手法、绕过思路、修复方向</strong>高度对应。
  </p>
</section>

<section class="card" id="chains">
  <h2>2 · 两条利用链</h2>
  <p class="sub">单关只是「能执行一条命令」，真正的危害在链上 —— 从一次性回显，变成可反复控制的持久入口。</p>

  <h3>链 A · 盲执行 → 写 webshell → 命令执行</h3>
  <ol class="steps">
    <li>在<a href="/rce/cmd-level3.php">命令执行 L3</a> 里，页面不回显，先用<strong>时间差</strong>确认命令真的执行了（<code>ping -n 6</code> 让响应从 1.3s 涨到 6.6s）。</li>
    <li>确认能执行后，用 <code>echo</code> 把一句话木马写进站点目录（Windows 下 <code>&lt;</code> <code>&gt;</code> 要用 <code>^</code> 转义）。</li>
    <li>访问新写入的 <code>shell.php</code>，POST <code>1=system('whoami');</code> —— 此时不再依赖那个盲执行点，拿到了独立入口。</li>
  </ol>
  <p class="meta">细节与真实回显：<a href="/wp-rce.php#chain">RCE 专题 · 完整利用链</a>。</p>

  <h3>链 B · 上传图片马 → 文件包含加载 → RCE</h3>
  <ol class="steps">
    <li><a href="/upload/up-level4.php">上传 L4</a> 有后缀白名单 + <code>getimagesize()</code>，直接传 <code>.php</code> 进不来。</li>
    <li><a href="/lfi/lfi-level3.php">包含 L3</a> 加了固定前缀 <code>uploads/</code> + <code>basename()</code>，不能路径穿越。</li>
    <li>但把「真 JPEG 头 + 尾部 PHP 代码」的图片马传上去（<code>docs/demo.jpg</code> 就是素材），再用包含 L3 加载它 —— 解析时 PHP 只关心 <code>&lt;?php</code>，图片字节被原样输出，代码照常执行。</li>
  </ol>
  <p class="meta">细节与真实回显：<a href="/wp-upload-lfi.php#chain">上传/包含专题 · 联动链</a>。</p>
</section>

<section class="card" id="method">
  <h2>3 · 实战方法论</h2>
  <ol class="steps">
    <li><strong>先确认「能不能打」</strong>：命令关卡先看 <code>phpinfo()</code> / <code>disable_functions</code>，别在禁用了 <code>system</code> 的环境里怀疑 payload 写错了。</li>
    <li><strong>用最小 payload 验证，再做利用</strong>：先 <code>whoami</code> 或 <code>echo 1</code> 确认通道，再写文件、再拿 shell。一步到位容易分不清是「打不通」还是「利用失败」。</li>
    <li><strong>有回显走回显，没回显走带外</strong>：盲执行优先用时间差（最简单、无副作用），其次写文件、DNS/HTTP 外带。</li>
    <li><strong>先看代码再打</strong>：本靶场每一关都把源码摆在页面上 —— 过滤了什么、漏了什么，直接读比猜快得多；真实审计同理，先定位 sink 再回溯来源。</li>
    <li><strong>打通后回头看「为什么能通」</strong>：是没过滤、过滤不全、还是过滤对了但类型/路径判断错了？这决定了修复该改哪一行。</li>
  </ol>
</section>

<section class="card" id="pitfall">
  <h2>4 · 实战翻车点（都是本项目实测踩到的）</h2>
  <table class="tbl">
    <tr><th style="width:190px">现象</th><th>原因</th></tr>
    <tr><td>命令回显全是乱码</td><td>Windows <code>cmd.exe</code> 输出 GBK，塞进 UTF-8 页面就乱 —— 需要 <code>mb_convert_encoding(..., 'GB18030')</code></td></tr>
    <tr><td><code>%0a</code> 换行绕过无效</td><td>只有 Linux 的 shell 把裸换行当命令分隔符，<code>cmd.exe</code> 不认；Windows 优先用 <code>&amp;</code></td></tr>
    <tr><td><code>shell.php.</code> 传不上去</td><td>Windows + PHP 8 下 <code>move_uploaded_file()</code> 直接拒绝尾点文件名，尾点/尾空格绕过只在老环境成立</td></tr>
    <tr><td>包含 <code>../config.php</code> 整页白屏</td><td>被包含的文件重复声明函数触发 <code>Cannot redeclare</code> —— 这恰恰证明代码<strong>被执行</strong>了，而不是被读取</td></tr>
    <tr><td>webshell 报 <code>unexpected end of file</code></td><td>eval 型一句话必须带结尾分号：<code>1=system('whoami');</code></td></tr>
    <tr><td>包含日志「无输出」</td><td>相对路径基准是脚本所在目录（<code>rce/</code>），日志要用 <code>../logs/attack.log</code>（一级），不是两级</td></tr>
  </table>
</section>

<section class="card" id="defense">
  <h2>5 · 通用防御：一条主线，四个落点</h2>
  <p class="sub">主线是「<strong>数据与代码分离</strong>」：不要让用户输入有机会变成命令、代码、文件名或文件路径。</p>
  <table class="tbl">
    <tr><th style="width:110px">类别</th><th>核心手段</th><th style="width:150px">安全实现</th></tr>
    <tr><td>命令执行</td><td>白名单校验 + <code>escapeshellarg()</code>；能用 API 就不用 shell</td><td><a href="/fix/cmd-ping.php">cmd-ping.php</a></td></tr>
    <tr><td>代码执行</td><td>不 eval、不用字符串回调；动态调用走白名单映射</td><td><a href="/fix/code-eval.php">code-eval.php</a></td></tr>
    <tr><td>文件上传</td><td>后缀白名单 + 服务端内容校验 + 随机文件名 + 目录不解析 PHP</td><td><a href="/fix/upload.php">upload.php</a></td></tr>
    <tr><td>文件包含</td><td>键值白名单映射 + <code>realpath()</code> 边界校验；关掉 <code>allow_url_include</code></td><td><a href="/fix/include.php">include.php</a></td></tr>
  </table>
  <p class="meta" style="margin-bottom:0">
    纵深防御：最小权限运行、<code>open_basedir</code>、<code>disable_functions</code>、WAF 与日志告警都只是补充。
    单点防护永远可以被绕，真正可靠的是「即使绕过了这一层，下一层也不让它落地」。
  </p>
</section>

<section class="card">
  <h2>进入专题</h2>
  <div class="grid">
    <?php foreach ($topics as $t): ?>
    <a class="item" href="<?= h($t['url']) ?>">
      <h3><?= h($t['title']) ?></h3>
      <p><?= h($t['desc']) ?></p>
    </a>
    <?php endforeach; ?>
  </div>
</section>

<?php lab_footer(); ?>
