<?php
/**
 * 被 code-level3.php 通过 include 加载的页面片段（正常业务页面）
 */

echo "关于本站\n";
echo "--------\n";
echo "PHP Vuln Lab 是一个本地教学靶场，用最少的代码复现两类最常见的 RCE：\n";
echo "  1. 命令执行：用户输入被拼进 shell 命令\n";
echo "  2. 代码执行：用户输入被当作 PHP 代码解析执行\n";
echo "\n";
echo "所有关卡都配套了安全实现，位于 /fix/ 目录，可直接对比两版代码的差异。\n";
