#!/usr/bin/perl
# ============================================================================
# SQLi-Labs PHP 源码真值插桩脚本（旧版单容器构建时使用）
# ----------------------------------------------------------------------------
# 用途：
#   遍历根目录下所有 .php 文件，定位形如 `$conn = @mysqli_connect(...);` 的语句，
#   在连接建立后立即插入一段 PHP 代码：若请求头存在 X-GT-Request-ID，
#   就在同一个数据库连接上执行 SET @gt_req='<id>'。
#   这样后续实验 SQL 与标记处于同一连接会话，MariaDB general log 可按该标记
#   把语句归组到具体网关请求。脚本可重复运行（已插入后再次运行会在同一连接后重复插入，
#   但不影响功能），并打印被修改的文件路径。
#
# 用法：
#   perl gt-patch.pl [根目录]
#   参数缺省为 /var/www/html（旧版镜像内站点目录）。
#
# 副作用：就地改写匹配到的 .php 文件；打开文件失败时静默跳过，写入失败则 die 终止。
# 依赖：Perl 核心模块 File::Find。
# ============================================================================
use strict;
use warnings;
use File::Find;

# 取命令行传入的根目录，缺省为容器内站点目录；收集所有普通 .php 文件路径。
my $root = $ARGV[0] || '/var/www/html';
my @files;
find(
    sub {
        push @files, $File::Find::name if /\.php$/ && -f $_;
    },
    $root
);

# 逐个文件处理：打开失败直接跳过；以 slurp 方式整体读入源码。
for my $file (@files) {
    open(my $in, '<', $file) or next;
    local $/;
    my $src = <$in>;
    close($in);

    # $changed 记录本文件是否匹配并插桩；%s 正则全局替换：
    # 匹配 mysqli_connect 赋值语句并捕获连接变量名 $var，
    # 随后在语句后追加 PHP 条件块，读取 HTTP_X_GT_REQUEST_ID 并执行 SET @gt_req。
    # 清洗使用 mysqli_real_escape_string，避免请求 ID 中的引号破坏 SQL。
    my $changed = 0;
    $src =~ s{
        (\$(\w+)\s*=\s*\@?mysqli_connect\s*\([^;]*\);)
    }{
        my ($stmt, $var) = ($1, $2);
        my $marker =
            "\nif(isset(\$_SERVER['HTTP_X_GT_REQUEST_ID'])){" .
            "\@mysqli_query(\$$var,\"SET \@gt_req='\"." .
            "mysqli_real_escape_string(\$$var,\$_SERVER['HTTP_X_GT_REQUEST_ID']).\"'\");}";
        $changed = 1;
        $stmt . $marker;
    }gxe;

    # 未匹配则跳过写回；有修改则覆盖写回原文件并输出日志。
    next unless $changed;
    open(my $out, '>', $file) or die "write $file: $!";
    print $out $src;
    close($out);
    print "patched $file\n";
}
