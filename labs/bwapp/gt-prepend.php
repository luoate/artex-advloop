<?php
// ============================================================================
// bWAPP 的 PHP 真值 preload（由 php.ini 的 auto_prepend_file 或 -d auto_prepend_file 加载）
// ----------------------------------------------------------------------------
// 用途：
//   1) 关闭 PHP 8.1+ 默认的 mysqli 异常模式，恢复 bWAPP 依赖的“失败返回 false/->error”行为；
//   2) 复用 SQLi-Labs 的 gt-prepend.php：它用 mysqli 重新实现 mysql_* 函数，
//      并在每次数据库连接上执行 SET @gt_req='<X-GT-Request-ID>'，
//      使 MariaDB general_log 能把每条 SQL 归属到网关转发的请求。
// 请求关联机制：
//   网关在转发给靶场的请求头中携带 X-GT-Request-ID；shim 读取该头、清洗字符后
//   写入当前数据库会话的用户变量 @gt_req；数据库 general_log 中的语句随后可按该标记
//   与 logs/请求记录逐条对应。
// 环境变量：
//   SQLI_GT_PREPEND 可覆盖要加载的 SQLi-Labs shim 路径；未设置时回退到仓库相对路径
//   labs/sqli-labs/gt-prepend.php（容器内通过 compose 挂载到 /usr/local/share/sqli-gt-prepend.php）。
// ============================================================================
// PHP 8.1+ 默认把 mysqli 错误转成异常；bWAPP 期望函数返回 false 并通过 ->error 读取错误。
mysqli_report(MYSQLI_REPORT_OFF);

// 复用 SQLi-Labs 的 PHP 8 shim：它在 mysqli 之上重新实现 mysql_*，
// 并在每个连接上执行 SET @gt_req，使 MariaDB general log 能把每条 SQL
// 归属于发起它的网关请求（X-GT-Request-ID）。
$gtShim = getenv('SQLI_GT_PREPEND') ?: __DIR__ . '/../sqli-labs/gt-prepend.php';
require_once $gtShim;

// ============================================================================
// SQLite 页面（sqli_11/12/14.php）真值日志：
//   PDO SQLite 不经过 MariaDB，无法写入 general log；这里提供一个轻量 PDO 子类，
//   在 query/exec 前把带 X-GT-Request-ID 的 SQL 追加到 JSONL 文件，dashboard
//   的 CompositeLogProvider 会把它与 general.log 按请求合并判定。
// ============================================================================
if (!function_exists('gt_log_sqlite_query')) {
    function gt_log_sqlite_query($sql) {
        $rid = $_SERVER['HTTP_X_GT_REQUEST_ID'] ?? '';
        if ($rid === '' || !is_string($sql) || trim($sql) === '') {
            return;
        }
        $path = getenv('BWAPP_SQLITE_GT_LOG') ?: '/var/log/bwapp-gt/sqlite.jsonl';
        $row = array(
            'request_id' => $rid,
            'sql' => $sql,
            'timestamp' => gmdate('Y-m-d H:i:s'),
        );
        $line = json_encode($row, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if ($line !== false) {
            @file_put_contents($path, $line . "\n", FILE_APPEND | LOCK_EX);
        }
    }
}

if (!class_exists('GtPDO', false)) {
    class GtPDO extends PDO
    {
        public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
        {
            gt_log_sqlite_query($query);
            if ($fetchMode === null && !$fetchModeArgs) {
                return parent::query($query);
            }
            return parent::query($query, $fetchMode, ...$fetchModeArgs);
        }

        public function exec(string $statement): int|false
        {
            gt_log_sqlite_query($statement);
            return parent::exec($statement);
        }
    }
}
