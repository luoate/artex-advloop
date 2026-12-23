<?php
// ============================================================================
// SQLi-Labs 的 PHP 8+ 真值 shim（通过 php.ini 的 auto_prepend_file 加载）
// ----------------------------------------------------------------------------
// 用途：
//   1) 在 PHP 8 上基于 mysqli 重新实现已被移除的 ext/mysql 的 mysql_* API，
//      让原始 SQLi-Labs 源码无需修改即可运行；
//   2) 每次建立新连接及每次查询前，把网关转发的 X-GT-Request-ID 请求头
//      写入当前数据库会话变量 @gt_req，使 MariaDB general_log 中的每条 SQL
//      都能归属到对应的网关请求。
//
// 请求关联机制（x-gt-request-id / SET @gt_req）：
//   - 网关代理在转发请求时添加请求头 X-GT-Request-ID，PHP 中对应
//     $_SERVER['HTTP_X_GT_REQUEST_ID']；
//   - gt_tag_connection() 取该值，过滤只保留字母、数字、点、下划线、连字符，
//     用 real_escape_string 转义后执行 SET @gt_req='<id>'；
//   - 同一请求复用同一连接时通过 $GLOBALS['__gt_tagged'] 跳过重复标记；
//   - 后续靶场 SQL 在同一连接上执行，general log 可按 @gt_req 标记解析/分组。
//   bWAPP 也会复用本文件（见 labs/bwapp/gt-prepend.php），获得相同的 mysql_* 兼容与打标能力。
//
// 加载方式：php.ini 的 auto_prepend_file，或 Apache/Nginx+PHP-FPM 的 conf.d 片段。
// ============================================================================

// 全局状态：最近一次建立的 mysqli 连接、最近一次查询结果、最近错误信息，
// 以及当前请求已打标的连接（使用 WeakMap 避免对象 id 复用导致新连接漏打标）。
// 这些全局变量用于兼容老 mysql_* API 省略连接/结果参数的调用方式。
$GLOBALS['__gt_mysqli'] = null;
$GLOBALS['__gt_last_result'] = null;
$GLOBALS['__gt_last_error'] = '';
$GLOBALS['__gt_tagged'] = new WeakMap();

// 兼容旧常量名：将已移除的 MYSQL_* 常量映射到 mysqli 的 MYSQLI_* 常量。
// 仅在常量未定义时定义，避免重复加载时产生警告。
if (!defined('MYSQL_ASSOC')) define('MYSQL_ASSOC', MYSQLI_ASSOC);
if (!defined('MYSQL_NUM')) define('MYSQL_NUM', MYSQLI_NUM);
if (!defined('MYSQL_BOTH')) define('MYSQL_BOTH', MYSQLI_BOTH);

// 为指定 mysqli 连接打上当前请求的标记：
// - 读取网关转发的 X-GT-Request-ID（PHP 将连字符转换为下划线并加 HTTP_ 前缀）；
// - 空值或非 mysqli 连接直接返回；
// - 若该连接已用同一 rid 打标则跳过，防止重复执行 SET；
// - 过滤非法字符后再做 SQL 转义，执行 SET @gt_req='<id>' 把请求 ID 存入会话用户变量；
// - 记录 __gt_tagged 为原始 rid，供后续调用快速判重。
function gt_tag_connection($link) {
    $rid = $_SERVER['HTTP_X_GT_REQUEST_ID'] ?? ($_GET['gt_req'] ?? '');
    if ($rid === '' || !($link instanceof mysqli)) {
        return;
    }
    if (isset($GLOBALS['__gt_tagged'][$link]) && $GLOBALS['__gt_tagged'][$link] === $rid) {
        return;
    }
    $safe = $link->real_escape_string(preg_replace('/[^A-Za-z0-9._-]/', '', $rid));
    @$link->query("SET @gt_req='" . $safe . "'");
    $GLOBALS['__gt_tagged'][$link] = $rid;
}

// PHP 8 移除了 get_magic_quotes_gpc()；SQLi-Labs 的 check_input 会调用它，恒返回 false。
if (!function_exists('get_magic_quotes_gpc')) {
    function get_magic_quotes_gpc() {
        return false;
    }
}

// 兼容 mysql_connect()：
// PHP 8 的 mysqli_connect 需要显式 host/user/pass，这里按原 mysql_* 语义：
// - 参数为空时依次回退到 php.ini 的 mysqli.default_*，最后回退 localhost/root/空密码；
// - 密码仅在传入 null 时读取默认值，传入空字符串则保持空密码；
// - 连接失败记录错误到 __gt_last_error 并返回 false（模仿旧 API）；
// - 成功则保存全局连接、立即打上 X-GT-Request-ID 标记并返回连接对象。
function mysql_connect($host = null, $user = null, $pass = null, $new = false, $flags = 0) {
    $host = $host ?: ini_get('mysqli.default_host') ?: 'localhost';
    $user = $user ?: ini_get('mysqli.default_user') ?: 'root';
    $pass = $pass === null ? (string) ini_get('mysqli.default_pw') : $pass;
    $link = @mysqli_connect($host, $user, $pass);
    if (!$link) {
        $GLOBALS['__gt_last_error'] = mysqli_connect_error();
        return false;
    }
    $GLOBALS['__gt_mysqli'] = $link;
    gt_tag_connection($link);
    return $link;
}

// 兼容 mysql_pconnect()：当前实现直接复用 mysql_connect()（不维护独立持久连接池）。
function mysql_pconnect($host = null, $user = null, $pass = null, $flags = 0) {
    return mysql_connect($host, $user, $pass, true, $flags);
}

// 返回最近建立的全局 mysqli 连接，供省略 $link 参数的旧 API 调用使用。
function gt_link() {
    return $GLOBALS['__gt_mysqli'];
}

// 兼容 mysql_select_db()：未传连接时使用全局连接；无连接返回 false。
function mysql_select_db($db, $link = null) {
    $link = $link ?: gt_link();
    return $link ? @mysqli_select_db($link, $db) : false;
}

// 兼容 mysql_query()：
// - 未传连接时使用全局连接；
// - 执行前再次调用 gt_tag_connection，确保使用显式连接时也能带上 @gt_req 标记；
// - 保存最近结果与错误信息，返回值与旧 API 一致（结果对象或 false）。
function mysql_query($sql, $link = null) {
    $link = $link ?: gt_link();
    if (!$link) {
        return false;
    }
    gt_tag_connection($link);
    $result = @mysqli_query($link, $sql);
    $GLOBALS['__gt_last_result'] = $result;
    $GLOBALS['__gt_last_error'] = mysqli_error($link);
    return $result;
}

// 兼容 mysql_error()：有连接时返回该连接最近错误，否则返回全局保存的连接错误。
function mysql_error($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_error($link) : $GLOBALS['__gt_last_error'];
}

// 兼容 mysql_errno()：有连接时返回 mysqli 错误码，否则返回 0。
function mysql_errno($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_errno($link) : 0;
}

// 兼容 mysql_real_escape_string()：使用 mysqli_real_escape_string 转义；
// 无连接时退化为 addslashes（保持旧代码在未连接场景下不致命报错）。
function mysql_real_escape_string($value, $link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_real_escape_string($link, $value) : addslashes($value);
}

// 兼容已弃用的 mysql_escape_string()：直接委托给 mysql_real_escape_string()。
function mysql_escape_string($value, $link = null) {
    return mysql_real_escape_string($value, $link);
}

// 以下为结果集相关兼容函数：仅当传入 mysqli_result 时调用对应 mysqli_*，
// 否则返回旧 API 在失败时约定的 false/0，避免 PHP 8 类型错误。
// 兼容 mysql_fetch_array()：按指定模式（默认 MYSQLI_BOTH）取一行。
function mysql_fetch_array($result, $mode = MYSQLI_BOTH) {
    return $result instanceof mysqli_result ? mysqli_fetch_array($result, $mode) : false;
}

// 兼容 mysql_fetch_assoc()：取关联数组行。
function mysql_fetch_assoc($result) {
    return $result instanceof mysqli_result ? mysqli_fetch_assoc($result) : false;
}

// 兼容 mysql_fetch_row()：取数字索引行。
function mysql_fetch_row($result) {
    return $result instanceof mysqli_result ? mysqli_fetch_row($result) : false;
}

// 兼容 mysql_num_rows()：返回结果集行数。
function mysql_num_rows($result) {
    return $result instanceof mysqli_result ? mysqli_num_rows($result) : 0;
}

// 兼容 mysql_num_fields()：返回结果集列数。
function mysql_num_fields($result) {
    return $result instanceof mysqli_result ? mysqli_num_fields($result) : 0;
}

// 兼容 mysql_affected_rows()：返回最近一次写操作影响行数。
function mysql_affected_rows($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_affected_rows($link) : -1;
}

// 兼容 mysql_insert_id()：返回最近插入产生的自增 ID。
function mysql_insert_id($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_insert_id($link) : 0;
}

// 兼容 mysql_free_result()：释放 mysqli 结果集，始终返回 true。
function mysql_free_result($result) {
    if ($result instanceof mysqli_result) {
        mysqli_free_result($result);
    }
    return true;
}

// 兼容 mysql_close()：关闭指定或全局连接；无连接视为成功。
function mysql_close($link = null) {
    $link = $link ?: gt_link();
    return $link ? @mysqli_close($link) : true;
}

// 兼容 mysql_set_charset()：设置连接字符集。
function mysql_set_charset($charset, $link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_set_charset($link, $charset) : false;
}

// 兼容 mysql_client_encoding()：返回当前连接字符集名，默认 utf8。
function mysql_client_encoding($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_character_set_name($link) : 'utf8';
}
