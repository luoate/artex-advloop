<?php
// Ground-truth shim for SQLi-Labs on PHP 8+.
//
// 1. Re-implements the removed mysql_* API on top of mysqli, so the original
//    lab source runs unmodified on PHP 8.
// 2. On every new connection, tags the SQL session with the gateway's
//    X-GT-Request-ID so the MariaDB general log can be attributed per request.
//
// Loaded via php.ini auto_prepend_file.

$GLOBALS['__gt_mysqli'] = null;
$GLOBALS['__gt_last_result'] = null;
$GLOBALS['__gt_last_error'] = '';
$GLOBALS['__gt_tagged'] = null;

if (!defined('MYSQL_ASSOC')) define('MYSQL_ASSOC', MYSQLI_ASSOC);
if (!defined('MYSQL_NUM')) define('MYSQL_NUM', MYSQLI_NUM);
if (!defined('MYSQL_BOTH')) define('MYSQL_BOTH', MYSQLI_BOTH);

function gt_tag_connection($link) {
    $rid = $_SERVER['HTTP_X_GT_REQUEST_ID'] ?? '';
    if ($rid === '' || !($link instanceof mysqli)) {
        return;
    }
    if ($GLOBALS['__gt_tagged'] === $rid) {
        return;
    }
    $safe = $link->real_escape_string(preg_replace('/[^A-Za-z0-9._-]/', '', $rid));
    @$link->query("SET @gt_req='" . $safe . "'");
    $GLOBALS['__gt_tagged'] = $rid;
}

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

function mysql_pconnect($host = null, $user = null, $pass = null, $flags = 0) {
    return mysql_connect($host, $user, $pass, true, $flags);
}

function gt_link() {
    return $GLOBALS['__gt_mysqli'];
}

function mysql_select_db($db, $link = null) {
    $link = $link ?: gt_link();
    return $link ? @mysqli_select_db($link, $db) : false;
}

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

function mysql_error($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_error($link) : $GLOBALS['__gt_last_error'];
}

function mysql_errno($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_errno($link) : 0;
}

function mysql_real_escape_string($value, $link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_real_escape_string($link, $value) : addslashes($value);
}

function mysql_escape_string($value, $link = null) {
    return mysql_real_escape_string($value, $link);
}

function mysql_fetch_array($result, $mode = MYSQLI_BOTH) {
    return $result instanceof mysqli_result ? mysqli_fetch_array($result, $mode) : false;
}

function mysql_fetch_assoc($result) {
    return $result instanceof mysqli_result ? mysqli_fetch_assoc($result) : false;
}

function mysql_fetch_row($result) {
    return $result instanceof mysqli_result ? mysqli_fetch_row($result) : false;
}

function mysql_num_rows($result) {
    return $result instanceof mysqli_result ? mysqli_num_rows($result) : 0;
}

function mysql_num_fields($result) {
    return $result instanceof mysqli_result ? mysqli_num_fields($result) : 0;
}

function mysql_affected_rows($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_affected_rows($link) : -1;
}

function mysql_insert_id($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_insert_id($link) : 0;
}

function mysql_free_result($result) {
    if ($result instanceof mysqli_result) {
        mysqli_free_result($result);
    }
    return true;
}

function mysql_close($link = null) {
    $link = $link ?: gt_link();
    return $link ? @mysqli_close($link) : true;
}

function mysql_set_charset($charset, $link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_set_charset($link, $charset) : false;
}

function mysql_client_encoding($link = null) {
    $link = $link ?: gt_link();
    return $link ? mysqli_character_set_name($link) : 'utf8';
}
