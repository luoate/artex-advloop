<?php
// PHP 8.1+ turns mysqli errors into exceptions; bWAPP expects false/->error.
mysqli_report(MYSQLI_REPORT_OFF);

// Reuse the SQLi-Labs PHP 8 shim, which re-implements mysql_* on top of mysqli
// and runs `SET @gt_req` on every connection so MariaDB's general log
// attributes each SQL statement to the gateway request (X-GT-Request-ID).
$gtShim = getenv('SQLI_GT_PREPEND') ?: __DIR__ . '/../sqli-labs/gt-prepend.php';
require_once $gtShim;
