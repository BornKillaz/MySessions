<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once dirname(__DIR__) . '/mysessions.class.php';

$action = $argv[1] ?? 'help';
if (!in_array($action, ['key', 'install', 'gc'], true)) {
    fwrite(STDERR, "Usage: php bin/mysessions.php key|install|gc\n");
    exit($action === 'help' ? 0 : 2);
}
try {
    if ($action === 'key') {
        // Never invoke this command on each request or in a public CI log.
        echo MySessions::generateKey(), PHP_EOL;
        exit;
    }
    require_once dirname(__DIR__) . '/examples/bootstrap.php';
    $sessions = mySessionsFromEnvironment();
    if ($action === 'install') {
        $sessions->create_table();
        echo "MySessions table ready.\n";
    } else {
        $total = 0;
        // Bound work even if the database has a very large backlog.
        for ($i = 0; $i < 20; ++$i) {
            $removed = $sessions->collectGarbage(1000);
            $total += $removed;
            if ($removed < 1000) {
                break;
            }
        }
        printf("Removed %d expired sessions.\n", $total);
    }
} catch (Throwable $error) {
    $reason = $error instanceof PDOException ? 'database error ' . $error->getCode() : $error->getMessage();
    fwrite(STDERR, 'MySessions failed: ' . $reason . PHP_EOL);
    exit(1);
}
