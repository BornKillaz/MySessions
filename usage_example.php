<?php

declare(strict_types=1);

/**
 * MySessions 2 | João Romão | GPL-3.0-or-later
 * Isolated HTTPS demo. Use a separate database or table and key for this example.
 * Expose only this file, never the whole package.
 */
if (getenv('MYSESSIONS_DEMO') !== '1') {
    http_response_code(404);
    exit;
}
$https = $_SERVER['HTTPS'] ?? '';
if (!is_string($https) || !in_array(strtolower($https), ['on', '1'], true)) {
    http_response_code(400);
    exit('This demo requires HTTPS.');
}
header("Content-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET', 'POST'], true)) {
    header('Allow: GET, POST');
    http_response_code(405);
    exit;
}

try {
    require_once __DIR__ . '/examples/bootstrap.php';
    $session = mySessionsFromEnvironment();
    $session->session_start();

    $storedToken = $_SESSION['csrf'] ?? null;
    if ($method === 'POST') {
        $token = $_POST['csrf'] ?? null;
        if (!is_string($token) || !is_string($storedToken) || !hash_equals($storedToken, $token)) {
            $session->abort();
            http_response_code(403);
            exit('Invalid form token. Reload the page.');
        }
        if (($_POST['action'] ?? '') === 'logout') {
            $session->destroy();
            exit('Session closed.');
        }
        if (($_POST['action'] ?? '') !== 'rotate') {
            $session->abort();
            http_response_code(400);
            exit('Invalid action.');
        }
        // In an application, rotate after verifying credentials, before granting access.
        $session->regenerate();
        $storedToken = null;
    }

    $_SESSION['csrf'] = is_string($storedToken) ? $storedToken : bin2hex(random_bytes(32));
    $previous = $_SESSION['visits'] ?? 0;
    $visits = is_int($previous) ? $previous + 1 : 1;
    $_SESSION['visits'] = $visits;
    $csrf = htmlspecialchars($_SESSION['csrf'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $session->commit();
} catch (Throwable $error) {
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_abort();
    }
    error_log('MySessions demo failed (' . get_class($error) . ').');
    http_response_code(503);
    exit('The session service is unavailable.');
}
?>
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MySessions 2 demo</title>
<h1>MySessions 2</h1>
<p>Requests in this session: <strong><?= $visits ?></strong></p>
<p>Reload to increment the counter. Rotating the ID keeps the counter. Logout clears it.</p>
<form method="post">
    <input type="hidden" name="csrf" value="<?= $csrf ?>">
    <button name="action" value="rotate">Rotate session ID</button>
    <button name="action" value="logout">Log out</button>
</form>
</html>
