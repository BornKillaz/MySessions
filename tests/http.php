<?php

declare(strict_types=1);

// Local test harness. Simulates the trusted HTTPS flag set by a TLS terminator.
// It does not perform TLS and must never be deployed as an application router.
if (PHP_SAPI === 'cli-server' && getenv('MYSESSIONS_TEST_ROUTER') === 'loopback'
    && ($_SERVER['REMOTE_ADDR'] ?? '') === '127.0.0.1') {
    if ($_SERVER['REQUEST_URI'] !== '/plain') {
        $_SERVER['HTTPS'] = 'on';
    }
    require dirname(__DIR__) . '/usage_example.php';
    exit;
}
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once dirname(__DIR__) . '/mysessions.class.php';

function verifyHttp(bool $ok, string $message): void
{
    global $checks;
    if (!$ok) {
        throw new RuntimeException('HTTP check failed: ' . $message);
    }
    ++$checks;
}

/** @return array{int, string, string, string, string} */
function sendRequest(string $path, string $cookie = '', ?array $post = null): array
{
    global $address;
    $socket = stream_socket_client("tcp://{$address}", $code, $message, 5);
    if (!$socket) {
        throw new RuntimeException('No test server.');
    }
    stream_set_timeout($socket, 8);
    $method = $post === null ? 'GET' : 'POST';
    $data = $post === null ? '' : http_build_query($post);
    $request = "{$method} {$path} HTTP/1.0\r\nHost: {$address}\r\nConnection: close\r\n";
    if ($cookie !== '') {
        $request .= "Cookie: __Host-MySessions={$cookie}\r\n";
    }
    if ($post !== null) {
        $request .= "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " . strlen($data) . "\r\n";
    }
    fwrite($socket, $request . "\r\n" . $data);
    $reply = stream_get_contents($socket);
    fclose($socket);
    if (!is_string($reply) || !str_contains($reply, "\r\n\r\n") || !str_starts_with($reply, 'HTTP/')) {
        throw new RuntimeException('Incomplete HTTP response from the local test server.');
    }
    [$headers, $body] = explode("\r\n\r\n", $reply, 2);
    $status = (int) explode(' ', $headers)[1];
    preg_match('/^Set-Cookie: __Host-MySessions=([^;]+)/mi', $headers, $id);
    preg_match('/name="csrf" value="([a-f0-9]{64})"/', $body, $csrf);
    return [$status, $headers, $body, $id[1] ?? '', $csrf[1] ?? ''];
}

$checks = 0;
$table = 'ms_http_' . bin2hex(random_bytes(10));
$env = getenv();
foreach (['DSN', 'USER', 'PASSWORD'] as $setting) {
    $value = getenv('MYSESSIONS_TEST_' . $setting);
    if ($value === false || $value === '') {
        throw new RuntimeException('Configure MYSESSIONS_TEST_' . $setting . ' for a disposable test database.');
    }
    $env['MYSESSIONS_' . $setting] = $value;
}
$env['MYSESSIONS_KEY'] = MySessions::generateKey();
$env['MYSESSIONS_TABLE'] = $table;
$env['MYSESSIONS_DEMO'] = '1';
$env['MYSESSIONS_TEST_ROUTER'] = 'loopback';
$db = new PDO($env['MYSESSIONS_DSN'], $env['MYSESSIONS_USER'], $env['MYSESSIONS_PASSWORD']);
$session = new MySessions($db, $env['MYSESSIONS_KEY'], $table);
$session->create_table();

$server = null;
try {
    $listener = stream_socket_server('tcp://127.0.0.1:0', $code, $message);
    $address = stream_socket_get_name($listener, false);
    fclose($listener);
    $log = tmpfile();
    $server = proc_open(
        [PHP_BINARY, '-d', 'display_errors=1', '-d', 'error_reporting=-1', '-S', $address, __FILE__],
        [0 => ['pipe', 'r'], 1 => $log, 2 => $log], $pipes, __DIR__, $env
    );
    if (!is_resource($server)) {
        throw new RuntimeException('Failed to launch PHP test server.');
    }
    fclose($pipes[0]);
    for ($i = 0; $i < 100; ++$i) {
        $ready = @stream_socket_client("tcp://{$address}", $code, $message, 0.1);
        if ($ready) {
            fclose($ready);
            break;
        }
        usleep(20000);
    }
    verifyHttp($i < 100 && proc_get_status($server)['running'], 'server start');
    verifyHttp(sendRequest('/plain')[0] === 400, 'demo rejects plain HTTP');
    [$status, $headers, $body, $id, $csrf] = sendRequest('/');
    verifyHttp($status === 200 && str_contains($body, '<strong>1</strong>'), 'first request');
    verifyHttp(strlen($id) === 64 && strlen($csrf) === 64 && $id !== $csrf, 'cookie and separate CSRF token');
    verifyHttp(!str_contains($body, $id), 'no session ID in the page');
    foreach (['path=/', 'secure', 'httponly', 'samesite=lax'] as $flag) {
        verifyHttp(str_contains(strtolower($headers), $flag), 'cookie attribute ' . $flag);
    }
    verifyHttp(!preg_match('/^Set-Cookie:.*(?:Domain=|Max-Age=|Expires=)/mi', $headers), 'host-only session cookie');
    verifyHttp(str_contains(strtolower($headers), 'no-store'), 'no shared caching');
    verifyHttp(str_contains(sendRequest('/?__Host-MySessions=' . $id)[2], '<strong>1</strong>'), 'URL cannot resume session');
    verifyHttp(sendRequest('/', '', ['__Host-MySessions' => $id, 'csrf' => $csrf, 'action' => 'logout'])[0] === 403, 'POST ID ignored');
    verifyHttp(sendRequest('/', $id, ['action' => 'logout', 'csrf' => 'wrong'])[0] === 403, 'invalid CSRF rejected');
    verifyHttp(str_contains(sendRequest('/', $id)[2], '<strong>2</strong>'), 'cookie resumes session');
    [$status, , $body, $rotated, $token] = sendRequest('/', $id, ['action' => 'rotate', 'csrf' => $csrf]);
    verifyHttp($status === 200 && str_contains($body, '<strong>3</strong>'), 'rotation retains counter');
    verifyHttp(strlen($rotated) === 64 && $id !== $rotated && $token !== $csrf, 'new cookie and CSRF token');
    verifyHttp(str_contains(sendRequest('/', $id)[2], '<strong>1</strong>'), 'old cookie revoked');
    [$status, $headers, $body] = sendRequest('/', $rotated, ['action' => 'logout', 'csrf' => $token]);
    verifyHttp($status === 200 && $body === 'Session closed.', 'valid logout');
    verifyHttp((bool) preg_match('/^Set-Cookie: __Host-MySessions=.*Max-Age=0/mi', $headers), 'cookie expired');
    verifyHttp(str_contains(sendRequest('/', $rotated)[2], '<strong>1</strong>'), 'logged out cookie rejected');
    rewind($log);
    verifyHttp(!preg_match('/(Deprecated|Warning|Notice|Fatal error|demo failed)/i', stream_get_contents($log)), 'clean server log');
    printf("HTTP PASS | PHP %s | %s | %d checks\n", PHP_VERSION, $db->getAttribute(PDO::ATTR_SERVER_VERSION), $checks);
} finally {
    if (is_resource($server)) {
        proc_terminate($server);
        proc_close($server);
    }
    $db->exec("DROP TABLE `{$table}`");
}
