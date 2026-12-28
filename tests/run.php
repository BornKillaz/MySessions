<?php

declare(strict_types=1);

// GPL-3.0-or-later. Run only against an isolated test database.
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
require_once dirname(__DIR__) . '/mysessions.class.php';

error_reporting(E_ALL);
set_error_handler(static function (int $severity, string $message, string $file, int $line): void {
    throw new ErrorException($message, 0, $severity, $file, $line);
});

function testConnection(): PDO
{
    $dsn = getenv('MYSESSIONS_TEST_DSN');
    if (!$dsn || !str_starts_with($dsn, 'mysql:')) {
        throw new RuntimeException('Set MYSESSIONS_TEST_DSN for a disposable MySQL or MariaDB database.');
    }
    return new PDO($dsn, (string) getenv('MYSESSIONS_TEST_USER'), (string) getenv('MYSESSIONS_TEST_PASSWORD'));
}

function check(bool $condition, string $label): void
{
    global $checks;
    if (!$condition) {
        throw new RuntimeException("FAIL: {$label}");
    }
    ++$checks;
}

function rejects(string $exception, callable $operation, string $label): void
{
    try {
        $operation();
    } catch (Throwable $error) {
        if (!$error instanceof $exception) {
            throw new RuntimeException("FAIL: {$label}, got " . get_class($error), 0, $error);
        }
        check(true, $label);
        return;
    }
    throw new RuntimeException("FAIL: {$label}, expected {$exception}");
}

function resumeSession(MySessions $sessions, string $id): void
{
    session_id($id);
    $sessions->session_start();
}

function rowFor(PDO $db, string $table, string $id): array|false
{
    $q = $db->prepare("SELECT * FROM `{$table}` WHERE session_hash = ?");
    $q->execute([hash('sha256', $id, true)]);
    return $q->fetch(PDO::FETCH_ASSOC);
}

// Use an independent interpreter and connection to exercise real InnoDB contention.
if (($argv[1] ?? '') === 'writer') {
    [$table, $key, $id] = json_decode(trim(fgets(STDIN)), true, 512, JSON_THROW_ON_ERROR);
    $sessions = new MySessions(testConnection(), $key, $table);
    // Output on stdout would send headers before starting the session.
    fwrite(STDERR, "ready\n");
    resumeSession($sessions, $id);
    $same = session_id() === $id;
    $n = ($_SESSION['count'] ?? 0) + 1;
    $_SESSION['count'] = $n;
    $sessions->commit();
    echo json_encode([$same, $n], JSON_THROW_ON_ERROR);
    exit;
}

function concurrentWriter(string $table, string $key, string $id, callable $release): array
{
    $pipes = [];
    $process = proc_open([PHP_BINARY, __FILE__, 'writer'], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start the second writer.');
    }
    fwrite($pipes[0], json_encode([$table, $key, $id], JSON_THROW_ON_ERROR) . "\n");
    fclose($pipes[0]);
    stream_set_timeout($pipes[2], 10);
    check(fgets($pipes[2]) === "ready\n", 'second worker started');
    usleep(180000);
    check(proc_get_status($process)['running'], 'concurrent request waited for the lock');
    $release();
    $result = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    check(proc_close($process) === 0 && $errors === '', 'second worker finished ' . $errors . $result);
    return json_decode($result, true, 512, JSON_THROW_ON_ERROR);
}

$checks = 0;
$db = testConnection();
$audit = testConnection();
$key = MySessions::generateKey();
$table = 'ms_test_' . bin2hex(random_bytes(10));
$sqlTable = $table . '_sql';
$created = [];
$s = new MySessions($db, $key, $table);
try {
    check(strlen($key) === 64 && $key !== MySessions::generateKey(), 'random application keys');
    check(!str_contains(print_r($s, true), $key), 'no key in debug output');
    rejects(LogicException::class, fn () => serialize($s), 'no serialization of secret state');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, 'short'), 'short key');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, str_repeat('x', 64)), 'non-hex key');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key, 'oops`'), 'unsafe table');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key, name: 'PHPSESSID'), 'host prefix');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key, sameSite: 'None'), 'SameSite');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key, idleTimeout: 0), 'idle timeout');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key, absoluteTimeout: 1), 'absolute timeout');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key, lockTimeout: 0), 'lock wait');
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key, maxBytes: 1), 'size limit');
    rejects(InvalidArgumentException::class, fn () => $s->collectGarbage(0), 'gc limit');
    rejects(LogicException::class, fn () => $s->commit(), 'no commit outside session');
    rejects(LogicException::class, fn () => $s->destroy(), 'no logout outside session');
    $db->beginTransaction();
    rejects(InvalidArgumentException::class, fn () => new MySessions($db, $key), 'existing transaction');
    rejects(LogicException::class, fn () => $s->create_table(), 'no DDL in transaction');
    check($db->inTransaction(), 'foreign transaction still open');
    $db->rollBack();

    // Same table shape from the installer and from the standalone SQL script.
    $sql = file_get_contents(dirname(__DIR__) . '/sessions.sql');
    $audit->exec(str_replace('`mysessions_v2`', "`{$sqlTable}`", $sql));
    $created[] = $sqlTable;
    check($s->create_table(), 'install');
    $created[] = $table;
    check($s->create_table(), 'repeat install');
    $ddl = fn ($name) => str_replace($name, 'TABLE_NAME', $audit->query("SHOW CREATE TABLE `{$name}`")->fetchColumn(1));
    check($ddl($table) === $ddl($sqlTable), 'schema parity');
    check(str_contains($ddl($table), 'ENGINE=InnoDB'), 'InnoDB');

    $untrusted = str_repeat('a', 64);
    resumeSession($s, $untrusted);
    $id = session_id();
    check($id !== $untrusted && preg_match('/^[a-f0-9]{64}$/D', $id) === 1, 'reject unissued ID');
    check(ini_get('session.use_strict_mode') === '1' && ini_get('session.use_only_cookies') === '1', 'strict and cookie-only');
    $c = session_get_cookie_params();
    check($c['secure'] && $c['httponly'] && $c['samesite'] === 'Lax', 'cookie flags');
    check($c['path'] === '/' && $c['domain'] === '' && $c['lifetime'] === 0, 'cookie scope');
    rejects(LogicException::class, fn () => $s->session_start(), 'double start');
    rejects(LogicException::class, fn () => $s->collectGarbage(), 'no deletion batches during request');
    rejects(InvalidArgumentException::class, fn () => $s->destroy($untrusted), 'logout scoped to current user');

    $value = ["Unicode 😃\0\xFF' \\ |", 0, false, null, ['nested' => random_bytes(72000)]];
    $_SESSION['profile'] = $value;
    $_SESSION['count'] = 1;
    $_SESSION['marker'] = 'PRIVATE_SESSION_CONTENT';
    $s->commit();
    $row = rowFor($audit, $table, $id);
    check($row && $row['session_hash'] === hash('sha256', $id, true), 'hashed index');
    check(!str_contains($row['payload'], 'PRIVATE_SESSION_CONTENT'), 'encrypted payload');
    check(!str_contains(implode('', $row), $id), 'no raw ID in row');
    resumeSession($s, $id);
    check($_SESSION['profile'] === $value, 'binary-safe round trip over 64 KiB');
    check($db->inTransaction(), 'row locked for existing session');
    $_SESSION['count'] = 5;
    check(session_reset() && $_SESSION['count'] === 1, 'reset restores stored state');
    check(session_create_id() !== $id, 'collision probe leaves active session intact');
    $s->commit();
    check(!$db->inTransaction(), 'unchanged write releases lock');
    check($row['payload'] !== rowFor($audit, $table, $id)['payload'], 'fresh authenticated ciphertext on renewal');

    resumeSession($s, $id);
    $_SESSION['count'] = 20;
    $s->abort();
    check(!$db->inTransaction() && $_SESSION === [], 'abort clears in-memory data and lock');
    resumeSession($s, $id);
    check($_SESSION['count'] === 1, 'abort rolls back changes');
    $_SESSION['count'] = 2;
    check(concurrentWriter($table, $key, $id, fn () => $s->commit()) === [true, 3], 'no lost update');

    resumeSession($s, $id);
    check($_SESSION['count'] === 3, 'concurrent result visible');
    check($s->regenerate(1), 'explicit rotation');
    $rotated = session_id();
    check($rotated !== $id && $_SESSION['profile'] === $value, 'rotate without data loss');
    $s->commit();
    check(rowFor($audit, $table, $id) === false, 'old ID revoked');
    check(rowFor($audit, $table, $rotated)['created_at'] === $row['created_at'], 'rotation preserves absolute age');
    resumeSession($s, $id);
    check(session_id() !== $id && $_SESSION === [], 'rotated ID cannot resume');
    $s->abort();
    resumeSession($s, $rotated);
    check(concurrentWriter($table, $key, $rotated, fn () => $s->destroy($rotated)) === [false, 1], 'logout wins against waiting request');
    check($_SESSION === [] && rowFor($audit, $table, $rotated) === false, 'logout clears data');
    check(session_status() === PHP_SESSION_NONE && !$db->inTransaction(), 'logout releases resources');

    resumeSession($s, 'bad-ID');
    check(session_id() !== 'bad-ID', 'malformed ID replaced');
    $id = session_id();
    $_SESSION['small'] = 'stored';
    $s->commit();
    $small = new MySessions($db, $key, $table, maxBytes: 128);
    resumeSession($small, $id);
    $_SESSION['huge'] = str_repeat('Z', 5000);
    rejects(LengthException::class, fn () => $small->commit(), 'limit enforced on write');
    check(!$db->inTransaction() && session_status() === PHP_SESSION_NONE, 'failed write releases resources');
    resumeSession($s, $id);
    check($_SESSION === ['small' => 'stored'], 'failed write preserves original data');
    $s->commit();

    $shortWait = new MySessions($db, $key, $table, lockTimeout: 1);
    $audit->beginTransaction();
    try {
        $held = $audit->prepare("SELECT session_hash FROM `{$table}` WHERE session_hash = ? FOR UPDATE");
        $held->execute([hash('sha256', $id, true)]);
        $held->closeCursor();
        $start = microtime(true);
        rejects(RuntimeException::class, fn () => resumeSession($shortWait, $id), 'row lock timeout fails closed');
        check(microtime(true) - $start >= 0.7, 'lock wait was enforced');
        check(!$db->inTransaction() && session_status() === PHP_SESSION_NONE, 'timeout leaves no transaction');
    } finally {
        $audit->rollBack();
    }
    resumeSession($s, $id);
    check($_SESSION === ['small' => 'stored'], 'lock timeout did not erase data');
    $s->commit();

    $missing = new MySessions($db, $key, $table . '_missing');
    resumeSession($missing, '');
    $_SESSION['x'] = 'do not silently accept a failed insert';
    rejects(PDOException::class, fn () => $missing->commit(), 'failed insert is reported');
    check(session_status() === PHP_SESSION_NONE && !$db->inTransaction(), 'insert failure cleanup');

    $wrong = new MySessions($db, MySessions::generateKey(), $table);
    rejects(RuntimeException::class, fn () => resumeSession($wrong, $id), 'wrong key');
    check(!$db->inTransaction() && $_SESSION === [], 'wrong key releases resources');
    $row = rowFor($audit, $table, $id);
    $mutate = $audit->prepare("UPDATE `{$table}` SET payload = ?, expires_at = ? WHERE session_hash = ?");
    $change = fn ($body, $expiry) => $mutate->execute([$body, $expiry, $row['session_hash']]);
    $altered = $row['payload'];
    $altered[0] = chr(ord($altered[0]) ^ 1);
    $change($altered, $row['expires_at']);
    rejects(RuntimeException::class, fn () => resumeSession($s, $id), 'tampered payload');
    $change($row['payload'], $row['expires_at'] + 1000);
    rejects(RuntimeException::class, fn () => resumeSession($s, $id), 'tampered expiry');
    $copy = $audit->prepare("INSERT INTO `{$table}` (session_hash, created_at, expires_at, payload) VALUES (?, ?, ?, ?)");
    $otherId = bin2hex(random_bytes(32));
    $copy->execute([hash('sha256', $otherId, true), $row['created_at'], $row['expires_at'], $row['payload']]);
    rejects(RuntimeException::class, fn () => resumeSession($s, $otherId), 'ciphertext bound to its own session ID');
    $change('short', $row['expires_at']);
    rejects(RuntimeException::class, fn () => resumeSession($s, $id), 'truncated payload');
    $change($row['payload'], time());
    resumeSession($s, $id);
    check(session_id() !== $id && $_SESSION === [], 'expired before cleanup');
    $s->commit();
    check($s->collectGarbage(1) === 1 && $s->collectGarbage() === 0, 'bounded idempotent cleanup');
    check(rowFor($audit, $table, $id) === false && rowFor($audit, $table, session_id()) !== false, 'cleanup preserves live rows');

    $audit->prepare("UPDATE `{$table}` SET expires_at = 1 WHERE session_hash = ?")->execute([hash('sha256', $otherId, true)]);
    $liveId = session_id();
    resumeSession($s, $liveId);
    check(session_gc() === 1, 'explicit native GC removes only expired sessions');
    $s->commit();
    check(rowFor($audit, $table, $liveId) !== false, 'native GC preserves current session');

    $brief = new MySessions($db, $key, $table, idleTimeout: 2, absoluteTimeout: 3, sameSite: 'Strict');
    resumeSession($brief, '');
    check(session_get_cookie_params()['samesite'] === 'Strict', 'strict cookie option');
    $shortId = session_id();
    $_SESSION['marker'] = 'short';
    $brief->commit();
    $born = (int) rowFor($audit, $table, $shortId)['created_at'];
    while (time() <= $born) {
        usleep(20000);
    }
    resumeSession($brief, $shortId);
    check($_SESSION['marker'] === 'short', 'live short session');
    $brief->commit();
    check((int) rowFor($audit, $table, $shortId)['expires_at'] === $born + 3, 'idle renewal capped at absolute age');
    while (time() < $born + 3) {
        usleep(20000);
    }
    resumeSession($brief, $shortId);
    check(session_id() !== $shortId && $_SESSION === [], 'absolute timeout without cleanup');
    $brief->destroy();

    $idleTest = new MySessions($db, $key, $table, idleTimeout: 2);
    resumeSession($idleTest, '');
    $fresh = session_id();
    $_SESSION['x'] = 1;
    $idleTest->commit();
    resumeSession($idleTest, $fresh);
    $deadline = (int) rowFor($audit, $table, $fresh)['expires_at'];
    while (time() < $deadline) {
        usleep(20000);
    }
    rejects(RuntimeException::class, fn () => $idleTest->commit(), 'expiry while request holds the lock');
    check(!$db->inTransaction(), 'late writer released lock');
    resumeSession($idleTest, $fresh);
    check(session_id() !== $fresh && $_SESSION === [], 'late write cannot revive idle session');
    $idleTest->destroy();

    printf("PASS | PHP %s | %s | %d checks\n", PHP_VERSION, $audit->getAttribute(PDO::ATTR_SERVER_VERSION), $checks);
} finally {
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_abort();
    }
    if ($db->inTransaction()) {
        $db->rollBack();
    }
    foreach ($created as $createdTable) {
        $audit->exec("DROP TABLE `{$createdTable}`");
    }
}
