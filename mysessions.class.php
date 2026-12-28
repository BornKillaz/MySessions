<?php

declare(strict_types=1);

/**
 * MySessions 2.0.0 | MySQL-backed PHP sessions
 * Copyright (C) 2008, 2026 João Romão (IceBurn, iceburn.info)
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This program is distributed without any warranty. See LICENSE.
 * PHP 8 rewrite of the original 2008 PHPClasses release.
 */

/**
 * One instance and one dedicated, non-persistent PDO connection per request.
 * Start before output. Call commit() as soon as you are done with $_SESSION.
 */
final class MySessions
{
    public const VERSION = '2.0.0';

    private MySessionsHandler $handler;

    /** @var 'Lax'|'Strict' */
    private string $sameSite;

    /**
     * @param string $key 64 hexadecimal characters, generated once per application.
     * @param int $idleTimeout Inactivity limit in seconds.
     * @param int $absoluteTimeout Maximum age in seconds, including rotations.
     * @param int $lockTimeout Maximum InnoDB row lock wait in seconds.
     * @param int $maxBytes Maximum serialized session size, before encryption.
     */
    public function __construct(
        PDO $pdo,
        #[\SensitiveParameter] string $key,
        string $table = 'mysessions_v2',
        private string $name = '__Host-MySessions',
        private int $idleTimeout = 1800,
        int $absoluteTimeout = 28800,
        string $sameSite = 'Lax',
        int $lockTimeout = 5,
        int $maxBytes = 1048576
    ) {
        if (!function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
            throw new RuntimeException('MySessions requires PHP Sodium with XChaCha20-Poly1305.');
        }
        if (!preg_match('/\A[a-fA-F0-9]{64}\z/', $key)) {
            throw new InvalidArgumentException('Supply a 32-byte random key encoded as 64 hex digits.');
        }
        if (!preg_match('/\A__Host-[A-Za-z][A-Za-z0-9_-]{0,55}\z/', $name)) {
            throw new InvalidArgumentException('Use a unique __Host- cookie name, e.g. __Host-MySessions.');
        }
        if (!in_array($sameSite, ['Lax', 'Strict'], true)) {
            throw new InvalidArgumentException('SameSite must be Lax or Strict.');
        }
        $this->sameSite = $sameSite;
        if ($idleTimeout < 1 || $absoluteTimeout < $idleTimeout || $absoluteTimeout > 31536000) {
            throw new InvalidArgumentException('Require 1 <= idleTimeout <= absoluteTimeout <= 31536000.');
        }
        if (time() > PHP_INT_MAX - $absoluteTimeout) {
            throw new RuntimeException('Session timestamps exceed this PHP build. Use 64-bit PHP.');
        }
        if ($lockTimeout < 1 || $lockTimeout > 60 || $maxBytes < 128 || $maxBytes > 8388608) {
            throw new InvalidArgumentException('Invalid lock timeout or session size limit.');
        }
        if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'mysql'
            || $pdo->getAttribute(PDO::ATTR_PERSISTENT)
            || !$pdo->getAttribute(PDO::ATTR_AUTOCOMMIT)
            || $pdo->inTransaction()) {
            throw new InvalidArgumentException('Use a dedicated, non-persistent PDO MySQL connection in autocommit mode.');
        }
        if (!$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION)
            || !$pdo->setAttribute(PDO::ATTR_EMULATE_PREPARES, false)
            || !$pdo->setAttribute(PDO::ATTR_CASE, PDO::CASE_NATURAL)) {
            throw new RuntimeException('Cannot configure the session connection.');
        }
        $pdo->exec('SET SESSION innodb_lock_wait_timeout = ' . $lockTimeout);
        $this->handler = new MySessionsHandler(
            $pdo, sodium_hex2bin($key), $table, $name, $idleTimeout, $absoluteTimeout, $maxBytes
        );
    }

    /** Generate once during setup. Keep the returned secret outside the web root. */
    public static function generateKey(): string
    {
        return bin2hex(random_bytes(32));
    }

    /** Installation only. Does not import v1 data or replace an existing table. */
    public function create_table(): bool
    {
        return $this->handler->install();
    }

    /** Expired rows are always rejected on access, even if the cleanup job is late. */
    public function collectGarbage(int $limit = 1000): int
    {
        return $this->handler->purge($limit);
    }

    /** Configure PHP and register its object-based handler only when starting. */
    public function session_start(): bool
    {
        if (session_status() !== PHP_SESSION_NONE || headers_sent()) {
            throw new LogicException('Start before output, with session.auto_start disabled and no session open.');
        }
        foreach ([
            'session.use_cookies' => '1',
            'session.use_only_cookies' => '1',
            'session.use_trans_sid' => '0',
            'session.use_strict_mode' => '1',
            'session.serialize_handler' => 'php_serialize',
            'session.gc_probability' => '0',
            'session.gc_maxlifetime' => (string) $this->idleTimeout,
            'session.cache_limiter' => 'nocache',
        ] as $option => $value) {
            if (ini_get($option) !== $value && ini_set($option, $value) === false) {
                throw new RuntimeException('Cannot configure ' . $option . '.');
            }
        }

        $cookie = ['lifetime' => 0] + $this->cookieOptions();
        if (session_name($this->name) === false
            || session_name() !== $this->name
            || !session_set_cookie_params($cookie)
            || array_diff_assoc($cookie, session_get_cookie_params()) !== []
            || !session_set_save_handler($this->handler, true)) {
            throw new RuntimeException('Cannot configure PHP sessions.');
        }

        // PHP can parse a cookie with square brackets as an array.
        if (isset($_COOKIE[$this->name]) && !is_string($_COOKIE[$this->name])) {
            unset($_COOKIE[$this->name]);
        }
        try {
            if (!session_start() || !$this->handler->isOpen()) {
                throw new RuntimeException('Could not start the session.');
            }
        } catch (Throwable $error) {
            $this->discard();
            // Older PHP 8 releases can wrap a validateId() exception in an engine
            // Error. Expose a consistent failure while preserving the cause chain.
            throw new RuntimeException('MySessions could not load the session.', 0, $error);
        }
        return true;
    }

    /** Call immediately before assigning a newly authenticated identity or extra privileges. */
    public function regenerate(int|bool $force = true): bool
    {
        $this->requireActive();
        if (headers_sent()) {
            throw new LogicException('Rotate before output.');
        }
        // The legacy argument is accepted. An explicit rotation always rotates.
        try {
            $birth = $this->handler->createdAt();
            if (!session_regenerate_id(true)) {
                throw new RuntimeException('Could not rotate the session ID.');
            }
            $this->handler->preserveCreationTime($birth);
        } catch (Throwable $error) {
            $this->discard();
            throw $error;
        }
        return true;
    }

    /** Write now so persistence failures can be handled before sending a response. */
    public function commit(): void
    {
        $this->requireActive();
        try {
            if (!session_write_close() || !$this->handler->wasSaved()) {
                throw new RuntimeException('Could not persist the session.');
            }
        } catch (Throwable $error) {
            $this->discard();
            throw $error;
        }
    }

    /** Release the lock without writing changes. Clears the in-memory session. */
    public function abort(): void
    {
        $this->requireActive();
        $this->discard();
    }

    /** Logout. The optional v1 argument can refer only to this active session. */
    public function destroy(#[\SensitiveParameter] ?string $id = null): bool
    {
        $this->requireActive();
        $active = session_id();
        if ($active === false || ($id !== null && !hash_equals($active, $id))) {
            throw new InvalidArgumentException('Only the active session can be destroyed.');
        }
        try {
            if (!session_destroy()) {
                throw new RuntimeException('Session revocation failed.');
            }
        } finally {
            $this->discard();
            unset($_COOKIE[$this->name]);
        }
        if (headers_sent() || !setcookie($this->name, '', ['expires' => 1] + $this->cookieOptions())) {
            throw new RuntimeException('Session revoked, but the browser cookie could not be cleared.');
        }
        return true;
    }

    /** @return array{path: string, domain: string, secure: bool, httponly: bool, samesite: 'Lax'|'Strict'} */
    private function cookieOptions(): array
    {
        return ['path' => '/', 'domain' => '', 'secure' => true, 'httponly' => true, 'samesite' => $this->sameSite];
    }

    private function requireActive(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE || !$this->handler->isOpen()) {
            throw new LogicException('This instance has no open session.');
        }
    }

    private function discard(): void
    {
        try {
            if (session_status() === PHP_SESSION_ACTIVE) {
                session_abort();
            }
        } finally {
            $_SESSION = [];
            $this->handler->close();
        }
    }

    private function __clone()
    {
    }
}

/**
 * @internal Session extension callbacks. Use MySessions as the application API.
 * One locking read covers strict ID validation, deserialization and the final write.
 */
final class MySessionsHandler implements SessionHandlerInterface, SessionIdInterface, SessionUpdateTimestampHandlerInterface
{
    private bool $open = false;
    private bool $saved = false;
    private bool $ownsTransaction = false;
    private ?string $issued = null;
    private ?string $current = null;
    private string $original = '';
    private int $created = 0;
    private int $deadline = 0;

    public function __construct(
        private PDO $db,
        #[\SensitiveParameter] private string $secret,
        private string $table,
        private string $name,
        private int $idle,
        private int $absolute,
        private int $maxBytes
    ) {
        if (!preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,63}\z/', $table)) {
            throw new InvalidArgumentException('Invalid MySessions table name.');
        }
    }

    public function __debugInfo(): array
    {
        return ['open' => $this->open, 'saved' => $this->saved];
    }

    public function __serialize(): array
    {
        throw new LogicException('Do not serialize the session handler.');
    }

    private function __clone()
    {
    }

    public function isOpen(): bool
    {
        return $this->open;
    }

    public function wasSaved(): bool
    {
        return $this->saved;
    }

    public function createdAt(): int
    {
        if ($this->deadline <= time()) {
            throw new RuntimeException('Session expired during the request.');
        }
        return $this->created;
    }

    public function preserveCreationTime(int $timestamp): void
    {
        $this->created = $timestamp;
        $this->deadline = min($this->deadline, $timestamp + $this->absolute);
    }

    public function install(): bool
    {
        $this->requireIdle();
        $this->db->exec("CREATE TABLE IF NOT EXISTS `{$this->table}` (
            `session_hash` BINARY(32) NOT NULL,
            `created_at` BIGINT UNSIGNED NOT NULL,
            `expires_at` BIGINT UNSIGNED NOT NULL,
            `payload` MEDIUMBLOB NOT NULL,
            PRIMARY KEY (`session_hash`),
            KEY `by_expiry` (`expires_at`)
        ) ENGINE=InnoDB");
        $engine = $this->query(
            'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
            [$this->table]
        )->fetchColumn();
        if ($engine !== 'InnoDB') {
            throw new RuntimeException('MySessions requires an InnoDB table.');
        }
        $this->db->query("SELECT session_hash, created_at, expires_at, payload FROM `{$this->table}` LIMIT 0");
        return true;
    }

    public function open(string $path, string $name): bool
    {
        // session_reset() reopens the same handler without closing it first.
        if ($this->open && $this->current !== null && $name === $this->name) {
            return true;
        }
        $this->requireIdle();
        if ($name !== $this->name || !ini_get('session.use_strict_mode')) {
            throw new LogicException('Use MySessions::session_start() to initialize the session.');
        }
        $this->open = true;
        $this->saved = false;
        return true;
    }

    public function close(): bool
    {
        $this->open = false;
        $this->current = $this->issued = null;
        $this->original = '';
        $this->created = $this->deadline = 0;
        $this->rollback();
        return true;
    }

    public function create_sid(): string
    {
        $id = bin2hex(random_bytes(32));
        $this->issued = hash('sha256', $id, true);
        return $id;
    }

    public function validateId(#[\SensitiveParameter] string $id): bool
    {
        if (!preg_match('/\A[0-9a-f]{64}\z/', $id)) {
            return false;
        }
        $hash = hash('sha256', $id, true);
        if ($hash === $this->current) {
            return true;
        }
        // PHP also probes for collisions during session_create_id() and rotation.
        // Those probes must never replace the lock on an already active session.
        if ($this->issued === $hash || $this->current !== null) {
            return (bool) $this->query(
                "SELECT 1 FROM `{$this->table}` WHERE session_hash = ?", [$hash]
            )->fetchColumn();
        }
        if (!$this->open || $this->db->inTransaction()) {
            throw new LogicException('Unexpected session validation context.');
        }

        if (!$this->db->beginTransaction()) {
            throw new RuntimeException('Cannot begin the session transaction.');
        }
        $this->ownsTransaction = true;
        try {
            $row = $this->query(
                "SELECT created_at, expires_at, payload FROM `{$this->table}` WHERE session_hash = ? FOR UPDATE",
                [$hash]
            )->fetch(PDO::FETCH_ASSOC);
            // Check time after waiting for any concurrent writer.
            $now = time();
            if ($row === false) {
                $this->rollback();
                return false;
            }
            if (!is_string($row['payload'] ?? null)) {
                throw new RuntimeException('Invalid session record.');
            }
            $created = self::timestamp($row['created_at'] ?? null);
            $expires = self::timestamp($row['expires_at'] ?? null);
            if ($expires <= $now || $created <= $now - $this->absolute) {
                $this->rollback();
                return false;
            }
            $this->original = $this->decrypt($row['payload'], $this->context($hash, $created, $expires));
            $this->current = $hash;
            $this->created = $created;
            $this->deadline = min($expires, $created + $this->absolute);
            return true;
        } catch (Throwable $error) {
            $this->rollback();
            throw $error;
        }
    }

    public function read(#[\SensitiveParameter] string $id): string
    {
        $hash = hash('sha256', $id, true);
        if ($this->current === $hash) {
            if ($this->deadline <= time()) {
                throw new RuntimeException('Session expired during the request.');
            }
            return $this->original;
        }
        if (!$this->open || $this->issued !== $hash || $this->current !== null) {
            throw new RuntimeException('The session ID was neither validated nor generated here.');
        }
        $this->current = $hash;
        $this->created = time();
        $this->deadline = $this->created + $this->idle;
        return '';
    }

    /** Payload and both timestamps are authenticated together. Re-seal on renewal. */
    public function updateTimestamp(#[\SensitiveParameter] string $id, #[\SensitiveParameter] string $data): bool
    {
        return $this->write($id, $data);
    }

    public function write(#[\SensitiveParameter] string $id, #[\SensitiveParameter] string $data): bool
    {
        try {
            $hash = $this->checkCurrent($id);
            $now = time();
            if ($this->deadline <= $now) {
                throw new RuntimeException('Session expired during the request.');
            }
            if (strlen($data) > $this->maxBytes) {
                throw new LengthException('Session exceeds its configured size limit.');
            }
            $expires = min($now + $this->idle, $this->created + $this->absolute);
            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
            $payload = $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $data, $this->context($hash, $this->created, $expires), $nonce, $this->secret
            );
            if ($this->ownsTransaction) {
                $this->query(
                    "UPDATE `{$this->table}` SET expires_at = ?, payload = ? WHERE session_hash = ?",
                    [$expires, $payload, $hash]
                );
                $this->finishTransaction();
            } else {
                // Never overwrite an existing ID on a new session, even on collision.
                $this->query(
                    "INSERT INTO `{$this->table}` (session_hash, created_at, expires_at, payload) VALUES (?, ?, ?, ?)",
                    [$hash, $this->created, $expires, $payload]
                );
            }
            $this->saved = true;
            return true;
        } finally {
            $this->rollback();
        }
    }

    /** PHP calls this both for logout and for session_regenerate_id(true). */
    public function destroy(#[\SensitiveParameter] string $id): bool
    {
        try {
            $hash = $this->checkCurrent($id);
            if ($this->ownsTransaction) {
                $this->query("DELETE FROM `{$this->table}` WHERE session_hash = ?", [$hash]);
                $this->finishTransaction();
            }
            $this->current = null;
            return true;
        } finally {
            $this->rollback();
        }
    }

    /** Explicit session_gc() uses the stored deadlines. Prefer the separate CLI job. */
    public function gc(int $max_lifetime): int
    {
        if ($this->ownsTransaction !== $this->db->inTransaction()) {
            throw new LogicException('Cannot run GC in a foreign transaction.');
        }
        return $this->deleteExpired(1000);
    }

    public function purge(int $limit): int
    {
        $this->requireIdle();
        if ($limit < 1 || $limit > 10000) {
            throw new InvalidArgumentException('Cleanup batch size must be between 1 and 10000.');
        }
        return $this->deleteExpired($limit);
    }

    private function deleteExpired(int $limit): int
    {
        return $this->query(
            "DELETE FROM `{$this->table}` WHERE expires_at <= ? ORDER BY expires_at LIMIT {$limit}", [time()]
        )->rowCount();
    }

    private function checkCurrent(#[\SensitiveParameter] string $id): string
    {
        $hash = hash('sha256', $id, true);
        if (!$this->open || $hash !== $this->current || $this->ownsTransaction !== $this->db->inTransaction()) {
            throw new LogicException('Session state changed unexpectedly.');
        }
        return $hash;
    }

    private static function timestamp(mixed $value): int
    {
        if ((!is_int($value) && !(is_string($value) && preg_match('/\A[0-9]{1,12}\z/', $value)))
            || $value < 1 || $value > min(PHP_INT_MAX, 253402300799)) {
            throw new RuntimeException('Invalid session timestamp.');
        }
        return (int) $value;
    }

    private function context(string $hash, int $created, int $expires): string
    {
        return "MySessions/2\0{$this->table}\0{$this->name}\0{$created}\0{$expires}\0" . $hash;
    }

    private function decrypt(#[\SensitiveParameter] string $payload, string $context): string
    {
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $overhead = $n + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES;
        if (strlen($payload) < $overhead || strlen($payload) > $this->maxBytes + $overhead) {
            throw new RuntimeException('Invalid stored session size.');
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($payload, $n), $context, substr($payload, 0, $n), $this->secret
        );
        if ($plain === false) {
            throw new RuntimeException('Session authentication failed. Check the storage and application key.');
        }
        return $plain;
    }

    /** @param list<string|int> $params */
    private function query(string $sql, #[\SensitiveParameter] array $params): PDOStatement
    {
        $statement = $this->db->prepare($sql);
        $statement->execute($params);
        return $statement;
    }

    private function requireIdle(): void
    {
        if ($this->open || $this->db->inTransaction()) {
            throw new LogicException('A dedicated, idle session connection is required.');
        }
    }

    private function finishTransaction(): void
    {
        if (!$this->db->commit()) {
            throw new RuntimeException('Could not commit the session transaction.');
        }
        $this->ownsTransaction = false;
    }

    private function rollback(): void
    {
        if ($this->ownsTransaction) {
            $this->ownsTransaction = false;
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
        }
    }
}
