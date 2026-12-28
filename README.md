# MySessions 2.0.0

**MySQL and MariaDB session storage for PHP 8**  
João Romão (IceBurn) · Original release in 2008 · GPL-3.0-or-later

Keep using `$_SESSION` while storing authenticated, encrypted data in InnoDB.
The browser receives an opaque random cookie. The database stores its SHA-256
digest, two timestamps and a binary ciphertext. One file contains the runtime.
No Composer dependencies or framework are required.

[Installation guide](INSTALL.md) | [API reference](documentation.txt) | [Test results](TESTING.md)

**Upgrading from v1?** The constructor, cookie and schema have changed. Read
[Migration](#migration-from-10) first. Existing users will need to sign in again.

## Quick start

1. Use a supported PHP 8 release with PDO MySQL, Session and Sodium. You need
   HTTPS, InnoDB, a dedicated connection to the writable database and permission
   to configure PHP sessions before emitting any output. Disable `session.auto_start`.
   Keep clocks synchronized across application nodes.
2. Run `php bin/mysessions.php key` once in a private terminal. Store the 64 hex
   characters in a secret manager. Use a separate key per application and
   environment. Give each node the same key. Never log it or regenerate it on each request.
3. Supply these environment variables to the example or CLI. The example uses
   PHP's `getenv()`. It does not load a file from your document root.

| Variable | Meaning |
| --- | --- |
| `MYSESSIONS_DSN` | e.g. `mysql:host=127.0.0.1;dbname=my_app;charset=utf8mb4` |
| `MYSESSIONS_USER` | Database login for this task |
| `MYSESSIONS_PASSWORD` | Database password |
| `MYSESSIONS_KEY` | The private key generated in step 2 |
| `MYSESSIONS_TABLE` | Optional. Defaults to `mysessions_v2` |

4. Install once with `php bin/mysessions.php install` using a setup account
   with CREATE and SELECT. Alternatively, import `sessions.sql` for the default
   table. The installer checks for InnoDB and the required column names. If the
   name already exists, check its full definition against the SQL before use.
   Grant the web account only SELECT, INSERT, UPDATE and DELETE on that table.
   The example connection assumes a local database. For a remote database,
   configure verified TLS on the PDO connection before passing it to MySessions.
5. Use the following code before any HTML or output. Adjust the include path to
   your private installation directory. Handle errors at the request boundary.

```php
<?php
declare(strict_types=1);

require_once __DIR__ . '/examples/bootstrap.php';

try {
    $session = mySessionsFromEnvironment();
    $session->session_start();

    $_SESSION['visits'] = ($_SESSION['visits'] ?? 0) + 1;
    $visits = $_SESSION['visits'];
    $session->commit();

    echo (int) $visits;
} catch (Throwable $error) {
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_abort();
    }
    error_log('Session operation failed (' . get_class($error) . ').');
    http_response_code(503);
    exit('Service temporarily unavailable.');
}
```

6. Run `php bin/mysessions.php gc` periodically under a scheduler with the same
   configuration, for example every five minutes. A run deletes at most 20 batches
   of 1,000 expired rows. Monitor the backlog and adjust the frequency.
   Expiry checks also run during requests. The scheduler reclaims space.

### Use your own connection

Only `mysessions.class.php` is required at runtime. Use `require_once` or the
included Composer classmap. Supply a **new, dedicated, non-persistent** PDO
MySQL connection in autocommit mode. Do not share it with your application
queries, start another transaction on it or change its attributes.

```php
require_once __DIR__ . '/mysessions.class.php';

$session = new MySessions(
    pdo: $sessionPdo,
    key: $privateHexKey,
    table: 'mysessions_v2',
    name: '__Host-MySessions',
    idleTimeout: 1800,
    absoluteTimeout: 28800,
    sameSite: 'Lax',
    lockTimeout: 5,
    maxBytes: 1048576
);
$session->session_start();
// Read or update $_SESSION here.
$session->commit();
```

### Authentication and logout

Verify credentials and CSRF tokens in your application. After verifying a
login or elevation request, rotate the ID **before** storing the new privileges.

```php
// The session is open and the credentials have already been verified.
$session->regenerate();
$_SESSION = [
    'user_id' => $verifiedUserId,
    'csrf' => bin2hex(random_bytes(32)),
];
$session->commit();
```

Use `$session->destroy()` during a separate, authenticated POST with a validated
CSRF token. Do not commit after logout. Revocation removes the stored row and
expires the cookie. An ID rotation immediately revokes the old ID. Coordinate
parallel browser requests during login and logout since a late response can
replace the browser cookie. A lost rotation response can require another login.
An ID rotation preserves the original absolute session deadline.

For an interactive counter, expose **only** `usage_example.php` on a private
HTTPS test site. Set `MYSESSIONS_DEMO=1` with a dedicated demo database/table
and key. Reload, rotate the ID and log out. Behind a trusted TLS terminator,
configure the web server to supply `HTTPS=on` only for verified HTTPS requests.
Never trust arbitrary forwarded headers. Disable the demo after testing.

## Storage, security and failure handling

* PHP strict mode checks the ID against the database. Only a session cookie
  with a `__Host-` prefix, Secure, HttpOnly, Path=/, no Domain and SameSite
  Lax or Strict is used. Enforce HTTPS at the web server and set HSTS where appropriate.
* Each ID contains 32 random bytes encoded in hex. InnoDB holds the digest.
  PHP Sodium encrypts serialized bytes with XChaCha20-Poly1305 and a fresh
  nonce per write. The table, cookie name, timestamps and ID digest are bound
  to the ciphertext. Authenticated data is verified before PHP decodes it.
  Limit stored values to scalars and arrays. Avoid object graphs and credentials.
* The data key lives outside the database. Losing it invalidates encrypted
  sessions. For key replacement, switch all nodes to a new key, a new cookie
  name and a fresh table together. Revoke previous sessions. A mismatched key
  is a hard failure, so a key-only replacement can leave clients unable to load
  their old cookies. There is no automatic key ring.
* Existing sessions use a locking read until commit, abort or logout. Close
  promptly, before API calls, streaming or slow work. New sessions use a plain
  INSERT. A collision cannot overwrite another row. Late writes fail after
  expiry. Unchanged sessions also get a new authenticated expiry and nonce.
* The class disables random GC and URL-based session IDs. It configures
  `php_serialize`, the PHP session handler and cookie policy for this request.
  Use one session mechanism per request. The PHP shutdown callback is a fallback.
  Explicit commit lets your code observe failures before sending a response.
* On an error, stop authorization-dependent work. Do not grant access if a
  read fails. Log a sanitized event, return a generic error and investigate.
  Use `display_errors=Off`, `log_errors=On` and `zend.exception_ignore_args=On`.
  Protect logs and backups. Never dump session data, cookies or keys.
* Encryption does not prevent theft of a live cookie, malicious application
  code, deletion of rows, or replay of a previously valid database snapshot.
  Prevent XSS and CSRF in the application. Enforce rate limits and review
  access to the database, key, backups and infrastructure.

## Migration from 1.0

Back up the deployment, create the separate v2 table and test sign-in,
parallel requests and logout. Change every entry point in a coordinated
deployment. Expire any old `sess` cookie with its original scope. Revoke v1
sessions before retiring the old system. Never import raw session data from
2008 into the v2 table. The package does not modify or delete the old table.

| In 1.0 | In 2.0 |
| --- | --- |
| `new MySessions()` and global `mysql_*` connection | `new MySessions($pdo, $key)` with a dedicated PDO connection |
| Public mutable properties | Validated constructor parameters |
| `$s->session_start()` | Same entry point, use `$s->commit()` to save explicitly |
| Always rotate and manually update the ID | `$s->regenerate()` on privilege changes |
| `$s->destroy(session_id())` | `$s->destroy()` also accepts the current ID for compatibility |
| `create_table()` per request | Run once with the installer or SQL |
| `debug()`, `optimize()`, URL rewriting | Removed |
| Callbacks on the application object | Internal handler registered by `session_start()` |
| Old `sessions` table and `sess` cookie | New `mysessions_v2` table and `__Host-MySessions` cookie |

Keep a separate rollback plan for the **application**, compatible with the
target PHP version. The 2008 class cannot run on PHP 8. No table conversion,
automatic fallback to legacy code or public deployment is performed.

## Further reading

* [PHP session settings and strict mode](https://www.php.net/manual/en/session.configuration.php)
* [Session callback contracts](https://www.php.net/manual/en/function.session-set-save-handler.php)
* [Rotation and concurrent requests](https://www.php.net/manual/en/function.session-regenerate-id.php)
* [InnoDB locking reads](https://dev.mysql.com/doc/refman/8.4/en/innodb-locking-reads.html)
* [Sodium authenticated encryption](https://www.php.net/manual/en/function.sodium-crypto-aead-xchacha20poly1305-ietf-encrypt.php)
* [Supported PHP releases](https://www.php.net/supported-versions.php)

Copyright (C) 2008, 2026 João Romão. Distributed under the GNU GPL version 3
or later, without warranty. See [LICENSE](LICENSE).
