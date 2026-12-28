# MySessions 2.0.0 | Installation and migration guide

João Romão (IceBurn) · PHP 8 · MySQL or MariaDB · GPL-3.0-or-later

**Upgrading from version 1.0 requires a new database table, a dedicated PDO
connection and an application secret.** The installer leaves the old table
untouched. Users must sign in again. The 2008 release cannot run on PHP 8.

## 1. Prepare the server

- Back up the code and database. Test the change in a separate environment.
- Use a maintained PHP 8 release with `pdo_mysql`, `session` and `sodium` enabled.
  Enforce HTTPS, use InnoDB and synchronize the clocks on all application servers.
- Extract the package outside the public document root. The only runtime file
  required for direct integration is `mysessions.class.php`. Composer is optional.
- Disable `session.auto_start` and `display_errors`. Enable `log_errors` and
  `zend.exception_ignore_args`. The host must allow the class to configure
  PHP session settings before your application sends output.

## 2. Configure the key and database

Run this command **once** in a private terminal.

```sh
php bin/mysessions.php key
```

Keep the 64 hexadecimal characters in a secret manager. All servers running the
same application need the same key. Use a different key for each environment.

Set these environment variables for PHP and the scheduled cleanup job. The
example reads them with `getenv()`. It does not create or read a secrets file.

| Variable | Value |
| --- | --- |
| `MYSESSIONS_DSN` | Example `mysql:host=127.0.0.1;dbname=my_app;charset=utf8mb4` |
| `MYSESSIONS_USER` | Database username |
| `MYSESSIONS_PASSWORD` | Database password |
| `MYSESSIONS_KEY` | The private key generated above |
| `MYSESSIONS_TABLE` | Optional. Defaults to `mysessions_v2` |

Run the installer with an account that has CREATE and SELECT privileges.

```sh
php bin/mysessions.php install
```

Alternatively, import `sessions.sql` for the default table. Grant the web account
only SELECT, INSERT, UPDATE and DELETE on the session table. For a remote
database, configure TLS with certificate verification on your PDO connection
before passing it to the class.

## 3. Start and save a session

Adjust the include path to your installation. Run this before sending any
HTML or other output. Return a generic message if the session cannot be saved.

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

To use your own configuration, call `new MySessions($pdo, $key)`. Use a
dedicated, non-persistent PDO MySQL connection with autocommit enabled and
no active transaction. Close the session promptly so other requests for the
same session can proceed.

| Method | When to call it |
| --- | --- |
| `$session->session_start()` | Before reading or changing `$_SESSION` |
| `$session->regenerate()` | After checking credentials and before granting privileges |
| `$session->commit()` | To save changes and release the lock before responding |
| `$session->abort()` | To discard uncommitted changes and clear the in-memory copy |
| `$session->destroy()` | To end the current session and expire its cookie. Skip `commit()` afterwards. |

The default limits are 30 minutes of inactivity and 8 hours from creation.
Rotating the ID preserves the original absolute deadline. Coordinate parallel
requests during sign-in and logout. A late response can replace the browser
cookie and require another sign-in.

## 4. Schedule cleanup

In Plesk or cron, schedule `php bin/mysessions.php gc` every five minutes.
Use absolute paths for the PHP executable and script. Each run deletes up to
20,000 expired rows. The handler rejects expired sessions even if the cleanup
job has yet to run.

## 5. Verify the deployment and switch over

On a private HTTPS test site, expose only `usage_example.php`. Keep the other
files accessible through PHP includes. Use a separate table and key, then
set `MYSESSIONS_DEMO=1`. Check that the counter increases on each reload,
continues after ID rotation and starts at 1 after logout and a fresh visit.
Disable the demo when finished.

The example validates CSRF tokens on POST requests. Your application remains
responsible for authentication, permissions, XSS prevention, request validation
and rate limiting.

Update every entry point together. Revoke legacy sessions and expire the old
`sess` cookie using its original path and domain. Do not import version 1 data.
If the key is lost or replaced, move every server to a fresh table, cookie
name and key together. Require users to sign in again. The class rejects
stored data that it cannot authenticate.

See [README.md](README.md) for the full configuration and
[TESTING.md](TESTING.md) for instructions on reproducing the tests.
