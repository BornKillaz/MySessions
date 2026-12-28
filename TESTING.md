# MySessions 2.0.0 | Verification

Release tests ran on Linux x86-64 with PHP CLI, the PHP development server,
native PDO MySQL, Sodium and InnoDB. Each cell shows successful integration
checks plus HTTP checks. This is a test record for these exact builds.

| PHP | MySQL 8.4.13 | MariaDB 11.8.9 |
| --- | --- | --- |
| 8.0.30 | 84 + 22 | 84 + 22 |
| 8.1.34 | 84 + 22 | 84 + 22 |
| 8.2.37 | 84 + 22 | 84 + 22 |
| 8.3.38 | 84 + 22 | 84 + 22 |
| 8.4.29 | 84 + 22 | 84 + 22 |
| 8.5.14 | 84 + 22 | 84 + 22 |
| 8.6.1 | 84 + 22 | 84 + 22 |

The two included suites exercise 106 checks per combination, 1,484 executions
across 14 combinations. Running older releases here establishes compatibility.
Deploy a [maintained version](https://www.php.net/supported-versions.php).

## Reproduce the suites

Use a disposable database, never production. The test user needs CREATE,
DROP, SELECT, INSERT, UPDATE and DELETE on that database. The tests generate
random table names and keys and remove the tables at the end. A forcibly
interrupted test can leave its own tables behind. Set these variables using
your test environment's secret configuration.

| Name | Value |
| --- | --- |
| `MYSESSIONS_TEST_DSN` | Example `mysql:host=127.0.0.1;dbname=mysessions_test;charset=utf8mb4` |
| `MYSESSIONS_TEST_USER` | Test account |
| `MYSESSIONS_TEST_PASSWORD` | Nonempty test password |

Use a CLI build with `proc_open`, streams, loopback sockets and the built-in
PHP server available. The child processes must load the same PHP extensions.
Run these commands from the extracted folder.

```sh
php tests/run.php
php tests/http.php
```

Or use `composer test`. Each command must exit with status 0. Tests require
real clocks, subprocesses and a reachable local database. Run Web tests one
at a time on a single host. The test router simulates a trusted TLS terminator
over loopback. Never serve that router or the tests publicly.

The integration tests cover both schema installers, settings, valid and
unissued IDs, unchanged and binary data, concurrent writes, logout during
contention, lock timeout, failed saves, session reset, abort, authenticated
payloads, incorrect keys, copied records, replay of revoked IDs, both expiry
limits and cleanup. The HTTP suite tests the bundled demo, cookie attributes,
POST and URL isolation, CSRF validation, rotation and logout.

## Additional release checks

* PHP syntax checks on all seven branches. PHPStan 2.4.1 at maximum level
  on the class, bootstrap, demo and CLI. Composer 2.11.4 strict validation.
* Key generation, repeated installation, cleanup and the application bootstrap
  on all 14 combinations.
* Separate local TLS 1.3 checks with certificate verification and a curl cookie
  jar on PHP 8.0.30 and 8.6.1, with both databases. These used an external
  test proxy and are separate from the included loopback suite.

These checks do not cover every SAPI, managed host, proxy, browser, database
release, extension build or production workload. They are not an independent
security audit. Test your own permissions, HTTPS configuration and workload.
