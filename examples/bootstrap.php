<?php

declare(strict_types=1);

// This file can live entirely outside the public document root.
require_once dirname(__DIR__) . '/mysessions.class.php';

function mySessionsFromEnvironment(): MySessions
{
    $read = static function (string $name): string {
        $value = getenv($name);
        if ($value === false || $value === '') {
            throw new RuntimeException('Missing environment variable ' . $name . '.');
        }
        return $value;
    };
    $dsn = $read('MYSESSIONS_DSN');
    if (!str_starts_with($dsn, 'mysql:')) {
        throw new InvalidArgumentException('A PDO MySQL DSN is required.');
    }
    $db = new PDO($dsn, $read('MYSESSIONS_USER'), $read('MYSESSIONS_PASSWORD'), [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
        PDO::ATTR_PERSISTENT => false,
        PDO::ATTR_TIMEOUT => 5,
    ]);
    $table = getenv('MYSESSIONS_TABLE');
    return new MySessions($db, $read('MYSESSIONS_KEY'), $table === false ? 'mysessions_v2' : $table);
}
