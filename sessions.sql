-- MySessions 2.0.0 | João Romão | GPL-3.0-or-later
-- Run once, on a new table. The 2008 "sessions" table is left untouched.
CREATE TABLE IF NOT EXISTS `mysessions_v2` (
    `session_hash` BINARY(32) NOT NULL,
    `created_at` BIGINT UNSIGNED NOT NULL,
    `expires_at` BIGINT UNSIGNED NOT NULL,
    `payload` MEDIUMBLOB NOT NULL,
    PRIMARY KEY (`session_hash`),
    KEY `by_expiry` (`expires_at`)
) ENGINE=InnoDB;
