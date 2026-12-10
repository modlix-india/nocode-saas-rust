-- Rollback of V94__Invoice cancelled status.sql (by hand only; CI never runs it).
--
-- CANCELLED invoices go back to PENDING first (the enum cannot lose a value rows still hold). With an older
-- security build they then turn OVERDUE after their due date again. The usage a cancelled invoice released
-- stays unbilled (or is on a later invoice already): it is not linked back.
-- Then remove the V94 row from security.flyway_schema_history where Flyway recorded it.

USE `security`;

UPDATE `security`.`security_invoice` SET `STATUS` = 'PENDING' WHERE `STATUS` = 'CANCELLED';

ALTER TABLE `security`.`security_invoice`
  MODIFY COLUMN `STATUS` enum('PENDING','PAID','FAILED','UNDER_REVIEW','OVERDUE') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'PENDING' COMMENT 'Invoice status';
