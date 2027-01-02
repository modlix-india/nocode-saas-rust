-- =====================================================================================
-- A person's lasting permission to be signed in while they are away, for something they scheduled.
--
-- An agent a person scheduled ("every Monday, tell me which deals went quiet") runs as that person, with the rights they
-- have that day. The platform's own AI service keeps the row's id and a secret, and trades the two for a sign-in of half
-- an hour in one app (POST /api/security/internal/standingSignIns/{id}/signIn). Only the secret's hash is here. A row
-- goes with the schedule it was made for, or with its person.
--
-- Re-runnable: created only when missing.
-- Rollback: sql/rollback/security/V97__Standing sign ins.sql
-- =====================================================================================

USE `security`;

CREATE TABLE IF NOT EXISTS `security`.`security_standing_sign_in` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `USER_ID` bigint unsigned NOT NULL COMMENT 'Who is signed in with it',
  `APP_CODE` char(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'The one app it signs in to',
  `URL_CLIENT_CODE` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'The client of the address the person was at',
  `HOST` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'The host the person was at; the sign-in works there only',
  `SECRET_HASH` char(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'SHA-256 of the secret, in hex',
  `PURPOSE` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'What it was given for, in words',
  `LAST_USED_AT` timestamp NULL DEFAULT NULL COMMENT 'When it last signed the person in',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  PRIMARY KEY (`ID`),
  KEY `K1_STANDING_SIGN_IN_USER_ID` (`USER_ID`),
  CONSTRAINT `FK1_STANDING_SIGN_IN_USER_ID` FOREIGN KEY (`USER_ID`) REFERENCES `security`.`security_user` (`ID`) ON DELETE CASCADE ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
