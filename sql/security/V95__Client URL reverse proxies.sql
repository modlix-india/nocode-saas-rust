-- =====================================================================================
-- Which reverse proxy has taken the last change of a client URL.
--
-- security-admin now tells the reverse proxies when a client URL or its certificate changes, instead of each of
-- them asking for the whole list every five minutes. One row is one client URL on one reverse proxy: whether the
-- last change was taken, when it is tried next, and why the last try failed. The reverse proxies themselves are
-- configuration ([reverse_proxies.urls]); PROXY is the name there. The rows go with their client URL.
--
-- VERSION goes up with every change, so a change made while an earlier one is being delivered is not marked as
-- delivered with it.
--
-- Re-runnable: created only when missing.
-- Rollback: sql/rollback/security/V95__Client URL reverse proxies.sql
-- =====================================================================================

USE `security`;

CREATE TABLE IF NOT EXISTS `security`.`security_client_url_proxy` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `URL_ID` bigint unsigned NOT NULL COMMENT 'Client URL that changed',
  `PROXY` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Reverse proxy, by its name in [reverse_proxies.urls]',
  `VERSION` bigint unsigned NOT NULL DEFAULT 1 COMMENT 'Goes up with every change of the client URL or its certificate',
  `STATUS` enum('PENDING','DONE','FAILED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING is still to be delivered, FAILED is given up',
  `ATTEMPTS` int unsigned NOT NULL DEFAULT 0 COMMENT 'Tries since the last change',
  `NEXT_TRY_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Not tried again before this',
  `MESSAGE` varchar(500) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Why the last try failed, or why there was nothing to do',
  `DONE_AT` timestamp NULL DEFAULT NULL COMMENT 'When the reverse proxy last took a change',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  `UPDATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT 'Time when this row is updated',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK1_CLIENT_URL_PROXY_URL_ID_PROXY` (`URL_ID`, `PROXY`),
  KEY `K2_CLIENT_URL_PROXY_DUE` (`PROXY`, `STATUS`, `NEXT_TRY_AT`),
  CONSTRAINT `FK1_CLIENT_URL_PROXY_URL_ID` FOREIGN KEY (`URL_ID`) REFERENCES `security`.`security_client_url` (`ID`) ON DELETE CASCADE ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
