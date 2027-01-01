-- =====================================================================================
-- Where a client's own domain stands: does it reach us, and does it have a certificate.
--
-- security-admin looks at every client URL on a client's own domain ([domains] automatic): a www host is registered
-- with Cloudflare, any other host gets its certificate from Let's Encrypt once its DNS reaches us. One row is one
-- client URL: what was found last, and when it is looked at next. NEXT_CHECK_AT NULL: not looked at again until
-- someone asks. The rows go with their client URL.
--
-- security_client_url_token holds the short texts a host has to answer with under /.well-known: ours, to see that the
-- host reaches us, and Cloudflare's, so that its certificate is ready before the client changes the DNS.
--
-- Re-runnable: created only when missing.
-- Rollback: sql/rollback/security/V96__Client URL domains.sql
-- =====================================================================================

USE `security`;

CREATE TABLE IF NOT EXISTS `security`.`security_client_url_domain` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `URL_ID` bigint unsigned NOT NULL COMMENT 'Client URL this is about',
  `STATUS` enum('WAITING','ISSUING','READY','FAILED','STOPPED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'WAITING' COMMENT 'WAITING for the DNS to reach us, ISSUING a certificate, READY, FAILED and tried again, STOPPED until someone asks',
  `VIA` enum('CLOUDFLARE','DIRECT') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'How visitors reach us, when they do',
  `POINTS_TO` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Addresses the host had when it was last looked at',
  `MESSAGE` varchar(500) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'What is missing or went wrong, in words for the client',
  `CDN_ID` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Cloudflare custom hostname, for a www host',
  `CDN_STATUS` enum('PENDING','ACTIVE','FAILED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'ACTIVE: Cloudflare has the certificate, the DNS can be changed',
  `ATTEMPTS` int unsigned NOT NULL DEFAULT 0 COMMENT 'Looks since the status last changed',
  `SINCE` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'When it was last ready, asked for or added: seven days later it stops',
  `CERT_TRIED_AT` timestamp NULL DEFAULT NULL COMMENT 'When a certificate was last asked of Let''s Encrypt',
  `ASKED_AT` timestamp(6) NULL DEFAULT NULL COMMENT 'When someone last asked to check again',
  `CHECKED_AT` timestamp(6) NULL DEFAULT NULL COMMENT 'When it was last looked at',
  `NEXT_CHECK_AT` timestamp NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Not looked at before this; NULL: not until someone asks',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  `UPDATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT 'Time when this row is updated',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK1_CLIENT_URL_DOMAIN_URL_ID` (`URL_ID`),
  KEY `K2_CLIENT_URL_DOMAIN_DUE` (`NEXT_CHECK_AT`),
  CONSTRAINT `FK1_CLIENT_URL_DOMAIN_URL_ID` FOREIGN KEY (`URL_ID`) REFERENCES `security`.`security_client_url` (`ID`) ON DELETE CASCADE ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `security`.`security_client_url_token` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `URL_ID` bigint unsigned NOT NULL COMMENT 'Client URL whose host answers with it',
  `KIND` enum('CHECK','CLOUDFLARE') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'CHECK: ours, CLOUDFLARE: asked for by Cloudflare or its certificate authority',
  `TOKEN` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Last part of the path under /.well-known',
  `VALUE` varchar(1024) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'What is answered',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK1_CLIENT_URL_TOKEN_TOKEN` (`TOKEN`),
  KEY `K2_CLIENT_URL_TOKEN_URL_ID` (`URL_ID`, `KIND`),
  CONSTRAINT `FK1_CLIENT_URL_TOKEN_URL_ID` FOREIGN KEY (`URL_ID`) REFERENCES `security`.`security_client_url` (`ID`) ON DELETE CASCADE ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
