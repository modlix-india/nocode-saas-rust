-- Rolls back V96__Client URL domains.sql. Lost: where each client domain stands, which security-admin finds out again.
-- Turn [domains] automatic off first. Hosts already registered with Cloudflare stay registered, and certificates stay.
-- Re-runnable.

USE `security`;

DROP TABLE IF EXISTS `security`.`security_client_url_token`;
DROP TABLE IF EXISTS `security`.`security_client_url_domain`;
