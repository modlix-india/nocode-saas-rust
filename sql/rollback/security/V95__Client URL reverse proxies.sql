-- Rolls back V95__Client URL reverse proxies.sql. Lost: which client URLs a reverse proxy had not taken yet, and
-- why. Each reverse proxy compares the whole list every ten minutes, so nothing stays undelivered for longer.

USE `security`;

DROP TABLE IF EXISTS `security`.`security_client_url_proxy`;
