-- Rolls back V97__Standing sign ins.sql. Lost: every permission a scheduled agent signs its person in with. Their schedules
-- then fail, and each person sets theirs up again. Re-runnable.

USE `security`;

DROP TABLE IF EXISTS `security`.`security_standing_sign_in`;
