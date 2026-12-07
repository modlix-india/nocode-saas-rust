-- =====================================================================================
-- A CANCELLED invoice status (LZT-2524).
--
-- Every plan a buyer took raised its own full month invoice, and the unpaid invoice of a plan that was then
-- replaced stayed due: it turned OVERDUE, sent the overdue mail and paused AI until it was paid. Now a plan
-- change cancels the PENDING monthly invoice of the plan period it replaces: that invoice becomes CANCELLED
-- and the usage it billed goes back to unbilled, so the next invoice bills it.
--
-- CANCELLED is never turned OVERDUE (the nightly run only moves PENDING), is not paid through repay, and does
-- not count for the AI pause or the overdue banner (both look for OVERDUE only).
--
-- Re-runnable: MODIFY COLUMN to the same enum is a no-op.
-- Rollback: sql/rollback/security/V94__Invoice cancelled status.sql
-- =====================================================================================

USE `security`;

ALTER TABLE `security`.`security_invoice`
  MODIFY COLUMN `STATUS` enum('PENDING','PAID','FAILED','UNDER_REVIEW','OVERDUE','CANCELLED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'PENDING' COMMENT 'Invoice status';
