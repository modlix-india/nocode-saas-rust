-- Rollback of V93__WhatsApp billing per client.sql (by hand only; CI never runs it).
--
-- LOST: Meta's rate card as entered, every client's WhatsApp terms and their change history,
-- the per message WhatsApp charge records and the provider figures loaded for reconciliation.
-- What clients were charged stays in the wallet ledger (security_wallet_transaction, action key
-- <app>.messages.whatsapp) and in security_usage_record / security_invoice_line for invoiced
-- clients; those are not touched here.
-- Then remove the V93 row from security.flyway_schema_history where Flyway recorded it.

USE `security`;

DROP TABLE IF EXISTS `security`.`security_whatsapp_provider_cost`;
DROP TABLE IF EXISTS `security`.`security_whatsapp_usage`;
DROP TABLE IF EXISTS `security`.`security_client_meter_price_audit`;
DROP TABLE IF EXISTS `security`.`security_client_meter_price`;
DROP TABLE IF EXISTS `security`.`security_whatsapp_rate`;
