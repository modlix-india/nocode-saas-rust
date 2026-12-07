-- =====================================================================================
-- V93: WhatsApp as a Service, billed per client (LZT-2889)
--
-- The platform pays Meta for WaaS clients (Meta's credit line on the client's own WABA) and
-- bills each client the provider cost times its markup, or a fixed price per category. The
-- money goes through the generic meter `messages.whatsapp` (prepaid credits or the monthly
-- invoice); these tables hold what the generic meter cannot:
--
--   security_whatsapp_rate              Meta's rate card as an admin enters it: provider price per
--                                       message by recipient market (country calling code, or *)
--                                       and category, from a date (a change is a new row, so past
--                                       messages keep the price they were charged at)
--   security_client_meter_price         a client's own terms on a meter of the config that governs
--                                       it: on or off, who pays the provider, prepaid or invoiced,
--                                       markup or fixed price per category, its WABA and numbers
--   security_client_meter_price_audit   every change to those terms: who, when, before and after
--   security_whatsapp_usage             one row per message: client, WABA, number, category,
--                                       template, delivery status, provider cost, client price,
--                                       markup, tax and total, frozen when the message is charged
--   security_whatsapp_provider_cost     what Meta reports it charged per WABA, day, market and
--                                       category, for reconciliation
--
-- Expand only: new tables. Re-runnable: CREATE TABLE IF NOT EXISTS.
-- Rollback: sql/rollback/security/V93__WhatsApp billing per client.sql
-- =====================================================================================

USE `security`;

CREATE TABLE IF NOT EXISTS `security`.`security_whatsapp_rate` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `MARKET` varchar(8) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Recipient country calling code (91, 1, 971), or * for every market without its own rate',
  `CATEGORY` enum('MARKETING','UTILITY','AUTHENTICATION','AUTHENTICATION_INTERNATIONAL','SERVICE') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Meta pricing category',
  `PRICE` decimal(19,6) NOT NULL COMMENT 'Provider price of one billable message',
  `CURRENCY` char(3) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'USD' COMMENT 'Currency of PRICE',
  `EFFECTIVE_FROM` date NOT NULL COMMENT 'First day this price applies',
  `STATUS` enum('ACTIVE','INACTIVE','DELETED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'ACTIVE' COMMENT 'Status',
  `CREATED_BY` bigint unsigned DEFAULT NULL COMMENT 'ID of the user who created this row',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  `UPDATED_BY` bigint unsigned DEFAULT NULL COMMENT 'ID of the user who updated this row',
  `UPDATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT 'Time when this row is updated',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK1_WHATSAPP_RATE_MARKET_CATEGORY_FROM` (`MARKET`,`CATEGORY`,`EFFECTIVE_FROM`),
  KEY `IDX1_WHATSAPP_RATE_STATUS` (`STATUS`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `security`.`security_client_meter_price` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `BILLING_CONFIG_ID` bigint unsigned NOT NULL COMMENT 'Config that governs the client (the seller)',
  `CLIENT_ID` bigint unsigned NOT NULL COMMENT 'Client these terms are for',
  `METER_KEY` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Meter of the config (messages.whatsapp)',
  `ENABLED` tinyint(1) NOT NULL DEFAULT 1 COMMENT 'Whether the client may use the service at all',
  `ACCOUNT_MODE` enum('CLIENT_PAYS','PLATFORM_PAYS') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'CLIENT_PAYS' COMMENT 'CLIENT_PAYS the provider bills the client, PLATFORM_PAYS the platform pays and bills the client',
  `CHARGE_MODE` enum('TOKENS','INVOICE') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'TOKENS' COMMENT 'TOKENS prepaid credits, INVOICE the monthly invoice',
  `PRICE_MODE` enum('MARKUP','FIXED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'MARKUP' COMMENT 'MARKUP times the provider cost, FIXED a price per category',
  `MARKUP` decimal(19,6) DEFAULT NULL COMMENT 'Multiplier on the provider cost (1.2 is 20 percent over cost); empty takes the meter rate',
  `FIXED_PRICES` json DEFAULT NULL COMMENT 'Price per message by category in the config currency (FIXED)',
  `MARKETS` json DEFAULT NULL COMMENT 'Calling codes the client sends to; each needs a rate before PLATFORM_PAYS',
  `PROVIDER_ACCOUNT` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'The client''s WhatsApp Business Account id',
  `PHONE_NUMBERS` varchar(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'The client''s phone number ids, comma separated',
  `BILLING_CYCLE` enum('MONTH') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'MONTH' COMMENT 'Statement period (on the config''s invoice day)',
  `NOTES` varchar(512) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Admin notes',
  `STATUS` enum('ACTIVE','INACTIVE','DELETED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'ACTIVE' COMMENT 'Status',
  `CREATED_BY` bigint unsigned DEFAULT NULL COMMENT 'ID of the user who created this row',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  `UPDATED_BY` bigint unsigned DEFAULT NULL COMMENT 'ID of the user who updated this row',
  `UPDATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT 'Time when this row is updated',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK1_CLIENT_METER_PRICE` (`BILLING_CONFIG_ID`,`CLIENT_ID`,`METER_KEY`),
  KEY `IDX1_CLIENT_METER_PRICE_CLIENT` (`CLIENT_ID`),
  CONSTRAINT `FK1_CLIENT_METER_PRICE_CONFIG_ID` FOREIGN KEY (`BILLING_CONFIG_ID`) REFERENCES `security_app_billing_config` (`ID`) ON DELETE CASCADE ON UPDATE RESTRICT,
  CONSTRAINT `FK2_CLIENT_METER_PRICE_CLIENT_ID` FOREIGN KEY (`CLIENT_ID`) REFERENCES `security_client` (`ID`) ON DELETE CASCADE ON UPDATE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `security`.`security_client_meter_price_audit` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `PRICE_ID` bigint unsigned NOT NULL COMMENT 'The client meter price row changed',
  `BILLING_CONFIG_ID` bigint unsigned NOT NULL COMMENT 'Its config',
  `CLIENT_ID` bigint unsigned NOT NULL COMMENT 'Its client',
  `METER_KEY` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Its meter',
  `ACTION` enum('CREATE','UPDATE','DELETE') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'What was done',
  `OLD_VALUE` json DEFAULT NULL COMMENT 'The row before',
  `NEW_VALUE` json DEFAULT NULL COMMENT 'The row after',
  `CREATED_BY` bigint unsigned DEFAULT NULL COMMENT 'ID of the user who made the change',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time of the change',
  PRIMARY KEY (`ID`),
  KEY `IDX1_CLIENT_METER_PRICE_AUDIT_PRICE` (`PRICE_ID`),
  KEY `IDX2_CLIENT_METER_PRICE_AUDIT_CLIENT` (`CLIENT_ID`,`CREATED_AT`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `security`.`security_whatsapp_usage` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `CLIENT_ID` bigint unsigned NOT NULL COMMENT 'Client that sent the message',
  `APP_ID` bigint unsigned NOT NULL COMMENT 'App',
  `BILLING_CONFIG_ID` bigint unsigned NOT NULL COMMENT 'Config that governs the client',
  `METER_ID` bigint unsigned NOT NULL COMMENT 'The messages.whatsapp meter',
  `MESSAGE_ID` varchar(160) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Provider message id (wamid)',
  `PROVIDER_ACCOUNT` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'WhatsApp Business Account id',
  `PHONE_NUMBER_ID` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Sending phone number id',
  `RECIPIENT_MARKET` varchar(8) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Calling code of the rate the recipient matched',
  `CATEGORY` varchar(40) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Meta pricing category',
  `PRICING_MODEL` varchar(16) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Meta pricing model (PMP, CBP)',
  `PRICING_TYPE` varchar(40) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Meta pricing type (regular, free_customer_service, ...)',
  `TEMPLATE_NAME` varchar(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Template, when one was sent',
  `BILLABLE` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Meta marked it billable',
  `DELIVERY_STATUS` varchar(16) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'sent, delivered, read or failed',
  `SENT_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'First status time',
  `STATUS_AT` timestamp NULL DEFAULT NULL COMMENT 'Latest status time',
  `ACCOUNT_MODE` enum('CLIENT_PAYS','PLATFORM_PAYS') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Who paid the provider when it was recorded',
  `CHARGE_MODE` enum('TOKENS','INVOICE') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'How the client paid',
  `CHARGE_STATE` enum('NOT_CHARGED','CHARGED','UNPRICED','REVERSED') CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'NOT_CHARGED' COMMENT 'UNPRICED: billable with no rate for its market, for review',
  `PROVIDER_COST` decimal(19,6) DEFAULT NULL COMMENT 'Provider price in PROVIDER_CURRENCY',
  `PROVIDER_CURRENCY` char(3) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci DEFAULT NULL COMMENT 'Currency of the provider price',
  `RATE_ID` bigint unsigned DEFAULT NULL COMMENT 'The rate row used',
  `COST` decimal(19,6) DEFAULT NULL COMMENT 'Provider cost in CURRENCY',
  `MARKUP` decimal(19,6) DEFAULT NULL COMMENT 'Markup applied (MARKUP mode)',
  `PRICE` decimal(19,6) DEFAULT NULL COMMENT 'Client price before tax, in CURRENCY',
  `TAX_PERCENT` decimal(6,2) DEFAULT NULL COMMENT 'Tax percent of the config',
  `TAX` decimal(19,6) DEFAULT NULL COMMENT 'Tax on PRICE',
  `TOTAL` decimal(19,6) DEFAULT NULL COMMENT 'PRICE plus TAX',
  `CURRENCY` char(3) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'The config currency',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  `UPDATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT 'Time when this row is updated',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK1_WHATSAPP_USAGE_MESSAGE` (`CLIENT_ID`,`APP_ID`,`MESSAGE_ID`),
  KEY `IDX1_WHATSAPP_USAGE_CONFIG_SENT` (`BILLING_CONFIG_ID`,`SENT_AT`),
  KEY `IDX2_WHATSAPP_USAGE_CLIENT_SENT` (`CLIENT_ID`,`SENT_AT`),
  KEY `IDX3_WHATSAPP_USAGE_ACCOUNT_SENT` (`PROVIDER_ACCOUNT`,`SENT_AT`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `security`.`security_whatsapp_provider_cost` (
  `ID` bigint unsigned NOT NULL AUTO_INCREMENT COMMENT 'Primary key',
  `PROVIDER_ACCOUNT` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'WhatsApp Business Account id',
  `USAGE_DATE` date NOT NULL COMMENT 'Day (UTC, as Meta reports it)',
  `MARKET` varchar(8) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '*' COMMENT 'Country Meta reports, or * for all',
  `CATEGORY` varchar(40) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL COMMENT 'Meta pricing category',
  `VOLUME` int NOT NULL DEFAULT 0 COMMENT 'Billable messages Meta counted',
  `COST` decimal(19,6) NOT NULL DEFAULT 0 COMMENT 'What Meta charged',
  `CURRENCY` char(3) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'USD' COMMENT 'Currency of COST',
  `SOURCE` varchar(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT 'pricing_analytics' COMMENT 'Where the figures came from',
  `CREATED_BY` bigint unsigned DEFAULT NULL COMMENT 'ID of the user who loaded it',
  `CREATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP COMMENT 'Time when this row is created',
  `UPDATED_AT` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT 'Time when this row is updated',
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK1_WHATSAPP_PROVIDER_COST` (`PROVIDER_ACCOUNT`,`USAGE_DATE`,`MARKET`,`CATEGORY`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
