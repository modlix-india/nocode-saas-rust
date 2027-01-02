# security: differences from the Java security service

security-auth serves `AuthenticationController` (sign-in, tokens, the caller's context) and
security-internal the service-to-service routes (SPLIT.md), beside the Java security service, on
the same `security` schema, Redis and `evictionChannel`. What they do differently on purpose, and
the Java behaviours they keep although they look wrong. The first sections are security-auth's;
security-internal has its own sections at the end, and shares everything that applies to both
(error bodies, cache levels, the caller's context).

## Error bodies: coded, plain-language messages (all three units, 2026-10-17)

Every error the security units answer carries a stable code and a message written for the person
reading it, from the catalogue in `messages/en.toml` (codes `SEC.*`) and the platform's
(`COMMON.*`, `crates/platform/messages/en.toml`). The status codes are Java's, unchanged.

| | Java | security units |
|---|---|---|
| `message` | the bundle text (`Permission/Role User READ is required to use this operation`) | the catalogue text in the request's language (`You can't do this: your account does not have the View users permission.`) |
| `debugMessage` | the same text (or the cause) | Java's text under its key, `[forbidden_permission] Permission/Role User READ is required to use this operation`, or the cause, as before, for Spring's 400s and the 500s |
| added fields | none | `code`, `action` (when there is a next step), `params` (the values in the message, as words), `locale` |
| not signed in on a protected path | empty 401 | 401 with `COMMON.SIGNED_OUT` ("You're signed out. Please sign in again.") when a token or password was sent, `COMMON.SIGN_IN_REQUIRED` ("Please sign in to continue.") when none was |
| `@PreAuthorize` refusal | 403 `text/plain` "Access Denied" | 403 JSON `COMMON.PERMISSION_REQUIRED`, naming the permission in plain words and who can grant it; an anonymous caller gets `COMMON.SIGN_IN_REQUIRED` instead and learns nothing about permissions |
| Spring's 400s (missing or unconvertible parameter, unreadable body) | "Please try again. A server error - <id>" | `COMMON.PARAM_MISSING`, `PARAM_INVALID`, `BODY_MISSING`, `BODY_UNREADABLE`, `FIELD_MISSING`, `FIELD_INVALID`, naming the field when it is known; still 400 |
| 500s | "Please try again. A server error - <id>" | `COMMON.INTERNAL_ERROR`: "Something went wrong on our side. Error id <id>: give it to support." |

- Java callers and the pages read `message` as before; it is now the plain text. Rust units that
  relay a security refusal pass its code, params, message and action on as they came
  (`platform::security::refusal_error`, error messages phase 2), and their parity scripts compare
  those by code.
- Java values printed as `null` are left out of the message (`We couldn't find the client
  address.`); the Java text in `debugMessage` keeps them.
- No leaks: the 404-vs-403 behaviour is Java's, and a "not found" says only that the object was
  not found for the caller.
- The parity scripts compare errors by status and code (`tools/error_parity.py`): the code must
  stand for Java's text (its bundle key's template, or its Java text), and Rust's answer, put back
  into Java's shape, must then match everything else (status, headers, `debugMessage`, the body).
  Such cases are EXPECTED ("new error text, compared by code"); a code that does not stand for
  Java's text is a DIFF.
- The review sheet is generated from the catalogues: `tools/error_catalogue.py` writes
  `ERROR_CATALOGUE.md` (one row per code, Java's text beside the new one).

## Deliberate differences

| Where | Java | security-auth | Why |
|---|---|---|---|
| Error bodies | `stackTrace` holds the server stack | always `""` | Platform-wide: no stack to anonymous callers. The coded body is described above. |
| `internal/tokens/cleanup` | deletes tokens whose `EXPIRES_AT` (a UTC wall time) is before `LocalDateTime.now()` (the JVM's zone) | compares with UTC now | On a JVM east of UTC (the local stack runs at +05:30) Java deletes live tokens up to 5h30 before they expire; running the job once on 2026-10-15 removed 1,166 rows, current sessions included. Identical when the JVM runs in UTC. `LAST_USED_AT` (written in local time) is still compared in local time. |
| `authenticate` falling back to `authenticateUserForHavingApp` | when the sign-in into the user's profile app also comes up empty, it falls back again to the same app, without end (the request never answers) | the second miss answers 403 `User credentials mismatch` | A request that cannot finish is not behaviour worth keeping. |
| `userRoles` authorities | when the user has app-less roles and none for the app, `getUserAuthorities` appends the profile authorities to the cached list itself, so the cached list grows on every request until evicted | the cached list is copied | Unbounded growth of a cached list. Unreachable on the local data (no `security_v2_user_role` rows). |
| `stringAuthorities` order | as computed when the list was cached, possibly long ago, in Redis (`cmn-profileAuthsById_<id>`) | computed with Java's algorithm on current data | Rust has no Redis level. Same authorities either way; after an eviction both give the same order (checked on the local stack). |
| `client.managagingClient` in sign-in/verify/refresh responses | present when `/users/findUserClients` ran on that JVM earlier: it sets the field on the cached `Client` | never present | Java leaks a mutation of its cache into later responses. |
| Cache levels | Caffeine L1 + Redis L2 (Java-serialized) | in-process L1 only, same names, joins `evictionChannel` both ways | Rust cannot read Java-serialized values. A Rust copy lives at most 60 minutes (Java's L1 TTL); Java's L2 lives until evicted. |
| `user.timeZone` | `ZoneId.of` on the JVM's tzdb | chrono-tz | Same results for the zones in use (`Asia/Kolkata`, `Asia/Calcutta`, offsets); a rare id one database knows and the other does not would sanitize differently. |
| JWT parsing | jjwt also inflates `zip` (compressed) tokens | refused | Nothing issues compressed tokens. |
| `HashMap` order of roles | exact, including tree bins | modelled except for 8+ ids in one hash bucket | Ids that collide 8 times in one bucket do not occur. |
| Request bodies | 50 MB limit (`getInMemorySize`) | 1 MB, 413 above | Sign-in bodies are a few hundred bytes. |

## Java behaviour kept as it is

Kept so both implementations answer alike while both run; each is a candidate fix in Java first.

- An app's platform subdomain host (`<appcode>.local.modlix.com`) with no `clientCode` header makes
  the anonymous context a 500 ("Empty input string"): the subdomain pattern has an empty
  identifier. The gateway always sends `clientCode`, so callers through it never see it.
- `authenticateWithOneTimeToken` answers a context with `"authenticated": false`
  (`makeContextAuthentication` never sets it).
- `refreshToken` re-sets the `Authorization` cookie only when the cookie sent is blank (with the
  blank value).
- The failed-attempt check compares the counter read at the start of the sign-in: the lock lands
  on the attempt after the one that reached the limit, and a user whose expired lock is lifted
  during the sign-in is locked again by the next wrong attempt.
- A policy row with `NO_FAILED_ATTEMPTS` null: the attempt is counted, then the answer is a 500.
- `PASSWORD_EXPIRED` and lock messages print `null` for a missing reason.
- A profile whose role is also named by a client's override profile: Java sorts and repeats the
  roles it has kept instead of choosing among the candidates, so the role is dropped and the
  last kept one repeated; when nothing is kept yet it is a 500 (`NoSuchElementException`).
- `getProfileIds` runs on every signed-in request (uncached), as in Java.
- Resend with `resendSameOtp` sends the stored BCrypt hash, not the code.
- Locks (`LOCKED_UNTIL`), `LAST_USED_AT`, OTP expiry and the anonymous user's timestamps use the
  process's local wall time, as the JVM's `LocalDateTime.now()` does; token expiry uses UTC.
- Social sign-in messages `social_login_failed` and `session_expired` are missing from the Java
  bundle and read "Internal Server Error (Unknown)".
- An OTP by SMS without a 2Factor key (`MODLIX__SMS__TWO_FACTOR_API_KEY`) fails with
  `SEC.SMS_OTP_ERROR` (500 `sms_otp_error`), as a refused send does. Java's `TwoFactorService`
  only logged it and answered sent (so did Rust until LZT-2912). The unit warns at start when the
  key is empty. With OTP target `BOTH` the e-mail alone is still enough, but the SMS failure is
  now logged at error level. On the local stack (no key) a phone-only OTP therefore fails.
- Every SMS that is not sent logs its reason at error level (unreachable, the HTTP status, or
  2Factor's own answer, with the phone's last four digits); an accepted one logs 2Factor's
  `Details` session id at info. Java only turned them into `SEC.SMS_OTP_ERROR`.

## Not differences, but worth knowing

- 401 on protected paths carries no `WWW-Authenticate`, per `ISecurityConfiguration` since
  nocode-saas aca9929dd (2026-10-15), in both. Java's body is empty; ours is the coded body above
  (the parity script's six 401 cases are EXPECTED by code).
- OTP delivery on the local stack: `config/security-auth.toml` sets `otp.publish_events = false`,
  so the `USER_OTP_GENERATE` event is logged instead of sent. With `MODLIX__MQ__URI` and
  `publish_events = true` it publishes the same message to the same exchange and keys as Java.
- Once `AuthenticationController` traffic goes to security-auth, nothing writes the Redis
  `cmn-tokenCache` for those tokens, so the other Java services' `FeignAuthenticationService`
  (which reads that cache first) asks security for every request instead of every new token.
  Measured locally: signed-in context p50 0.76 ms in Rust against 2.66 ms in Java.
- The Java services reach `internal/securityContextAuthentication` through Feign on
  `lighthouse:SECURITY`, not through the gateway. Routing the controller's paths at gateway-rust
  moves browser traffic only; the service-to-service share moves when security-auth is given an
  Lighthouse name of its own (`[registry] register_as`) and commons-security's Feign client points at
  it.

## security-internal: deliberate differences

| Where | Java | security-internal | Why |
|---|---|---|---|
| Fills on cached objects (`?fetchOwners`, `fetchManagingClient`, `fetchClients`, ...) | `fillDetails` sets the parts on the cached `Client` / `User` itself, so later plain reads on that JVM (and nested users or clients in other answers) carry `owners`, counts, `client`, `managingClient`... | the parts are added to the one answer; cached rows are never changed | The same leak as `client.managagingClient` above. The parity script strips these properties where they were not asked for and reports the case as EXPECTED. |
| `GET internal/billing/serving-status` | always 400 "Type mismatch." | answers the status | `InternalBillingController` has no `@InitBinder` for `ULong` (the JOOQ controllers do), so Java can never convert `clientId`. Nothing calls the route yet. It creates the caller's wallet when the app is billed, as `getServingStatus` intends. |
| `?fetchProfiles=true` on the user routes | `ProfileService.fillUser`: each assigned profile read (with its arrangement merge) through a concurrent `flatMap` | the same reads, in the order the user's profile rows come back | Java's order is completion order. The parity script compares the `profiles` lists by id and reports a different order as EXPECTED. |
| `fetchCreatedByUser` / `fetchManagingClient` on a list of clients | a concurrent `flatMap`: the list comes back in completion order | the list's own order (or Java's `HashMap` order when another fill reordered it) | Java's order is not deterministic. |
| `filterManagedClientCodes` | `flatMap(..., 16)`: completion order | the request's order | The same. |
| Wallet event `data.balance` | the `BigDecimal` as Jackson writes it (`390.0000`) | the same value as a JSON number (`390.0`) | The event body goes through `crates/connections`' JSON writer, which has no exact decimals. Consumers read a number either way. |
| `getAppUrl` when the stored URL property value is null | `Mono.just(null)`: 500 | the same 500 | (Listed because it is easy to "fix" by accident.) |
| `getLastUpdated` with certificates but no client URL at all | `NullPointerException` (500) | the certificate's time | Unreachable: a certificate always belongs to a URL. |
| `isUserClientManageClient` / `doesClientManageClient` without their ids | `NullPointerException` (500) | the same 500, Java's message | Kept. |

- **`users/internal/notification` takes `filterAuthorization`** (Rust only, 2026-10-22). When
  the request has a non-blank one, only the users whose authorities in the request's app
  (`getUserAuthorities`, as their own context would hold them) meet the expression are
  answered. The notification service sends it for every notification, the stored (bell and
  email) ones and the data ones (Kiran, 2026-10-22; crates/notification/DIFFERENCES.md N15), so
  a notification to a client with a filter reaches only the users holding it. Java's
  `UsersListRequest` has no such field and Java's notification service never applied the
  filter, so a Java security would answer every user.

## security-internal: Java behaviour kept as it is

- An anonymous caller on a tenant's host (or a signed-in non-SYSTEM user) gets the DAO
  restrictions: `clients/internal/query`, `clients/internal`, `users/internal`, `users/internal/query`
  and the batch reads see only what that client (or the caller's reporting tree) manages; an
  anonymous tenant caller sees no clients at all. The services call these routes without a host,
  so they are SYSTEM's anonymous caller and see everything.
- `users/internal/clients/batch` turns every query parameter into a filter
  (`ConditionUtil.parameterMapToMap`): `appCode=x` both fills and restricts the users to app `x`.
- A list parameter (`clientIds`, `userIds`, `profileIds`) must be repeated; one value with a comma
  is a 400 "Type mismatch." (the `ULong` binder converts the whole text).
- The `appId` / `appCode` filter shortcuts of `UserDAO` and `ClientDAO` negate inside and the base
  filter negates again, so `"negate": true` on them is a double negation.
- `trimBackSlash` counts from the end of the untrimmed URL: a leading space keeps one trailing
  slash, a trailing space is a 500.
- `appDependencies`, `appBillingConfigByCodes` cache an absent answer too (`cacheEmptyValueOrGet`):
  a dependency or config added later is seen after an eviction.
- `meter/security` and `reconcile` run with the server's local date and time, as the JVM's
  `LocalDate.now()` does; AI charges are dated the same way.
- `getUserAdminEmails` / `getOwnersEmails` answer `Map.of(...)`, whose key order changes per JVM
  start; Rust writes `emails` first.

## security-internal: not differences, but worth knowing

- The billing writes (`charge`, `charge-ai`, `meter/security`, `reconcile`) are Java's statements
  in Java's order, without a transaction, as in Java; the transaction row's unique idempotency key
  is what makes a repeat harmless. The parity script does not call the ones that would charge a
  real wallet; the statements are tested inside a rolled-back transaction instead.
- The wallet events go through `crates/connections`' publisher. `config/security-internal.toml`
  sets `[wallet] publish_events = false`, so locally they are logged, never published.
- `internal/cache` (`DELETE`) evicts every `cmn-*` cache in Redis, for every service on the stack,
  exactly as Java's does; any signed-in caller may, as in Java.

## security-admin piece 3 (billing): deliberate differences

| Where | Java | security-admin | Why |
|---|---|---|---|
| `GET invoices/{id}`, `GET invoices/{id}/documents` | always 400 "Type mismatch." | answered | `InvoiceController` has no `@InitBinder` for `ULong` (the JOOQ controllers do), so Java cannot convert any id; the same gap as `internal/billing/serving-status`. Both are reads, served with `readById` / `readDocumentKeys`' checks and `@PreAuthorize`. Nothing calls them today (the sitezump invoice page's call to `documents` is in an `onLoad` that never runs). |
| A write a database constraint refuses (a second config for the same client and app, ...) | 500, `debugMessage` jOOQ's `SQL [insert into ...]; <MySQL message>` | 500, `debugMessage` sqlx's `error returned from database: 1062 (23000): <MySQL message>` | The status and `message` are the same; Rust does not render jOOQ's SQL text. |
| A `BigDecimal` in a request body (`tokens`, `price`, ...) | read from the JSON text: `1.50` keeps scale 2 | read through a double: `1.50` is `1.5` | `serde_json` here has no exact numbers. The value is the same; only a scale echoed back (a quote's `tokens`, a CUSTOM bundle's `baseAmount`) can print shorter. Values read from the tables keep the column's scale. `PATCH` bodies go through a double in Java too. |
| `billing/razorpay/webhook` body | Gson's lenient reader (single quotes, unquoted names and comments parse; a duplicate key fails) | strict JSON | Razorpay sends strict JSON; a body only Gson accepts is a no-op here. |
| Invoice event `data` numbers | the `BigDecimal` as Jackson writes it (`1178.8200`) | the same value as a JSON number (`1178.82`) | The event body goes through `crates/connections`' writer, as the wallet events do. |

## security-admin piece 3 (billing): Java behaviour kept as it is

- `POST wallets/{walletId}/adjust` answers as Java does: the bare 401 for an anonymous caller,
  then "Type mismatch." for every id (`WalletController` has no `ULong` binder, so Java never
  reaches `adjust`). `[billing] serve_wallet_adjust = true` serves the ported `adjust` instead
  (the path, `tokens` and `reason` as Spring reads them, `ROLE_Owner`, then the service's checks);
  it changes balances, so it stays off until the owner turns it on.

- `PATCH billing-bundles/{id}` and `PATCH billing-configs/{id}` skip `@PreAuthorize`:
  `update(id, fields)` calls `update(entity)` on the service itself, past Spring's proxy. The
  config's management checks still apply. A key without a setter of the DTO's own class (`id`,
  `createdAt`, unknown names) is ignored; a value the setter's type cannot take is a 400
  "`<field>` field cannot be updated, it might not be available or unmodifiable".
- `PUT` and `PATCH` copy the editable fields only (`updatableEntity`), and jOOQ's null rules
  apply: a nullable column missing from the body is cleared, a NOT NULL one keeps its value.
  `createdBy` stays null on create and `updatedBy` is never set (`getLoggedInUserId` is empty).
  A config whose `PAYMENT_GATEWAY_CONFIG` is NULL reads as an empty map and a later update writes
  `{}` back.
- The generic lists (`GET billing-bundles`, `GET billing-configs`, their `/query`) are refused
  with 403 after the query or body is read (a bad body is still the 400).
- `GET billing-configs/{id}` of a config the caller may not see is a bare 404; of a missing one,
  the DAO's 404 JSON. `PATCH`/`PUT` of an invisible one answer 200 with no body.
- A missing `appCode` (or, where read, `clientCode`) header is a 500 "Cannot invoke
  "Object.toString()" because "args[0]" is null" (the cache key); an unknown app answers the
  empty `Mono` (200 no body), 204 for `wallets`, `{ }` for `billing-profile` and `wallets/plan`,
  ACTIVE for `wallets/status`, an empty page for `wallets/transactions`.
- `wallets/transactions` is not sorted unless `sort` is given (the Javadoc says newest first).
- A purchase creates the PENDING invoice (and takes the next number) before the gateway is
  called: a seller without keys, or a Razorpay error, leaves that invoice behind with a 500.
- The webhook reads the payment, the invoice and the seller's config before it checks the
  signature: a known payment whose invoice is gone is a 404; a failure after the wallet credit
  (the invoice event) is a 500 with the credit kept. Unknown, unverified or non-terminal events
  answer "OK".
- The serving bundles, the display status and the plan resolve the config up the client's
  hierarchy over every non-DELETED config, INACTIVE included.
- `repay`'s refusal reads "Required params {invoice (already PAID)} for $ not found" (the
  bundle's `params_not_found` with one parameter).

## security-admin piece 3 (billing): not differences, but worth knowing

- `[billing] razorpay_base_url` is where a purchase's Razorpay calls go (Razorpay's API by
  default); `config/security-admin.toml` points it at a closed local port, so a local purchase
  that gets that far answers 500 instead of reaching Razorpay.
- Razorpay, files' `internal/secured/createKey` and the e-mail's app URL go through
  `admin::billing::service::Outside`; the tests answer them in process and the parity script
  never drives a request that far (a purchase is only sent with an unknown bundle or for a client
  the caller does not manage, a repay only for PAID, unknown or other clients' invoices, a webhook
  only for unknown payments or with a wrong signature). Locally `[files] upstream` points at
  files-manage.
- The billing writes are Java's statements in Java's order without a transaction, as in Java;
  the ledger row's unique idempotency key keeps a replayed credit from counting twice.
- The billing tables have their own reader and writer (`data/billing_admin.rs`) rather than
  `data/crud.rs`: the statements run on one connection so the live tests can run them inside a
  transaction they roll back. The null rules are the same.
- Writes to a config evict `appBillingConfigByCodes` (and credits `walletStatus`) everywhere, as
  Java does.

## security-admin piece 2 (clients, apps and hosting): deliberate differences

| Where | Java | security-admin | Why |
|---|---|---|---|
| `POST clients` | `@PreAuthorize("hasAuthority('Authorities.Client_CREATE')")` on `ClientService.create` is never applied (observed: a `Logged_IN`-only user's request reached the insert); every other `@PreAuthorize` of this piece is | 403 `Access Denied` without `Client_CREATE` | A missing authority check on tenant creation is a hole, not behaviour: a signed-in user with no authority could create a client under their own and become its manager. Probably the bridge method of the two-level generic override (`ClientService.create(Client)` over `AbstractSecurityUpdatableDataService.create(D)`); worth checking the other `AbstractSecurityUpdatableDataService` subclasses that override `create`. |
| The SSL routes that reach the certificate authority (`POST ssl` after its checks, `GET ssl/certificate`, `GET ssl/request/challenge`, `POST ssl/request/challenges`, `POST ssl/internal/renew-certificates`) | acme4j against Let's Encrypt with the account in `letsencrypt.session` / `.login` / `.key`, BouncyCastle for the key pair and CSR | instant-acme (`admin/clients/acme.rs`) with Java's account in `[letsencrypt] credentials`, moved to a P-256 key by `security-admin acme-rollover` (`rollover.rs`, RFC 8555 key change), the same calls, statuses, polls (two after a trigger, ten after finalizing, 3 s apart) and error texts; the key a 2048-bit RSA key stored as PKCS#1 PEM and the CSR (CN the first domain, O the organization, every domain a SAN, SHA256withRSA) as Java made them (`csr.rs`), so certificates of either are interchangeable. Without credentials: 500 `lets_encrypt_credentials`, answered before anything is written or deleted (Java without credentials deletes a request's challenges, or leaves a request row behind, before failing); a renewal sweep reports each expiring certificate as failed with that message | instant-acme signs with P-256 only and Java's account key is RSA (and was exposed), so the account keeps its URL and changes its key: orders a Java run left pending stay bound to it. After the rollover the old key no longer works, so Java can no longer issue. The whole flow stays behind the `Acme` and `CertCrypto` traits, tested with in-process fakes and against Pebble. |
| `POST ssl/external` | `CertificateFactory` and an RSA encrypt/decrypt round trip; `debugMessage` is the JCA exception's text | the certificate's expiry and the key's RSA modulus and exponent compared through a small DER reader (`x509.rs`); the same `message` for each problem, `debugMessage` Java's only for a body with no PEM block ("Could not parse certificate: java.io.IOException: Empty input"), else the message | Matching modulus and exponent is exactly when Java's round trip succeeds; the JCA's wording for other parse failures is not reproduced. |
| Client policies (`clientPasswordPolicy`, `clientPinPolicy`, `clientOtpPolicy`) and app integrations | read through `cacheEmptyValueOrGet` (`clientPinPolicy` ... by `clientId:appId`; `integrationPlatform` by `String.join(clientId, ":", appId, ":", platform)`) | read from the database each time; writes still evict Java's entries with Java's keys | Rust has no Redis level and these reads are not hot; reading the row is never stale. |
| A write a constraint refuses (a duplicate URL pattern or app code, a client without a code, an app with access rows hard-deleted) | 500, `debugMessage` jOOQ's `SQL [...]; <MySQL message>` | 500, `debugMessage` sqlx's | As in piece 3. |
| `POST applications/reg/{appCode}/{urlPart}` with a value that does not convert | `ObjectMapper.convertValue`'s `IllegalArgumentException`: 500 with Jackson's text | 500 "Cannot deserialize value" | Jackson's message is not reproduced. |
| `createAndApply` / `makeTransport` | `TransportService` returns `Mono.empty()` | the same empty 200 | (Listed because the Java service is a stub.) |
| `clienturls/draft/token` expiry | `security.draftToken.expiryMinutes` (30 by default) | 30 minutes | The setting is not in this unit's configuration. |
| Cloudflare custom hostnames | configured by `security.cloudflare.apiToken` / `zoneId` / `ownDomains` (absent locally, on dev and on stage) | the same, as `[cloudflare] api_token` / `zone_id` / `own_domains` (the token a secret: `MODLIX__CLOUDFLARE__API_TOKEN`); a LIVE `www` client URL is registered and followed by `[domains]` (see "Clients' own domains") and removed on delete. Since 31 Dec 2026 not as Java did: validation is `http` (Java: `txt`), so the domain's CNAME is all the DNS it needs; `custom_origin` names the environment's own host in the shared zone, and a registration with another origin is never removed; `cxzump.ai` is one of our own domains; deleting or purging an app, and purging a client, removes its hosts too | (Listed for the settings' names.) Java's `resyncHost` on update has no caller: `ClientUrlController` has no PUT or PATCH. |
| Changed hosts pushed to the reverse proxies | none: `nginxconf.js` on each reverse proxy read `ssl/internal/certificates` every five minutes | with `[reverse_proxies]` set, a created or deleted client URL, and an issued, renewed, uploaded or deleted certificate, is recorded for each reverse proxy in `security_client_url_proxy` and its host name posted to every `proxy-config`, which reads the host from `GET ssl/internal/hosts` (shared secret `X-Proxy-Key`, no sign-in) | A change is served in seconds, and only its own files are touched. `ssl/internal/hosts` also lists a URL whose certificates are all no longer current, which `ssl/internal/certificates` leaves out. |
| `DELETE ssl/{id}` | evicts only `certificatesLastUpdatedCache`, so the list kept the deleted certificate | evicts `certificateCache` too | The deleted certificate was still handed to the reverse proxy. |
| A certificate request without `organizationName` (and a renewal of such a request) | `CSRBuilder.setOrganization(null)`: a NullPointerException, 500 | a CSR without O | acme4j's `requireNonNull` is not a rule anyone wrote; Let's Encrypt ignores the subject's O. |
| An ACME problem's text in a challenge's `failedReason` and the order diagnostics | `formatProblemDetail` with the problem's title; an `AcmeException`'s subproblems separated by a figure dash | without the title (instant-acme does not read it); subproblems separated by `, ` | The type and detail carry the cause. |
| Lists Java fills with a concurrent `flatMap` (registration objects' fills, `filterManagedClientCodes`) | completion order | the list's order | Java's order is not deterministic. |
| A registration's other apps (`autoAddRegObjectsFromOtherApps`), the access it grants (`addClientAccessAfterRegistration`) | the apps concurrently (`flatMap`) | one after another, in the rows' order | The writes are the same; Java's interleaving is not deterministic. |
| A client's hierarchy row after `POST clients` | also `put` into Java's `clientHierarchy` cache | read on first use | Rust caches L1 only; the row is the same. |
| Users and clients a `clients` page nests (`owners`, `createdByUser`, `clientManagers`, `managagingClient`) | taken from the in-memory `userCache` / `clientCodeId` cache objects, which `UserService.readById(id, queryParams)` and `ClientService.readById(id, queryParams)` fill IN PLACE; so a nested user carries `profiles` (or `client`, `designation`, ...) and a nested managing client carries `owners` and user counts whenever an earlier request, anyone's, asked for them, until the entry is evicted | only what this request asked for: nested objects carry no fills, a nested client's counts are 0 | Java's output depends on which requests came before; the parity script compares these pages with the nested fills left out and reports them as this entry. |

## security-admin piece 2 (clients, apps and hosting): Java behaviour kept as it is

- `GET applications/clients/{appCode}` without `onlyWriteAccess` is a 500 (the `Boolean` is
  unboxed into the service's `boolean`).
- `GET applications/findAnyApps` for a SYSTEM caller, or one in the client they signed in from,
  is a 500: `Page.empty()` has no offset Jackson can write.
- `AppService.delete` and `deleteEverything` compare the app's client with the app's own id.
- `DELETE applications/{id}/access` on an app the caller may not change answers 403 with the
  unknown-key message: the literal "Application access" is passed as the message key.
- `PATCH applications/{id}/access` answers the matched row, so an unchanged flag is `true`.
- `PATCH clients/{id}` and `PATCH` of a policy run `update(entity)` inside `update(key, fields)`:
  two sox log rows and two client activities per patch. A null for a primitive (`tokenValidityMinutes`)
  is its default, 0.
- `PUT` of a client or app writes every column of the DTO: what the body leaves out is
  stored as null (or the DTO's default: a client's `tokenValidityMinutes` 0), except `NOT NULL`
  columns, which keep their value. A policy `PUT` no longer does (see "Policy settings" below).
- The sox and activity rows these services write have no `CREATED_BY` (Java's detached
  `.subscribe()` carries no security context); apps and policies are created without a creator.
- `POST clienturls` for a client the caller does not manage answers an empty 200.
- `POST applications/reg/...` checks even a SYSTEM caller's right to the named client (the
  `Mono.just(true)` meant for SYSTEM is never returned), writes `CREATED_AT` as the server's local
  wall time, and fills a designation's `department` and a user designation's `designation` with
  the object's own type, so the setter never takes them (they stay unset).
- `POST applications/reg/{appCode}/{urlPart}/query` without `page` or `size` is a 500 (unboxing).
- `request_existing`, `unsupported_platform` and `session_expired` are missing from the bundle:
  "Internal Server Error (Unknown)".
- `GET ssl?urlId=x` and `DELETE ssl/x` are 500s (`ULong.valueOf` outside the binder);
  `POST ssl/query` without a condition is a 500; `GET ssl` without `urlId` is a 404 for
  "ClientUrl with id null".
- `GET clientXPolicy/codes/policy` without the `clientCode` or `appCode` header is a 500 ("t1",
  "t2": `Tuples.of` refuses a null).
- `GET clients/socialRegister/callback` with an unknown or missing state is a 500 "Invalid state".
- The social sign-up redirects build their query with `UriComponentsBuilder.build().toUri()`:
  only characters illegal in a URI are encoded, so `&` or `=` in a recorded parameter is not.

## security-admin piece 2 (clients, apps and hosting): registration

`POST clients/register`, `POST clients/register/otp/verify`, `POST clients/socialRegister`,
`GET clients/register/events` and `POST clients/appRegister` (`admin/clients/register.rs`), over
piece 1's user side of it (`admin/users/registration.rs`). Kept as Java has them:

- No transaction: a registration that fails after its client is made (a secret the policy cannot
  generate, a files service that refuses) leaves the client, as Java's does.
- The registering app is also the first of the apps it "additionally" registers on, so its file
  access paths are made twice and the user's registration objects (roles, profiles, departments,
  designations) added twice.
- An empty chain is an empty 200: an unknown app on `register` or `socialRegister`, an unknown
  URL client, an unknown parent client.
- `otp/verify` without any secret or pass type is Java's NPE (500); `register/events` without a
  pass type is one too, after the user is read. With `PASSWORD` it signs in with the stored hash
  (so it fails, and counts an attempt); with `OTP` it answers an empty 200. It reads the app URL
  with the client's code as the app code and the app code as the client code.
- `POST clients/appRegister` is open to any signed-in caller who names an owner's user id.
- `CREATED_BY` of the registered client, its app access and its URL is the caller's id: 0 for an
  anonymous sign-up. The client's `BUSINESS_TYPE` is the column default (the request's is not
  copied).
- A registration body that is not JSON is 415 (no `Content-Type` is `application/octet-stream`),
  except a `POST` with no type and no body, which is the missing body's 400, as WebFlux's argument
  resolver answers; the other routes of this piece read an untyped body as JSON.
- The files service's `internal/accesspath` goes to `Admin.files` (`[files] upstream`).

## security-admin piece 2 (clients, apps and hosting): not differences, but worth knowing

- The DTOs this piece writes whole are described once each as an `entity::Entity` (properties in
  Jackson's order, the column each maps to, write-only and primitive flags, the setters a `PATCH`
  may use); the SQL is `data/crud.rs`'s, with jOOQ's null rules.
- Every write evicts what Java evicts, everywhere: `clientCodeId` / `clientId` for clients;
  `appInheritance`, `uri`, `clientUrl`, `gatewayClientAppCodeType`, `byAppCode`, `byAppId`,
  `appStatus`, `appReadAccess` / `appWriteAccess`, `appDependencies` / `appDepList` for apps;
  `clientUrl`, `uri`, `gatewayClientAppCodeType`, `certificateCache`,
  `certificatesLastUpdatedCache` for client URLs.
- `APP_ACCESS_CHANGED` events go through `Admin.events` (`[events] publish_events = false`
  locally: logged).
- The provider calls of the social sign-up (Google's and Meta's token and profile endpoints) are
  `registration::HttpProviders`; the tests use an in-process fake, and the parity script never
  follows a redirect.
- The parity script's writes stay on scratch objects: two apps (`zzparityjava`, `zzparityrust`)
  created and deleted per run, and two clients (`ZZPJAV`, `ZZPRUS`) the API can only mark
  DELETED, so each run brings the same two back. Draft-edit grants minted on the scratch apps
  expire on their own.

## security-admin piece 1 (users, profiles, roles, organisation): deliberate differences

| Label | Where | Java | security-admin | Why |
|---|---|---|---|---|
| U1 | `POST users`, `POST rolev2` | `@PreAuthorize` on `UserService.create` (`User_CREATE`) and `RoleV2Service.create` (`Role_CREATE`) is never applied, like `ClientService.create` in piece 2 (observed: a `Logged_IN`-only member gets `forbidden_create` from the later checks, so in their own client the create goes through); every other annotation of this piece is applied | 403 `Access Denied` without the authority | The same hole as piece 2's: creating users or roles needs the authority the annotation names. The two-level generic override (`create(User)` over `AbstractSecurityUpdatableDataService.create(D)`) is the likely cause; `ProfileService.create`, `DesignationService.create` and `DepartmentService.create` do apply theirs. |
| U2 | `authorities/parse` for a malformed expression | kirun-java's parser: `Authorities.A +` reads as `(Authorities.A)`, `()` is "No expression found to evaluate", an extra operator is named by its enum (`BITWISE_AND`) | kirun-rust's (a port of kirun-js): `Authorities.A +` stays the whole text, `()` is an empty node, the operator is named by its symbol (`&`) | Only the `reason` text of an unsupported expression differs; every well-formed expression (the 30 the parity script sends) parses the same. Belongs to kirun-rust, not to this unit. |
| U3 | Lists Java fills with a concurrent `flatMap`: `app/{appId}/profiles`, `users?fetchProfiles`, `users/{id}/app/{appId}/assignedProfiles`, `client-managers/{uid}`, and the ties of `users/findUserClients` (sorted by client name only: two users of one client, or two clients of one name) | completion order | the order of the rows (for the picker's ties, Java's `HashMap` order of the user ids) | Java's order is not deterministic; the parity script compares these lists by id. |
| U4 | A profile whose overrides come from two or more clients (none locally) | `readRootProfile` merges each override with `DifferenceApplicator` on a bounded-elastic scheduler, so which merge lands last is a race | the overrides merged in the hierarchy's order, farthest client first | With one override (every override locally, and the one the parity script makes) both give the same profile, byte for byte. |
| U5 | Cached objects Java fills in place (`client.activeUsers` and the other counts, a picker's `managagingClient`, a user's `profiles`) | carried by later reads that did not ask for them | only what the request asked for | The same leak as piece 2's and security-internal's; the parity script strips these properties where they were not asked for. |
| U6 | `USER_INVITED`, `USER_<TYPE>_CHANGED`, `USER_<TYPE>_RESET_DONE`, `USER_OTP_GENERATE` | published on the `events` exchange | published through the unit's `EventSink` (`[events]` / `[otp] publish_events`, off locally: logged) | Locally nothing is published. The invite mail's `urlPrefix` is the invited client's app URL (its `URL` property, else its own newest LIVE URL), else the app's platform address; never another client's URL (see "Invite links use only the invited client's URL" below). |
| U7 | `GET users/{id}` for a user of another client | `UserService.read` checks only `User_READ`: any holder reads any user by id, whatever the client | the user is answered to SYSTEM, to the user's own client, to a caller whose client manages the user's client at any level (`ClientHierarchy.isManagedBy`; no client-manager role or assignment needed), and to a caller whose client's DIRECT managing client is the user's client, unless that is SYSTEM (the root nobody manages); anyone else (an unrelated or sibling client, a manager above the direct one) gets the 404 a missing id gets | Decided 2026-10-17 as manager-only; widened 2026-10-21 (QA-0482, Kiran: option A): business staff read their partners' and customers' users (deal owners, booking customers) without being client managers, and a partner reads its business's user, which core's `GetUser` already allows (`isRelatedClient`). The 404 does not reveal that the id exists elsewhere. Writes keep the manager check (update, delete, reporting manager, designation). The users list (`UserDAO.filter`) is unchanged and stays Java's. |
| U8 | `PUT users/{id}`, `PATCH users/{id}` on another user | no authority checked: `caller_manages_client` and the sub-organisation check only, so a line manager (or an Owner) without `User_UPDATE` edited anyone in their line (status and manager too until 2026-10-30; then still names, locale and time zone, with a 200 while the other changes were dropped) | 403 `Access Denied` without `User_UPDATE`, before the user is looked up; one's own record needs no authority (and still keeps its status, designation and manager without `User_UPDATE`) | PLAT-178, decided 2026-12-02 (Kiran: "403 without User_UPDATE"). `DELETE users/{id}` is unchanged: `User_DELETE` alone marks the user deleted. |

## security-admin piece 1: Java behaviour kept as it is

- A request body's `password`, `pin` and their `*Hashed` flags are `@JsonIgnore`d on `User`: `POST users`
  never sets a password (the user is created without one; `updatePassword` sets it).
- `POST app/profiles` with an `id` and the caller's own client UPDATES that profile (an override is
  made with `rootProfileId` and no `id`); `PUT` is the same route.
- `DELETE app/profiles/{id}` resolves the profile through the caller's hierarchy first: as a client
  that overrides a root, the id of the root deletes the override; as SYSTEM, the id of an override
  resolves to the root (and is refused while overrides exist).
- `UserService.update(key, fields)` reads `userName` / `emailId` / `phoneNumber` with `toString()`: a
  JSON null for one of them is a 500 (`NullPointerException`).
- A PATCH that cannot convert a `ULong` field is a 500: the deserializer's message service is null in
  that mapper, so its exception is a `NullPointerException`; any other field that does not convert is
  the 400 "<field> field cannot be updated". A JSON array for a `ULong` field reads as null.
- A body's `ULong` accepts a number, digit text or an object's `id`, and reads an array as null; a
  decimal (`2.0`) is a 400.
- `PUT users/{id}` without `clientId` is a 500 (the client-type cache key cannot be made).
- `ProfileService.hasAccessToRoles(clientId, roleIds)` passes the user's client id as the app id, so
  assigning a role to a user (`users/{id}/assignRole/{roleId}`) only passes for roles reachable through
  the caller's profiles of an "app" with that id, or app-less roles of the caller's own client.
- `UserService.create` ignores the password policy result and the `checkUserExists` answer (only an
  individual client's refusal, or an unknown client, stops it).
- Designation and role `PATCH` log the update twice (sox and client activity), as `update(key, fields)`
  ends in `update(entity)`.
- A Department create or update whose parent is not allowed (another client's, or no department at
  all) is a 403 with the unknown-key text; a Designation's update is a 404.
- `client-managers/migrateTo/{uid}` answers the rows added plus the rows removed (with
  `removeManager`, moving one client answers 2).
- `restrictClient` that cannot act (client not managed, no app access) answers 200 with no body.
- `findUserClients` (anonymous) with a blank, whitespace or placeholder login and no `userId` answers `[]`
  (Java lists every non-deleted user under the client). Deliberate change, 2026-11-25: the route is
  anonymous, so Java's answer let anyone who knows a client code enumerate its users; a LeadZump deal
  with no email took the first of them as its buyer (DISHA1, 2026-11-24). A `userId` alone still works.

## security-admin piece 1: not differences, but worth knowing

- Profile arrangements keep Java's map kinds: a map read from the JSON column keeps MySQL's key order
  (`LinkedHashMap`), a merged map is iterated in Java `HashMap` order, and `fillProfileArrangements`'
  `putIfAbsent` lands keys where each kind puts them (`admin/users/arrangement.rs`).
- Password and PIN policies are read from `security_client_password_policy` / `_pin_policy` up the
  client hierarchy on every check (Java caches them by `clientId:appId`); the history check compares
  against `security_past_passwords` / `_pins` as Java does.
- The registration helpers piece 2's client registration uses (`createForRegistration`,
  `addRegistrationObjects`, `makeOneTimeToken`, ...) live in `admin/users/registration.rs`.
- The parity script makes its scratch objects on both sides, in clients made for each run (and a
  client below each, which overrides one of the run's own profiles), and names no id the run did not
  create. It runs Java's event-publishing success paths only on Rust and never sends Java a profile
  override create (one hung Java security for about four minutes on 2026-10-16).
- `tests/live_admin_users.rs` (gated on `SECURITY_AUTH_LIVE=1`) runs the same flows in process against
  the local schema, in its own scratch clients `ZZRUL` and `ZZRUM` (brought back each run and swept of
  anything a failed run left).

## Nested roles are granted at any depth (2026-12-02, PLAT-292)

Java (and this port until now) read `security_v2_role_role` once, so a user got a held role and its
direct sub-roles only: with A -> B -> C, holding A (directly or through a profile) granted nothing of
C, though the Roles pane and the docs promise nesting. Now every path walks the tree level by level
down to `MAX_ROLE_DEPTH` (32, the same cap as the loop check), so a cycle in old data cannot loop:
- `Directory::role_map` (`userRoles`) and `Directory::profile_authorities_of` (`profileAuthsById_*`):
  `deeper_roles` adds the roles below the first level; their permissions come with them.
- `Db::roles_reachable_in_profiles` (`hasAccessToRoles`): a role under any role a visible profile
  holds counts, at any depth.
- `MySqlStore::owner_user_ids`: a directly held role makes its holder an owner when Owner is at or
  under it at any depth. The profile half still matches only a profile that holds Owner itself, as before.
Cached lists change when they are next loaded; a sub-role edit already evicts both caches.
Tests: `get_authentication_tests::nested_sub_roles_are_granted_at_any_depth`.


## App create and delete evict everything cached against the app code (2026-10-19)

Java `AppService.create`, `delete` and `deleteEverything` evicted only `appInheritance`, `uri`,
`byAppCode`, `byAppId` (and a few URL caches on delete). They left `appReadAccess`,
`appWriteAccess`, `byAppCodeExplicit`, `appDependencies`, `appDepList` and `inheritanceOrder`, and
several of those cache negative or empty answers (a `false` access answer for an app that does not
exist yet, an empty inheritance order, an empty dependency list). An app deleted and created again
under the same code was then served its predecessor's answers: reads of the new app's documents
came back "X with id ... not found" (a refused access check is reported as not found), and reads
by name found nothing. Seen repeatedly in the AppBuilder eval runs, which delete and recreate their
apps every run. The Rust routes now also evict all of those (`apps::evict_app_code`): whole caches
for the ones keyed `app:client` / `app:url:client` and for the dependency caches, by code for the
rest. Evictions are published, so they reach every Rust process and any Java one still listening.

## Caching and logging (2026-10-20)

- **A host that names no client is cached too (`uri`).** Java's `getClientPattern` caches only a
  found pattern, so every request on a host no client names (every internal call between units)
  looked the pattern up again: on the local stack about 59,000 misses in 13 hours, none hit. The
  answer "no pattern" is now cached under the same key; every change to client URLs or apps
  already evicts `uri` everywhere, so a new URL is seen as before. Answers are unchanged.
- **A signed token without its row is logged at debug, not error.** Java fails the lookup with
  "Source was empty" and continues anonymous; so does Rust, but it reported it as a server error
  (about 25 lines an hour on dev from browsers holding signed-out tokens). It is now the client's
  condition (`UNKNOWN_TOKEN`, with the old text as the debug message), logged at debug. The
  request still continues anonymous, as in Java.

## Invite mails fall back to the app's URL (RS2, 2026-10-23)

Superseded by RS3 below: the order here is no longer what runs.

`USER_INVITED`'s `urlPrefix` (`raiseInvitedEvent`) came only from LIVE `security_client_url`
rows: the invited client's newest, else any client's. An app with none (adzumptwo locally, whose
host is only its `URL` app property) sent a dead relative `/acceptInvite/<code>` link. Owner
direction: the app's host comes from its `URL` property. The order is now:

1. the invited client's newest LIVE client URL, then any client's (unchanged, as stored);
2. only when both are empty, the app URL `CoreServices.Security.GetAppUrl` answers
   (`app_url_for`): the invited client's `URL` property, else its newest LIVE URL, as the caller
   may read them;
3. then the app owner's `URL` property (else its LIVE URL), read for the server's own mail
   (`app_url_internal`): a business admin inviting into their own client may not read SYSTEM's
   properties, so the caller-scoped read alone would still find nothing;
4. else `""`, as before.

Steps 2 and 3 are written as `checkUrl` writes them (`https://`, no trailing slash). A failure in
them (a null `URL` property is Java's mapper error) logs a warning and leaves the prefix empty, so
the mail still goes out. Apps with LIVE client URL rows are unchanged. Tests:
`admin::users::invites::live::invite_url_prefix_falls_back_to_the_app_url`.

## Invite links use only the invited client's URL (RS3, 2026-10-24)

Amended by RS4 below: the app owner's URL now comes between steps 2 and 3.

Supersedes the order in RS2. Java (and RS2) fell back to ANY client's newest LIVE URL of the
app, so an invite into one tenant could link to another tenant's site; RS2's owner `URL`
property step had the same reach. Approved by the product owner on 2026-10-24, the invite's
`urlPrefix` is now, in order:

1. the invited client's `URL` app property, read for the server's own mail whoever invites
   (`app_url_internal`, the lookup `CoreServices.Security.GetAppUrl` and
   `clienturls/internal/applications/property/url` answer for that client);
2. else the invited client's own newest LIVE client URL for the app;
3. else the app's platform address, `https://<appCode><first subdomain ending>`
   (`platform_app_url`), the host `subdomainAppCode` resolves to the app;
4. `""` only for an unknown app or with no subdomain ending configured.

Another client's URL (a sibling's, the managing client's, the app owner's) is never used. Every
answer starts with a scheme (`checkUrl` adds `https://`; a stored `http://` URL keeps its own
scheme instead of `checkUrl`'s `https://http://`), with no trailing slash, so templates that write
`${urlPrefix}/inviteUser/...` get an absolute link; before, a LIVE row was sent bare
(`host.example`) and only templates that add `https://` themselves made a working link. Those
templates check `urlPrefix?starts_with("http")` first, so they are unaffected. A failure reading
the client's URL (a null `URL` property) logs a warning and falls back to the platform address.
Registration (`getUrlPrefix`: the signed-in client's app URL, else the request's own host),
invoice and wallet mails (`getAppUrl` for the buyer's managing client, by design) and password
resets (OTP, no link) have no "any client" fallback and are unchanged. Tests:
`admin::users::invites::tests::invite_link_prefix_is_the_clients_or_the_platforms`,
`admin::users::invites::live::invite_url_prefix_is_the_invited_clients_or_the_platforms`.

## Invite links fall back to the app owner's URL before the platform host (RS4, 2026-10-26)

Amends RS3 (QA-0593, approved by the product owner on 2026-10-26). RS3 went from the invited
client's URL straight to the platform address, so an invite into a business with no site of its
own linked to the bare platform host (`https://adzumptwo.dev.modlix.com`) instead of the app's
own address (`dev.adzump.ai`, the owner's `URL` app property). The invite's `urlPrefix` is now,
in order:

1. the invited client's `URL` app property, else its own newest LIVE client URL for the app (as
   in RS3, `app_url_internal` for the invited client);
2. else the app OWNER's `URL` app property, else the owner's own newest LIVE client URL for the
   app (`app_url_internal` for `app.client_id`, read for the server's own mail whoever invites);
   skipped when the invited client is the owner;
3. else the app's platform address (`platform_app_url`);
4. `""` only for an unknown app or with no subdomain ending configured.

What RS3 fixed stays fixed: a sibling tenant's URL (another client's LIVE row or `URL`
property) is never used, and every answer starts with a scheme with no trailing slash. The
owner's address is the app's own public host, not another tenant's site. A failure reading
either URL logs a warning and falls through to the next step. Tests:
`admin::users::invites::tests::invite_link_prefix_is_the_clients_or_the_platforms`,
`admin::users::invites::live::invite_url_prefix_is_the_invited_clients_or_the_platforms`.

## App delete checks the caller's client, not the app id (2026-10-26)

`AppService.delete` (`may_delete`) and `deleteEverything` let a caller through when
`app.getClientId().equals(id)`: the app's owning client id compared with the APP id, true only
by coincidence. An app's owner could delete it only through the other branches (SYSTEM, the
`loggedInFromClientId` match, or managing the owner). Both now compare the owner with the
caller's own client (`ca.user.client_id()`), which is what the check was written to ask. A
caller that coincidentally passed on a matching id before and owns nothing is now refused.

## Hard purge of a client or an app (new, 2026-10-26)

No Java counterpart. Java's `DELETE clients/{id}` only sets `STATUS_CODE = DELETED`, and its app
`deleteEverything` removes urls, permissions and access but not the app's roles, profiles,
packages, policies or wallets, whose RESTRICT keys then make the app delete fail.
`DELETE /api/security/clients/purge/{idOrCode}` (`Client_DELETE`) and
`DELETE /api/security/applications/purge/{idOrCode}` (`Application_DELETE`), SYSTEM callers only,
`dryRun` true unless `dryRun=false`, answer `{dryRun, kind, id, code, tables: {table: rows}, rows}`.
The rows come from walking the schema's own foreign keys (information_schema) from the root row;
`SET NULL` keys are left to MySQL; rows go deepest first in one transaction. Refused with 409
`SEC.PURGE_REFUSED` when a client manages other clients, owns apps or has invoice/payment rows,
when an app has invoices or other apps depend on it, and when the walk reaches an entity row
(user, app, profile, role, permission, package) owned by another client or app. The SYSTEM client
is never purged. One sox row records each purge; every client, user, app and profile cache is
evicted everywhere. Tests: `admin::clients::purge::tests`.

Who may purge (2026-10-26, Kiran): a client only by a client that manages it, through a user who
is its client manager (`caller_manages_client`), never by the client itself (403
`SEC.PURGE_REFUSED`), and the SYSTEM client never, whoever asks (400). An app purge stays SYSTEM's.
A purge evicts the purged users' own tokens, not the whole token cache.

## A new client's code is never blank (2026-11-05, LZT-2209)

Java's `ClientDAO.getValidClientCode` numbers a new client under the letters of its name, so a
name with no letters ("123", spaces) got the code "" (or the spaces). Such a client then answered
every lookup for an empty `clientCode`, which hid a missing header on every environment that had
one and broke production, which had none. `register::valid_client_code` numbers such a name under
`CLNT` instead (`CLNT`, then `CLNT1`, `CLNT2`...). `client_code_prefix` itself keeps Java's answer.
Tests: `admin::clients::register::tests::code_prefixes`.

## Invoice events name the buyer; owner mails skip inactive users (2026-11-12, LZT-2003)

A purchase (`purchase`, `purchaseWithOrder`) now stores the user who started it in the invoice's
`CREATED_BY` (Java left it NULL). `INVOICE_GENERATED` and `INVOICE_PAYMENT_FAILED` carry that
user's e-mail as `buyerEmail` next to `billingEmail` (the address typed at Razorpay checkout); it
is empty for invoices made before this change, for a deleted user and when the lookup fails, which
never holds up the payment. The leadzumptwo success mail goes to `billingEmail` plus `buyerEmail`
when that differs, and to the owners only when `billingEmail` is empty.

`UserDAO.getEmailsOfUsers` (its one caller is `internal/ownerEmails`, the core function
`CoreServices.Security.GetOwnersEmails`) now leaves out INACTIVE users as well as DELETED ones, so
a switched-off owner (one that bounces, say) gets no owner mail.
Tests: `admin::billing::invoices::tests::buyer_email_skips_deleted_users_and_empty_addresses`,
`tests/admin_billing.rs` (`fixed_bundle_adds_gst_on_top_and_snapshots_the_invoice`,
`mark_paid_and_emit_persists_and_raises_invoice_generated`), `tests/live_internal.rs`.

## Access request decisions raise events and keep a reject reason (2026-11-12, ACCESS-REQ-MAILS)

Java's `acceptRequest` / `rejectRequest` raised nothing, so the requester never heard back. After
the status is saved, approving now raises `USER_REQUEST_APPROVED` and rejecting raises
`USER_REQUEST_REJECTED`, as `USER_INVITED` is raised: for the request's app and the client the
decider signed in from. Data: `requestId`, `appCode`, `appName`, `requestClientCode`, `firstName`
(the e-mail when the requester has no first name), `lastName`, `emailId`, `phoneNumber`,
`urlPrefix` (the same lookup as the invite link, for the request's client), `decidedBy`, plus
`profileName` on approval and `reason` / `reasonHtml` (HTML-escaped) on rejection. Each app mails
through its own event actions; an app without them logs an unhandled event. A failed publish is
logged and the decision still succeeds.

`POST /users/rejectRequest/{requestId}` takes an optional `{"reason": "..."}` body. No body, a
`null` body and a blank reason all mean no reason; the reason is trimmed and kept in the new
column `REJECT_REASON` (V89); more than 500 characters is a 400
(`SEC.USER_APP_REQUEST_REASON_TOO_LONG`, Java bundle key `user_app_request_reason_too_long`, new).
A request read back carries `rejectReason`.
Tests: `admin::users::invites::tests::reject_reasons`, `admin::users::invites::tests::decision_event_data`,
`admin::users::invites::live::invites_and_requests`.

## A new access request raises USER_REQUEST_CREATED for its approvers (2026-11-12, ACCESS-REQ-MAILS)

Java's `createRequest` raised nothing, so the people who decide requests heard about a new one only
if a page sent a mail itself. After the request is saved, security now raises `USER_REQUEST_CREATED`
for the request's app and client. Data: `requestId`, `appCode`, `appName`, `requestClientCode`,
`requestClientName`, `firstName` (the e-mail when there is no first name), `lastName`, `emailId`,
`phoneNumber`, `userName` (the requester's display name), `urlPrefix` (the invite link lookup for
the request's client) and `approverEmails`: the addresses `users/internal/adminEmails` answers for
the app and client (users whose profile in the app holds `User_CREATE` or the Owner role, else the
client's owners), each once, never the requester's own, joined with `;` so a template's
`toExpression` can use it. With nobody to tell the event is not raised. Security resolves all of it,
so nothing depends on the requester (a signed-in user without access) reaching anything. A failed
publish is logged and the request is still made.
Tests: `admin::users::invites::tests::request_created_data`, `admin::users::invites::live::invites_and_requests`.

## Billing: user limit at invite and profile assign; payment-not-set-up is a 400; nothing renews while a config is INACTIVE (2026-11-17, LZT-2559)

Java had no billing meters. In Rust a capped plan (Free: 2 users) now refuses the user who would take
one seat too many: `invite_create` (new invite, and an existing user getting their first profile of the
app), `invite_accept` (invites sent before the plan filled up), `user_assign_profile` and
`request_accept`. The refusal is `SEC.BILLING_USER_LIMIT` (400): "You have reached the number of users
your plan includes. Upgrade your plan to add more users." A user who already holds a profile of the
app is never refused, so nobody already in the organisation is removed or blocked. Plans without a cap
(Starter and up) never refuse: extra users go on the monthly invoice. Billing off, an app without a USERS
meter, and a client from before the switch-on are never refused. A user created with no profile takes no seat.
Tests: `internal_billing::a_capped_plan_refuses_one_more_user`.
Also: a purchase, order or repay for a seller with no Razorpay keys answers 400 `SEC.BILLING_PAYMENT_NOT_SET_UP`
(Java: 500 IllegalStateException), and `renew_plans` / `give_monthly_plan_credits` skip a config that is INACTIVE
(a due plan renews when the config is switched on again).

## The anonymous password reset no longer tells whether a login exists (2026-11-17, CXZ-1921)

Java answered the three anonymous reset routes differently for a login that does not exist: `reset/password/otp/generate`
200 `false` (a real login: 200 `true`, after about ten times the work), `reset/password/otp/verify` 200 `false` (a real
login with a wrong code: 403 `user_password_invalid`), `reset/password` 200 `false` (a real one: 400/403). Anyone could ask
for any address and read the difference. Now:
- `generate` answers 200 `true` for every login (found or not, with an address or not, app known or not) and does the
  lookup and the sending after the answer, so neither the body nor the time tells. A failure (no address, send error) is
  logged at the service, not returned. A signed-in caller is still refused (403 `pass_reset_req_error`).
- `verify` answers a login that does not exist, or one with no code asked for, or no `otp` at all (it was a 500 for a user with
  a pending code), with the same 403 `user_password_invalid` a wrong code gets. It never answers `false` any more.
- `reset/password` judges the new secret against the policy first (for a login that does not exist too, without the history),
  then the code (looked at, not spent), and only after a good code the account (inactive: 403 `user_not_active`; the history
  check), then spends the code. An unknown login ends in the same 403 as a wrong code.
- A code that does not exist or has expired costs the same bcrypt check as a wrong one (`otp::spend_bcrypt`), so the answer's time
  does not tell either. This also applies to the sign-in and registration OTP checks that share `use_otp`.
Not changed: `POST users/findUserClients` (the sign-in client picker, anonymous by design) still returns `[]` for an unknown login
and the organisations of a real one. The pages that read `generate`'s answer as "sent or not" (the classic forgetPassword pages,
bpForgetPassword) no longer get "could not send" for an unknown login; they go on to the code step and fail at the code.
Tests: `admin::users::passwords::policy_tests::code_request_answers_true_and_refuses_a_signed_in_caller`,
`admin::users::passwords::live::changes_resets_and_the_picker` (the same answers for a real and an unknown login),
`otp::tests::a_missing_code_costs_a_check_and_never_matches`, `live_admin_users::reset_routes_do_not_tell_whether_a_login_exists`.

## The anonymous password reset finds the account by the login and the code, no lookup first (2026-11-17, CXZ-1921 option 2)

Until now the forgot-password pages called `POST users/findUserClients` (anonymous, tells whether a login exists and
where) to learn the user id, then sent it to `generate`, `verify` and `reset/password`. Now those three routes accept the
login as typed, with no `userId`:
- `generate` (no `userId`) finds every non-deleted account of the login under the URL's client (at most 5; a blank login
  is no one, never everyone), skips accounts whose client is not active, and sends each its own code, to its own address.
  Still `true` for every login, still sent after the answer. With a `userId` it is the one account as before.
- `verify` checks the code against the latest code of every account of the login; the same 403 `user_password_invalid`
  as before when none matches. `verify?accounts=true` answers, for a good code, `[{userId, client}]` for the accounts it
  opens (usually one; several only when their codes are equal, as with a constant code) instead of `true`.
  `Auth::peek_users_otp` runs at least 3 bcrypt checks side by side whatever the number of accounts, so the time
  tells neither the number of accounts nor whether any asked for a code.
- `reset/password` without a `userId` needs the code to open exactly one account (else the same 403); that account
  changes. With a `userId` as before.
`users/findUserClients` is unchanged (sign-in client picker). Callers that still send a `userId` keep working.
Tests: `admin::users::passwords::live::the_code_finds_the_account`,
`live_admin_users::reset_routes_do_not_tell_whether_a_login_exists` (`?accounts=true` case).

Also (2026-11-17, walk through on dev): a new invite counts the invites still waiting with the users
(`BillingStore::pending_invites_with_profile`, `Internal::refuse_user_over_limit(.., count_pending_invites)`), so a
Free organisation cannot send more invites than it has seats; accepting an invite does not count the others.
`SEC.BILLING_USER_LIMIT` carries "Upgrade your plan to add more users" in its text (pages show only the text).
Tests: `internal_billing::pending_invites_take_a_seat_when_a_new_invite_is_sent`.

A new organisation gets its wallet at sign up (2026-11-17, walk through on dev): after `register` makes the client and its
owner, `Internal::start_wallet_on_sign_up` creates the wallet on the app's default plan (Free, with its credit) when the app's
billing config is ACTIVE, so the plan cards and the Users note show Free from the first screen (before, the wallet came with the
first billable action). A client created before the config was switched on (`ACTIVATED_AT`) gets nothing and stays credits only;
an INACTIVE config or an app with no config does nothing; a failure is logged and the sign up carries on.
Tests: `internal_billing::a_new_organisation_gets_its_free_wallet_at_sign_up`, `sign_up_makes_no_wallet_for_old_clients_inactive_or_unconfigured_apps`.

## Social sign-in secrets are neither searchable nor sortable (2026-12-02, PLAT-246)

Java's `GET appRegIntegration` and `POST appRegIntegration/query` filtered and sorted on every column, `intgSecret` too.
The replies mask the secret (XCLIENT-AUDIT X12), but a filter such as `intgSecret LIKE "GOCSPX-a%"` still changed the count,
so the secret could be rebuilt a character at a time from the rows a caller sees (own and managed clients). Now a
condition on `intgSecret` (a plain field or inside a `fieldExpr`) is ignored, as a condition on an unknown field is, and a
`sort` on it is dropped; the other conditions and sorts still apply. The column stays in the row as stored and read
(social sign-in reads the secret from it).
Tests: `admin::clients::integrations::tests::secret_is_not_searchable_or_sortable`,
`admin::clients::live_tests::cross_client_attacks_from_a_system_host` (a right and a wrong prefix answer the same rows).

## Policy settings: the admin routes show them and a PUT keeps what it leaves out (2026-12-01, PLAT-129)

Java marked most policy settings `WRITE_ONLY` and its `PUT` copied every updatable property from the body, so the
settings page (Settings, Policies) showed them empty and its Save wrote them back null or false. Now, for
`clientPasswordPolicy`, `clientPinPolicy` and `clientOtpPolicy`:
- The signed-in routes (`GET`, `POST query`, `GET {id}`, and the answers of `POST`, `PUT {id}`, `PATCH {id}`) also
  return `userLockTime`; password `passExpiryInDays`, `passExpiryWarnInDays`, `passHistoryCount`; PIN
  `reLoginAfterInterval`, `expiryInDays`, `expiryWarnInDays`, `pinHistoryCount`; OTP `constant`, `resendSameOtp`,
  `noResendAttempts`. The OTP `constantValue` is never returned: `hasConstantValue` (true when a code is stored) stands
  in for it. `clientId` and `appId` stay out. The anonymous `GET codes/policy` answers as before.
- `PUT {id}` copies only the keys the body carries: a key left out keeps its stored value (Java wrote null, or the
  DTO's default; `noFailedAttempts` and `userLockTime` sent as null still become 3 and 15). An empty or null OTP
  `constantValue` keeps the stored code (a `PATCH` with `""` too), since no route sends the code out to be sent back.
- The password policy's `percentageName` is stored in and read from `PERCENTAGE_NAME_MATCH`. Java mapped it to a
  `PERCENTAGE_NAME` column that does not exist, so it was always dropped; it is now also in `codes/policy` when set.
  Nothing judges a password by it yet.
Tests: `admin::clients::policies::tests::admin_routes_show_the_write_only_settings_but_never_the_code`,
`a_put_keeps_what_the_body_leaves_out_and_the_stored_code`, `percentage_name_is_stored_in_its_column`,
`bodies_and_copies`.

## Default profiles stay with the app owner and the user's own chain (2026-12-02, PLAT-298)

Java gave a user with no profile in an app every profile of that app marked `DEFAULT_PROFILE`, whichever client made it,
and counted any such profile as access to the app at sign-in and in tokens. Any client that could read an app and
manage a client below it could save `defaultProfile: true`, so one tenant's default reached the users of every client.
Now (Kiran's decision: defaults from the "Owner or own chain", saved by "Owner and SYSTEM"):
- `default_profile_ids` and the default count in `user_has_any_profile` take only the defaults made by the app owner's
  client or by a client in the user's chain (the user's client and the clients managing it).
- `POST/PUT app/profiles` with `defaultProfile: true` answers 403 `SEC.DEFAULT_PROFILE_FORBIDDEN` unless the caller is
  SYSTEM or the app owner's client. A client's own override of a root that is already a default may keep the flag (it
  only mirrors the root and reaches no one outside that client's chain).
Tests: `admin::users::profiles::live::default_profiles_stay_in_their_chain`, `live_mysql::authority_reads_for_user_142`.

## A renewed token keeps its app (2026-12-30)

Java's `refreshToken` minted the new token without the `appCode` claim: the refresh is older than the claim, and was
not changed when sign-in began to set it. The context then took the app from the `appCode` header of whichever request
came first and cached it. Someone signed in to AppBuilder whose first request after a renewal named another app lost
every AppBuilder right (lists 200, an item by id 404), and a renewed token could name an app its user could not have
signed in to.
Now the new token carries the old token's app. A token without one (renewed before this change) takes the app its
session was verified for, so it is tied to that app from its next renewal. A blank app is never written. The answer's
shape is unchanged (`verifiedAppCode` stays out of it). A session used in a second app on the same host keeps the rights
of the app it was signed in to after a renewal, as it did before one.
Tests: `refresh_token_tests` in `tests/authentication_service.rs`.

## A manager never gives a profile above their own (2026-12-31, LZT-3173)

Java let anyone with `User_UPDATE` and `Profile_READ` give any profile their client can hold to themselves or to people
under them, so a LeadZump Inside Sales Manager could make themselves LeadZump Admin. Now (Kiran's decision, "Narrower
rule"), when the target user is of the caller's own client and the caller does not hold the Owner role, the profile's
every role and permission must be held by the caller, in the profile's app. It is judged on the profile's root with the
client's overrides, which is what a user holds; the profile's own `PROFILE_` name is not counted.
- `users/{id}/assignProfile`, `POST users/invite` and `users/acceptRequest`: 403 `SEC.PROFILE_ABOVE_GIVER`.
- `users/{id}/removeProfile`: 403 `SEC.PROFILE_ABOVE_REMOVER`.
- As before: Owners, SYSTEM, a caller acting on a client they manage, and giving oneself a profile that adds no right.
- Invitations sent before this change are not judged again when they are accepted.
Tests: `admin::users::accounts::live::a_manager_never_gives_a_profile_above_their_own`,
`admin::users::accounts::tests::rights_are_compared_without_the_profile_name`.

## Clients' own domains (2027-01-01)

Java only recorded a client URL; a person then asked for its certificate step by step. With `[domains] automatic`
(off by default) security-admin looks after every LIVE client URL on a domain that is not ours (`clients/domains.rs`):

- `POST clienturls` with `abc.com` also adds `www.abc.com` for the same client and app, and the other way round, unless
  some URL has that host. Only the URL asked for is answered. Adding a URL that is already there for the same client and
  app answers it instead of failing. Deleting one leaves the other.
- A `www` host is registered with Cloudflare; a bare domain never is. Every other host that reaches us without a
  certificate gets one from Let's Encrypt. The routes for asking by hand work as before.
- New: `GET clienturls/domains?urlIds=` and `POST clienturls/{id}/domain/check`, both `Client_UPDATE` and only for URLs the
  caller may read. Nobody is asked again for a certificate within 15 minutes of the last try.
- `ssl/token/{token}` also answers the texts in `security_client_url_token`, and ui-shell serves it at
  `/.well-known/pki-validation/` and `/.well-known/cf-custom-hostname-challenge/` too.

Off: none of this happens, and a new client URL is not registered with Cloudflare.
Tests: `admin::clients::domains` (the whole way: `domains::live`, with `SECURITY_AUTH_LIVE=1`).

## When certificates end is a metric (2027-01-02)

Java had nothing that told of a renewal that kept failing. Every five minutes security-admin reads when the current
certificate of each LIVE client URL ends (`clients/certificate_ends.rs`) and serves it on `/metrics` as
`tls_certificate_expiry_timestamp_seconds{host, renewal}`: `automatic` when the nightly job renews it, `by_hand` for a
wildcard, an uploaded one, or one without a request (the job passes over it without an error). Not reported: a domain that
does not reach us, a `www` behind our Cloudflare, and a certificate that ended more than 30 days ago. Grafana alerts on it.
Tests: `admin::clients::certificate_ends` (the selection: `live`, with `SECURITY_AUTH_LIVE=1`).

## Host names kept for the platform (2027-01-02)

Java let anyone register any free host name, also one of ours such as `cdn.modlix.com`. `[domains] restricted` lists the names
each environment keeps (`*.x` is everything under x; empty by default). Adding a client URL, signing up with a subdomain and
creating an app whose `<code><ending>` is on the list answer 409 `SEC.HOST_RESTRICTED`, however the name is typed. SYSTEM may
use one for itself, not for a client. What exists is left alone.
Tests: `config::tests::restricted_host_names`, `admin::clients::urls::restricted` (with `SECURITY_AUTH_LIVE=1`).

## Standing sign-ins (2027-01-01)

Java had no way to act for a person who is away. An agent a person scheduled needs one, so that it has their rights and no
more. `security_standing_sign_in` (V97) holds a person's permission for one app at one host, with the hash of a secret the AI
service keeps. `internal/standingSignIns` makes one (as the person), trades it for a sign-in of 30 minutes, and drops it
(`standing.rs`).
- All three are for our own units: without the service token they answer 403 `SEC.UNITS_ONLY`, also when a unit has no token
  configured (`[internal] allow_without_token` opens them on a developer's machine, never to a call from the public edge).
- It is refused for a person who is not active, whose client is not, or who has no profile in the app any more.
- Every use is a `LOGIN` line in the SOX log, as any sign-in.
Tests: `standing_sign_in_tests` in `tests/authentication_controller.rs`.
