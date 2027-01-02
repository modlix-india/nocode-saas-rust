# core-exec: deliberate and known differences from the Java core

Each entry has the tag `tools/parity_core_exec.py` or `tools/parity_core_data.py` (storage,
step 2) reports for it. `D` entries are differences
of this unit (kept, fixed, or not ported yet). `K` entries came from the `kirun` crate behaving
like kirun-js where the Java core runs kirun-java. All six were resolved on 2026-10-17 in the
`kirun` crate itself (`nocode-kirun/kirun-rust`, its `DESIGN.md` "Where kirun-rust answers as
kirun-java"): the owner decided stored server functions must return what they return today, so
kirun-rust now answers as kirun-java 4.9.2 in those areas. The crate change is in the
nocode-kirun working tree, not released (crate version unchanged); core-exec builds against it
by path.

## Error bodies: coded, plain-language messages (every core unit, 2026-10-17)

Every error core-exec, core-editor, core-events and core-scheduler answer (and the appdata and
connections libraries raise) carries a stable code and a message written for the person reading
it, from the catalogue in `messages/en.toml` (codes `CORE.*`: one per key of Java's core bundle,
plus the literal texts Java raises) and the platform's (`COMMON.*`). appdata and connections
register the same file. The status codes are Java's, unchanged; the Java text travels inside the
error unchanged (KIRun, the event run log and the scheduler parity read Java's words).

| | Java | core units |
|---|---|---|
| `message` | the bundle or literal text (`Unable to read data from storage leads`) | the catalogue text in the request's language (`You can't view the data in leads: your account does not have the permission this storage needs for reading.`) |
| `debugMessage` | the same text, or the cause | Java's text under its key (`[forbidden_read_storage] Unable to read data from storage leads`), Java's literal text, or the cause, as Java sends it |
| added fields | none | `code`, `action` (when there is a next step), `params`, `locale` |
| not signed in on a protected path | empty 401 | 401 with `COMMON.SIGNED_OUT` (a token or password was sent and refused) or `COMMON.SIGN_IN_REQUIRED` |
| `@PreAuthorize` refusal (event runs, the schedule routes) | 403 `text/plain` "Access Denied" | 403 JSON `COMMON.PERMISSION_REQUIRED`, naming the permission |
| Spring's 400s (missing header or parameter, unconvertible value, missing or unreadable body) | "Please try again. A server error - <id>" | `COMMON.HEADER_MISSING`, `PARAM_MISSING`, `PARAM_INVALID`, `BODY_MISSING`, `BODY_UNREADABLE`; still 400, Spring's text in `debugMessage` |
| unmapped path, wrong method | "Please try again. A server error - <id>" (404, 405) | `COMMON.NOT_FOUND`, `COMMON.METHOD_NOT_ALLOWED` |
| 500s | "Please try again. A server error - <id>" | `COMMON.INTERNAL_ERROR` ("Something went wrong on our side. Error id <id>: give it to support.") |
| a server function failing inside a step | 500 "Please try again. A server error - <id>", KIRun's chain in `debugMessage` | 500 `CORE.FUNCTION_STEP_FAILED`: "Step <step> (<step's function>) in <function> failed: <reason>", the reason being the runtime's own (the parameter whose value did not fit, the expression that failed); `debugMessage` is KIRun's chain followed by the steps, innermost first (`at step <step> (<function>) of <definition>`, no arguments). `CORE.FUNCTION_FAILED` when no step accounts for it. A refusal or a missing object a function raises comes up with its own code, as Java lets it through |
| a refusal from a Rust security unit (core's caller, the caller-security functions, Feign calls) | security's status and message | passed on as it came: security's code, values, message, action and `debugMessage`, with its status (`platform::error::Coded::relay`); the text core carries inside is security's Java text |

- An anonymous caller refused by a storage's permissions is only asked to sign in
  (`You can't view this data without signing in.`): the storage is not named.
- Errors core-editor raises through the definition library (`crates/overridable`) carry its
  `DEF.*` codes; core's own keys (storage schemas, workflows) fall back to `CORE.*`.
- The parity scripts compare errors by status and code (`tools/error_parity.py`): the code must
  stand for Java's text and Rust's answer, put back into Java's shape, must match everything
  else. Such cases read `EXPECTED coded` (or keep their rule's tag, with the code noted).

## Asking security who is calling: no empty `clientCode` (2026-11-05, LZT-2209)

Java's Feign client leaves out a header whose value is null, so a request that came with no
`clientCode` / `appCode` reached security without them and was resolved by its host (SYSTEM for
an internal address). core-exec sent them as empty strings, and security reads an empty
`clientCode` as a client code. Dev and stage each hold a client whose code is blank, so the
call quietly became that client's anonymous user there; prod has none, so every internal call
without a `clientCode` (the notification service reading its connection) was refused 401
`SEC.UNKNOWN_CLIENT`, and no notification went out after the cutover. `AuthClient::authenticate`
(and `platform::security::SecurityClient::context_authentication`, which the other units use)
now send the two headers only when they have a value.

## Per address limit on anonymous function runs (2026-11-11, Rust only)

Java limited nothing: anyone could run any server function (stored or `CoreServices.*`) as often
as they liked without signing in. Now a caller who is not signed in may run at most 600 a minute
from one address; the next run that minute is refused 429 `CORE.TOO_MANY_REQUESTS` (value
`retryAfterSeconds`) with a `Retry-After` header (`crate::ratelimit`, `platform::ratelimit`).

- **Where.** core-exec's execute routes (`/api/core/function/execute/...`), for requests that
  came through the gateway (they carry `X-Forwarded-For`), before the headers and body are
  read; and ui-shell's URI path routes that run a function (`run_route`), for a caller who is not
  signed in and for every webhook run, unless the method's definition has a `whitelist`. Both
  count the same bucket (`anon`), so one address has one budget across them. ui-shell calls
  core-exec without `X-Forwarded-For` (it sends the caller's address as `X-Real-IP`, for logs
  and `GetAuthentication`), so its calls are not counted twice. Signed-in callers, event runs
  and scheduled runs are never counted.
- **The address** is `context::client_ip` (`X-Real-IP`, else the gateway's `X-Forwarded-For`
  hop). An IPv6 caller is counted by its /64; an IPv4 address written as IPv6 is the IPv4
  address. A caller whose address cannot be told shares the bucket `anon-noip`.
- **Counting.** Fixed one minute windows in Redis, `cmn:rl:<bucket>:<address>:<minute>` (INCR,
  then EXPIRE of two minutes, in one pipeline; plain EXPIRE rather than `EXPIRE NX`, which Redis
  6 lacks). The `:` keeps the keys apart from the Java cache hashes (`cmn-<cacheName>`). Shared
  by every core-exec and ui-shell instance.
- **Fails open.** No Redis, a Redis error, or no answer in 250 ms: the run goes ahead, counted
  as `outcome="failopen"` (and in `redis_errors_total`); Redis is then left alone for five
  seconds.
- **Metric** `core_ratelimit_total{bucket, outcome}`: `allowed`, `limited`, `reported`,
  `exempt`, `failopen`. A warning is logged once a minute per address that reaches the limit.
- **Config** `[ratelimit]` of core-exec (and ui-shell, the same keys): `mode` = `enforce`
  (default) | `report` (count and log, refuse nothing) | `off`; `anonymous_per_minute` = 600;
  `[ratelimit.buckets]` per bucket limits (`anon`, `anon-noip`; `0` is no limit); `exempt_ips`
  = addresses or CIDR ranges never limited (empty). Defaults are in code; no config file needs
  the section.

## `CoreServices.Security.GetClient` returns `createdAt` (2026-11-11, LZT-1823)

Java wrote the client without its creation time, so no server function could tell how old an
org is. The client (and every client nested in it: owners' client, managing client) now carries
`createdAt`, security's value as epoch seconds (UTC), right after `id`; it is left out when
security sends none. LeadZumpV2 reads it to pick the deal duplicate check default for orgs
created from 2026-11-12 (IST). Every other field is unchanged.

## `CoreServices.Event.CreateEvent`: only for clients the caller may act for (2026-12-02, PLAT-556)

Java checked only that a caller existed and that the app/client had the EventDefinition, then
published the event; core-events then ran that client's EventAction (mail through the client's
connection, its server functions, with the data the caller chose) under the raiser's
authentication. So a server function any tenant wrote could raise any app's event for any client.

- **The app and client** now pass the connection functions' acting-client rule (XCLIENT-AUDIT
  F1): the client owning the running definition's copy (else the token's client) must be the
  named client, manage it, or be SYSTEM, and the app must be the definition's own app or one
  that client may read. Otherwise 403 `CORE.EVENT_CLIENT_FORBIDDEN` ("... may not raise events
  for client X in app Y: ..."), nothing published. An app's functions owned by SYSTEM still raise
  for any tenant (leadzumptwo's `autoDealEvent` / `waReceive`, adzumptwo's `synRaise`, cxzump's
  `cxAutoRaise`, all the local callers there are); a partner's function still raises for the
  clients it manages; a client's function never raises for its manager or a sibling.
- **A blank `appCode` / `clientCode`** is the caller's app / client in the event published too.
  Java looked the definition up with them but published them blank, so core-events found no
  EventAction for the event.

## Field encryption: `CoreServices.Crypto.EncryptField` / `DecryptField` (2026-11-19, Rust only, CXZ-1961)

Java has no way to keep a value in app data encrypted. Two functions (`crate::field_crypto`,
`crate::functions::field_crypto`), the same AES-256-GCM pattern as the seal certificates:

- **`EncryptField(value, clientCode, appCode, field)`** gives `result`, `v1.` + base64url of nonce +
  ciphertext + tag. An empty `value` gives an empty `result` (no key needed). The client, the app and the field label are
  bound in as associated data: a value copied to another client, app or field does not open.
- **`DecryptField(value, clientCode, appCode, field, authority)`** gives the plain text only to a signed-in
  caller who holds `authority` (an authority expression, as `HasAuthority` takes; an empty one is refused,
  403). An empty `value` gives an empty `result` for anyone, with no key or authority asked for. A value that does not open is a 400 with a plain message; no key is a 503.
- **Config**: `[crypto] field_key`, 32 bytes as base64, one per environment, never changed once a value has
  been encrypted with it (`MODLIX__CRYPTO__FIELD_KEY` in the environment works too). A key that is not
  base64 or not 32 bytes stops the start; an empty one only turns the two functions off (503).
- Never logged: no plaintext, ciphertext or key in a log line or an error. `CryptoConfig`'s `Debug` hides the key.

## `CoreServices.Crypto.SignatureValidator` declares `isValid` (2026-12-02, PLAT-554)

Java's signature listed the output as `result` (string) while the run answered `isValid` (boolean),
so `repositoryFind`, the editors and the docs offered a parameter that is never set, and a flow
gating on `Steps.<step>.output.result` denied every call. The signature now declares `isValid`
(boolean), what the run has always answered; the run itself is unchanged. `Signer` keeps `result`.

## Privacy fields on a storage (2026-12-01, Rust only, LZT-2828)

Java has no way to show a stored value masked. A storage definition may carry `privacyFields`
(`crate::storage::privacy`), kept on create and update (`updatable_fill`), taken whole from the
base by a client's override, checked on save (each field a path the schema declares, listed once,
a mask of `full`, `first`, `last` or `middle`, `chars` 1 or more, an `unmaskAuth` that parses,
functions named `Namespace.name`; a field naming a `rule` must name one of the app's `privacyRules`
configurations, see "Configurations" below):

```json
"privacyFields": {
  "fields": [ {"field": "phoneNumber", "mask": "middle", "chars": 6,
               "unmaskAuth": "Authorities.ROLE_CustomerPhone", "unmaskFunction": "App.phoneUnmask"},
              {"field": "contacts[].phone", "mask": "last", "chars": 4} ],
  "realValueFunctions": ["App.sendWhatsApp"]
}
```

- **Where.** In `AppDataService`, so the data routes, `CoreServices.Storage.*` and every page are
  covered: `read`, `read_page`, `read_version` / `read_page_version` (the `object` snapshot),
  the download rows, `aggregate` (group keys, MIN and MAX of a private field, the joins' and sub
  queries' storages by their own sections), each level of relation expansion (each storage by its
  own section), and the rows `create`, `update`, `update_many` and `UpdateIf` answer. The
  service's own reads of the stored row (before an update or a delete, for triggers and events)
  are not masked. Filters, search and sort work on the real values.
- **Who sees the real value.** An event or automation run; a read inside one of
  `realValueFunctions` (`RunScope.functions` carries the running definitions' names); a signed-in
  caller holding the field's `unmaskAuth`; the rows the field's `unmaskFunction` answers (called
  once per read with `{storageName, fields, userId, rows}`, answering row ids; kept 60 s per user,
  storage and function in the `cmn` cache `privacyUnmask_<app>_<client>`, evicted everywhere by
  `CoreServices.Privacy.EvictUnmask`; a failure or a missing function masks every row, kept 10 s).
  Nobody else; a caller not signed in never. An aggregate has no row ids: there the unmask
  function is not asked and the value stays masked.
- **Writes.** An incoming value that is the masked form of the stored value is put back to the
  stored value (`update`, `update_many`, PATCH, batches), so a page saving the row it was shown
  never writes the stars.
- **Safety net.** The execute routes remember the values a `realValueFunctions` run read in full;
  if the run's answer carries one (whole, as a number, or inside a text of four characters or
  more) it is replaced by its masked form.
- Replaces the first cut of LZT-2828 (a key-name filter on the execute route's answer configured
  in core-exec's `[privacy]`), which never shipped.

## Storage clients a signed-in caller names (XCLIENT-AUDIT, 2026-11-28 and 2026-12-01)

Since XCLIENT-AUDIT F2 a signed-in caller naming a client it neither is nor manages is refused
(FORBIDDEN_CLIENT_CODE), but from inside a stored definition of the app for a client above it.
That made a signed-in user worse off than a visitor: sitezump.ai's home page reads SYSTEM's blog
(`clientCode` = the site's client) from the browser, and a signed-in FIN user got 403 where a
visitor got the rows. Since 2026-12-01 such a client is `Reach::OpenRead` when a visitor of the
same site could name it (the url's client, SYSTEM, or a client managing the url's):

- only reads (`read`, `read_page`, `aggregate`, the versions, the download rows,
  `storage_fields`) of a storage without a `readAuth`; a gated one, or one that does not resolve,
  is refused as before, whatever authorities the caller holds in its own client;
- a relation expanded, a join or a sub query into a gated storage is refused too;
- privacy fields mask the rows as they mask a visitor (no `unmaskAuth`, no unmask function);
- every write, builder operation and batch entry point refuses the client as before.

An app level storage without a `readAuth` is read by any signed-in caller (its table is the url
client's, which its visitors read anyway). Any other client a signed-in caller names is still
refused.

## Automations: a new document kind and its engine (2026-11-19, Rust only)

Java has nothing like it: its `Workflow` and `Action` documents can be saved and read, and
nothing runs them. `Automation` (`crate::automation`) is a tenant's flow: a trigger, the steps
(`ACTION`, `WAIT`, `CHECK`, `SPLIT`, `JOIN`, `END`) and how they follow each other.

- **The document** (core-editor): `/api/core/automations` with everything the other kinds have,
  guarded by `Authorities.Automation_CREATE` / `_READ` / `_UPDATE` / `_DELETE`
  (`sql/security/V92`, role `Automation Manager`; no profile carries it yet). A document is
  whole: a client's copy is never merged onto its parent's. Publish-all ends with it; the app
  delete, the purges, transport (after EventAction) and both indexes include it.
- **`POST /api/core/automations/check`**: whether an automation can run as drawn, as
  `{ok, errors, warnings}` in plain words. A draft with errors can still be saved.
- **The catalog**, `GET /api/core/automations/catalog?appCode=`: EventDefinitions and functions
  now keep an `automation` block (inherited like `executeAuth`); the ones that carry it are the
  app's triggers and actions, after the built-ins `core:sendEmail`, `core:postWebhook` and
  `core:raiseEvent`.
- **Storage triggers**: the catalog lists `Storage.<name>.Create` for every storage of the app
  with `storages=all` (a site's forms). Saving an automation on a storage event switches that
  storage's `generateEvents` on and creates the EventDefinition, through the same services and
  authorities as by hand; a storage the client does not own is refused unless its events are
  already on. Every function action also gets the argument `automation`
  (`{ runId, step, test, name }`), which a function that does not declare it never sees.
- **The engine** runs in core-events. Every event is also offered to the client's automations;
  an event no EventAction takes but an automation does is no longer logged as unhandled.
  Runs live in Mongo `automation_run` (kept 90 days after they finish). A wait parks the run and
  schedules a one-off `_AUTOMATION_WAKE`, which core-events hands to the engine instead of
  looking for an EventAction. Actions run as the client's event runner, whoever raised the event.
  A failed action is tried again three times (1, 2, 4 minutes), then its `onFail` applies.
  An action often causes the event the next wait listens for, and the event can reach
  core-events before the run is saved as waiting (seen on the local stack: 3 ms). So a run
  listens before the action runs, an early event is kept in Mongo `automation_inbox` (one day),
  and the wait reads it once parked. A wake-up or event that loses a versioned save to another
  delivery reads the run again (5 tries) instead of dropping the event.
- **Run routes** (core-exec, under `/api/core/eventRuns` so no gateway changes):
  `GET /api/core/eventRuns/automations`, `GET .../{id}`, `POST .../{id}/cancel`,
  `POST /api/core/eventRuns/automations/test` (draft surface, waits cut to a minute), and
  `GET /api/core/eventRuns/automations/stats?appCode=&days=` (LZT-3119, 2026-12-23): each
  automation's runs and failures in the last `days` (30 by default, 1 to 90) and its newest run,
  over all of the client's runs, test runs left out. The list page used to count these from the
  newest 200 runs of the whole app, so a busy automation hid the others' runs.
- **One client never sets another's automations going** (tested across FIN and FIN2 on local):
  only automations the client owns start on its events (an inherited one, such as the app
  owner's that is not a template, never does); an event a user raised for another client
  (`CreateEvent` allows any `clientCode`) reaches the client's automations only when the user's
  own client or signed-in site is that client, or the user is SYSTEM (since PLAT-556 `CreateEvent`
  itself refuses a client the acting client may not act for); `_AUTOMATION_WAKE` is
  taken only from the scheduler (no user on it) and only for a run of the same app, client and
  surface. The run routes show and stop only the caller's own runs (SYSTEM may name a client).
- **`core:sendNotification`** (built-in): one of the app's notifications (the catalog offers
  them as `choices`) to user ids and/or everyone in the business (optionally only holders of an
  authority), through the same path as `SendNotification`, sent as the run's client, so only
  that client's people are reached. A test run sends it only to the user who started the test
  (`testUser`, also passed to function actions in their `automation` argument).
- **A test run's data** (2026-11-19): the test route takes `data`: `"live"` (the app's real
  records, so a test can run on a real deal) or `"draft"` (the draft app's copy); without it, the
  surface the request came from. Before, every test ran on the draft copy, where a live deal is
  "not found". A live test's steps really act; its waits are still cut to a minute.
- **Any function in a step, for builders.** The catalog with `functions=all` adds, for a
  builder (the SYSTEM client or a holder of `Authorities.Function_UPDATE`), every function of
  the app the client can see, with its own parameters and `"offered": false`. Saving an
  automation checks its steps: a builder may run any function; anyone else only the built-ins
  and the functions that carry the `automation` block (else 400, naming the step). The engine
  itself runs whatever a saved step names, as the client's event runner.
- **An action's `error` event** fails the step: a 5xx `status` in it is retried like any
  failure, any other answer fails at once and its `onFail` applies.
- **An action cut off at the time limit** (`CORE.EXECUTION_TIME_LIMIT`, LZT-3154, 2026-12-28) is retried like
  any failure, though it answers 422: on prod 63 sends due in the same second ran past 300 s and their
  runs failed for good. The step limit still fails at once. A retry's wait counts from the failure, not
  from when the step began, so a step that ran for minutes is not tried again at once.
- **A run whose worker died in the middle of a step** (LZT-3154, 2026-12-28) goes on: each scheduler pass hands the
  live runs saved as RUNNING 15 minutes to 24 hours ago back to core-events as a wake-up with the version it saw
  (`resume`). The step under way counts as a try that did not work, so it is retried and, after the last try, fails.
  Before, the queue delivered the wake-up again but the run no longer waited, so it stayed RUNNING for good. A run
  that starts another automation is given an hour. Older ones and test runs are left as they are.
- **A run's subject without `entry.subjectPath`** (2026-12-01): the engine takes the trigger's
  `subjectPath` as the catalog lists it (the EventDefinition's `automation` block, or
  `dataObject._id` for a storage event), so an automation made by the AI assistant or saved
  before the page filled the path in still records its runs on the deal. The automation's own
  path wins when set; `oncePerSubject` counts by the subject found either way.

## Configurations: a new document kind (2026-12-01, Rust only, LZT-2828)

Java has nothing like it. `Configuration` (`crate::configuration`, `crate::editor::configuration`)
is a named setting of an app: `name`, `description`, `type` and `value`. An app holds several.

```json
{ "name": "phoneRules", "appCode": "leadzumptwo", "clientCode": "SYSTEM", "type": "privacyRules",
  "description": "Who sees customer phone numbers and how they are hidden",
  "value": { "rules": { "customerPhone": { "mask": "middle", "chars": 6,
                                            "unmaskAuth": "Authorities.ROLE_CustomerPhone",
                                            "unmaskFunction": "LeadZumpV2.lzPhoneUnmask" } } } }
```

- **The document** (core-editor): `/api/core/configurations` with everything the other kinds have
  (create, read, update, delete, list, versions, draft, fork, publish). Publish-all starts with it
  (before the storages that name its rules); the app delete, the purges, transport (before
  Storage, also in `tools/app-transport.sh`), core's index (`configurations`) and the builder's
  object tree (multi's index) include it.
- **Types** are a closed list (`TYPES`); an unknown or missing type is refused on save (400), and
  a configuration's type never changes. `privacyRules`: `value` holds only `rules`, each named by
  letters, digits, `_` or `-`, with a `mask` and optionally `chars`, `unmaskAuth`,
  `unmaskFunction`, checked as a privacy field's settings are. A rule defined in two
  configurations of the app is refused. `analyticsFeatures` (2026-12-30): `value` holds only
  `features`, a list of `{key, name, area, actions, pages}` that says which buttons (`page.function`,
  a trailing `*` for any ending) and pages make up one feature. AppBuilder's Analytics tab sends it
  with the `featureUsage` question; nothing else on the server reads it.
- **No authorities of its own.** The app's own copy (the app owner's, or an EXPLICIT app's
  explicit owner's) is guarded as the filler is: `Authorities.Application_CREATE` / `_UPDATE` /
  `_DELETE` and write access to the app for the caller's client (and the copy's). Another
  client's copy is a company's override of the value: it must stand on the app's copy (else 403),
  keeps the app's type, and is created, changed and deleted with `Authorities.Application_UPDATE`
  by the company itself or a client managing it, the company having access (read) to the app;
  write access to the app is not needed. Builder reads take `Authorities.Application_READ`;
  version reads map `CONFIGURATION` to `Application`. The platform's own reads need nothing.
- **Overrides** store only the difference: the value is merged onto the app's key by key (a rule
  the company leaves out of the value it sends is taken out for it), the type is the app's.
- **Privacy rules.** A storage's privacy field may name a `rule`. On save it must be one the
  storage's client sees in the app's `privacyRules` configurations, live or in a draft (else
  400). On every read of the storage definition (`StorageDefs::storage`,
  `storage_for_tenant`, so every data route and `CoreServices.Storage.*`) the rule is resolved
  for the same client and surface, the company's override winning; the field's own `mask`,
  `chars`, `unmaskAuth` and `unmaskFunction` win over the rule's. A rule that no longer exists,
  or rules that cannot be read, mask the field fully for everyone but event and automation runs
  and `realValueFunctions` (no `unmaskAuth`, no unmask function), and a warning is logged. The
  resolved rules are kept per app, client and surface in the `cmn` cache
  `ConfigurationRules_<app>`, evicted everywhere on every save, draft, publish and delete of a
  configuration of the app (and by the purges).
- **`CoreServices.Configuration.Get`** (`name`): `{value, found}` for the calling app's
  configuration of that name as the calling client resolves it (its override merged), on the
  request's surface. The app is the running definition's, else the url's; the client the url's.
  No authority is asked, and only the calling app's configurations are read. It works only
  inside a running definition: called straight from the execute route (by anyone, signed in or
  not) it is refused with 403 (`CORE.SERVER_FUNCTION_ONLY`).

## D: this unit

- **D1 number representation** (`D1-number-repr`). Mostly gone since 2026-10-17: kirun-rust's
  operators and `System.Math.*` keep kirun-java's number types (`Add(1.0, 2.0)` is `3.0`,
  `Floor(5)` is `5.0`, `int + int` wraps at 32 bits, `Round` gives a long). Left: a POST body
  number keeps its text in Java (Gson's `LazilyParsedNumber`, `1.50` echoes as `1.50`), here it
  is a parsed double (`1.5`); and kirun-java reads a decimal written in JSON text as a `float`
  (`0.1` is `0.10000000149011612` once widened), where kirun-rust holds a double, so arithmetic or
  `System.Math` on such decimals can differ in the trailing digits (`0.1 * 3`, `Sine(0.1)`).
  The parity runs of 2026-10-17 show no `D1` case.
- **D2 KIRun error wording** (`D2_kirun_error_text`). Both answer 500 with
  `Please try again. A server error - <id>`; the `debugMessage` is the runtime's message. Since
  2026-10-17 kirun-rust writes kirun-java's sentences (the schema path repeated,
  `value - value - ...`; `"abc" is not a Double`; enum lists as JSON; Java's NullPointerException
  texts). Left: the type list in `[Expected: ...]` (kirun-java prints a `HashSet` in hash order),
  the order of several plan messages, and `System.Math.Add` naming its parameter (D4). The other
  `D2` cases are not kirun's: Mongo ObjectId and filter-operator refusals, and definitions Java
  cannot read (D7).
- **D3 every core function is ported** (step 3). `CoreFunctions` registers all 72
  `CoreServices.*` functions of `CoreFunctionRepository`, in its order. The signatures of the 53
  added in step 3 are Java's own `repositoryFind` JSON, kept in
  `functions/java_signatures.json` and read back into kirun's model (a test checks each reads
  back to the JSON); a signature change in Java needs that file re-captured. Three parameters
  in it are Rust only: `CoreServices.Email.SendEmail`'s `attachments`, `cc` and `bcc` (see the
  connections crate's DIFFERENCES.md, items 25 and 36). Seven Rust-only
  `CoreServices.Platform.*` follow them (79 in all; see "Platform functions").
- **D4 KIRun built-ins follow kirun-js** (`D4_kirun_builtins`). The `System.*` functions and
  schemas are kirun-rust's: the set listed with `includeKIRunRepos=true` differs, signatures
  carry `parameterName` where kirun-java's have none (so a refused `System.Math.Add` value reads
  `...Add's parameter value [Expected: ...]` where Java writes `...Add [Expected: ...]`). Since
  2026-10-17 `System.Math.Add` with no values raises no event (Java answers `[]`, so does
  core-exec), as kirun-java.
- **D5 schemas with enums or defaults** (`D5_java_jackson_jsonprimitive`). Java's
  `schemas/repositoryFind` answers 500 (`JSON encoding error`) for any schema holding `enums`,
  `defaultValue`, `examples` or `constant`: Jackson cannot write Gson's `JsonPrimitive`
  (`Primitive is neither a number nor a string`, `For input string: "KNOWN"`,
  `Not a JSON Array: 1`). That includes KIRun's own `System.Schema` with
  `includeKIRunRepos=true`. core-exec answers the schema. Fixed, not kept.
- **D7 definitions Java cannot read** (`D7_definition_java_cannot_read`). A stored definition
  that Gson refuses (`"type": ["EXPRESSION"]` where an enum is expected) or that has no `steps`
  fails in Java (500, also on `repositoryFind`); kirun-rust reads it and runs it. Found on
  appbuilder `MyApp.greet` and several step-less cxapp / kyc / crmai functions.
- **D8 repository order.** Java's `ReactiveHybridRepository.find` subscribes to every
  repository at once and takes the first that emits: KIRun and core (synchronous) always win,
  the app's Mongo read and entity-processor race. core-exec asks KIRun, core, the app (then its
  dependencies), entity-processor, in that order. Only a name defined in two of them can tell.
  `repositoryFilter` keeps every name (no de-duplication, as Java) but in source order, where
  Java's order is the core `HashMap` then completion order; the parity script compares lists
  as multisets.
- **D9 `grantedAuthorities` order** (`D9-granted-authority-order`). `GetAuthentication` /
  `GetUser` write the user's `HashSet<SimpleGrantedAuthority>` in `HashSet` order (bucket by
  `role.hashCode()`), which is reproduced; within one bucket Java's order comes from a parallel
  stream and can differ. Same set.
- **D10 lookup failures inside a run.** KIRun's `Repository::find` cannot report an error, so a
  Mongo or entity-processor failure while the runtime looks up a step's function is logged and
  reads as `function is not found`. Java fails with the underlying error. Top-level lookups
  (the function executed, `repositoryFind`) do report the error.
- **D11 schema `type` arrays.** Java writes a multi-type as a `HashSet<SchemaType>`, whose order
  follows the enum's identity hash (different per JVM run); core-exec keeps the stored order.
  The parity script compares them as sets.
- **D12 error bodies.** `stackTrace` is always empty (Java sends the server stack). A POST body
  that is not a JSON object fails with 500 either way, with different `debugMessage` text.
- **D13 query values.** A query parameter without `=` is an empty string here (Spring gives
  null and the conversion then fails with a NullPointerException). A DOUBLE parameter of
  `NaN` / `Infinity` becomes `null` (JSON has no such numbers). Hexadecimal floating literals
  (`0x1p3`) are refused (Java's `Double.valueOf` accepts them).
- **D14 parsed definitions are cached** by the resolved document's content id, so a cached
  definition is not re-parsed on every call. Java parses it on every lookup; no visible
  difference.

### Storage (step 2: `AppDataService`, `CoreServices.Storage.*`, the data routes)

- **D15 no `WWW-Authenticate` on a 401** (`D15_no_basic_challenge`). The data and spreadsheet
  routes answer an anonymous caller with a bare 401, as `ISecurityConfiguration` does since
  nocode-saas `aca9929dd` (`HttpStatusServerEntryPoint`). The Java build running locally
  predates it and still sends `WWW-Authenticate: Basic realm="Realm"`; the parity script
  compares status and body only.
- **D16 unknown errors' text** (`D16_unknown_error_text`). Where both answer an unknown error
  (500, or a framework 400 such as a body Jackson cannot read or a boolean Spring cannot
  convert), `message` is the same and only `debugMessage` differs: schema validation of a
  written row (kirun-rust's wording, see D2), a database refusal (sqlx's text where Java's is
  R2DBC's: an unknown column, a duplicate key, a value out of range), Spring's own exception
  text, a trigger named without a namespace.
- **D17 another service's refusal** (`D17_feign_debug_message`). Same status and message;
  Java's `debugMessage` is Feign's exception text (method, URL and the whole downstream body),
  core-exec's is the message.
- **D18 storage events** are published to the `events` exchange (`integrations::MqEvents`,
  `connections::mq`), with the draft marker and `xdebug`, as `EventCreationService` does. Fixed
  with it: an `includeContextAuthentication` event carries the `ContextAuthentication` as
  Jackson writes it (it was Gson's form).
- **D19 a `BigDecimal` in a row** reaches KIRun (storage function outputs, trigger arguments)
  as an exact integer when it is one, otherwise as its double: `12.50` is `12.5` (Gson writes
  `BigDecimal.toString()`). The data routes write it as Java does.
- **D20 dates Gson cannot write.** A `LocalTime` value (MySQL `TIME`) goes to KIRun as its ISO
  text; Java's Gson has no adapter for it and fails on Java 21. A JSON / JSONL download writes
  `LocalDateTime` as epoch seconds (core's adapters), where Java's plain `new Gson()` fails the
  same way.
- **D21 XLSX.** Written: the same zip entries with the same contents; the deflated bytes and
  entry times differ by zip implementation. Read: shared strings, inline strings, booleans,
  date-formatted numbers as `yyyy-MM-dd` and other numbers in POI's "General" form are read as
  the streaming reader shows them; a cell with a custom number format reads as its plain
  number (POI's `DataFormatter` would apply the format). Since 2026-12-03 (LZT-2886) the XLS and
  XLSX writers escape `&`, `<` and `>` in cell text and drop the control characters XML does not
  allow; Java wrote them raw, so one such value made the sheet malformed and Excel kept only the
  rows before it.
- **D22 relation ids of a row just created on Mongo.** The engine hands a created row's
  relation ObjectIds over as Jackson writes them (`{timestamp, date}`), which no longer holds
  the hex id Java collects with `toString()`; for an eager create the ids the row was written
  with are used for the lookup instead. Same answer as Java's; see NEEDS (appdata).
- **D23 triggers run one after another.** Java subscribes to a storage's triggers of one kind
  concurrently (`Flux.flatMap`); core-exec runs them in their declared order. The same unless
  two triggers depend on each other's timing.
- **D24 key order inside a row** is not compared by the parity script (JSON objects compare
  as maps); Java's Mongo `create` answers a re-read document while the KIRun path's order
  follows the engine's, so the position of `_id` can differ.
- **D25 `migrationStatus` JSON** is the `TenantProgress` record as Jackson writes records
  (`database`, `state` unless null, `statementIndex`, `total`, `attempt`, then `done`,
  `untouched`, `resumable`); not compared live, as no local MySQL storage has a journal entry
  the Java build reports.
- **Not run by the live parity:** `ClearDraft` and `CopyToDraft` act on every storage of an
  app's draft surface, not only the scratch ones, so they are covered by the unit tests
  (`storage::service`, `functions::storage`) instead of being run against a shared app.

### Step 3: the other core functions, the connections wiring

- **D26 publishing can be off.** With `mq.enabled = false`, or no broker configured
  (`mq.uri`, or `mq.host` with the user and password), events and notifications are logged and
  dropped, and `CreateEvent` / `SendNotification` / storage writes answer as if the broker had
  them. Java always has a broker. The local runs and the parity runs use this, so nothing
  reaches the local `events` / `notifications` exchanges. core-events and core-scheduler
  (while `[core.scheduler] enabled`) refuse to start without a broker instead: a scheduler with
  publishing off counted every tick and one-off as raised and dropped them (PLAT-686).
- **D27 an empty answer inside a definition.** Where a Java function completes empty
  (`IsBeingManagedBy*` / `GetClient` with security answering nothing, `Chat` without a security
  context, a `GetClientUsersPage` page security does not answer), core-exec raises 404
  "Function with id <that function> not found". On a direct execute that is Java's answer; inside
  a definition Java's run ends empty and the 404 names the definition instead.
- **D28 security ids are `u64`.** An id argument beyond `u64` is a 400 "<name> is not an id";
  Java passes the `BigInteger` on and security refuses it.
- **D29 `GetClientUsersPage`'s condition** is sent to security as the caller wrote it (checked
  the way `AbstractConditionDeserializer` reads it), not re-written by Jackson; a bad condition
  nested in a complex one is an unknown 500 "Invalid condition" (Java's text is Jackson's
  wrapping of the same refusal). The `Query` body has Jackson's fields without `pageable`.
- **D30 another service's refusal** (`D30_feign_debug_message`). When security, files or
  message refuses a core function's call (the caller-security functions, `FileToBase64`, the
  message family), core-exec answers that service's status and message (`fromFeign`); Java's
  `debugMessage` is Feign's exception text (method, URL, the downstream body), core-exec's is
  the message, or, for a coded refusal from a Rust security unit (passed on with its code), that
  unit's own detail, which starts with Java's text (`Access Denied: needs Authorities.User_READ`).
- **D31 `TemplateToPdf`'s renderer.** openhtmltopdf is replaced by the pdf-render sidecar
  (`deploy/pdf-render`, WeasyPrint: CSS with `<style>` and `@page`, tables, borders, colours,
  fonts, running headers, images) when `[pdf] upstream` is set (`crate::pdf_render`). The sidecar
  reads images only from the files service (any host's `/api/files/{static,secured}/file/...`)
  and `data:` URLs, Google Fonts (`fonts.googleapis.com`, `fonts.gstatic.com`: any family a
  template links, kept in memory after the first fetch) and `https` hosts listed in its
  `ALLOWED_HOSTS`; Java fetched any URL, so other external images are left out. WeasyPrint is not openhtmltopdf: a few CSS details lay out differently, and CSS 3 layout
  (flex) it supports where openhtmltopdf did not. Without `[pdf] upstream`, or when the sidecar
  fails and `[pdf] fallback_on_error` is on (off by default since 2026-10-22: a sidecar failure fails
  the call), `crate::pdf` makes the PDF: the HTML's text and
  structure (headings, emphasis, lists, tables side by side, `pre`, breaks, alignment, page
  breaks) in Helvetica / Courier on A4, characters outside WinAnsi as `?`, no images. Everything
  around it (template, language, parts, file name, the files upload, the output) is Java's.
  Rust only: `FileToBase64` takes `remuxVideo` (false by default); with it, every MP4
  (`video/mp4`, or a `.mp4` / `.m4v` path, starting with `ftyp`) is posted to the same sidecar's
  `/media/remux?transcode=1`, which makes it playable on phones: a fragmented one (a `moov` with an
  `mvex`, or a top-level `moof`) rewritten as a plain one (ffmpeg `-c copy -movflags +faststart`),
  a picture that is not H.264 Main/High 8 bit 4:2:0 up to level 4.2 and 1920x1080, or sound that is
  not AAC stereo up to 48 kHz, re-encoded; a file that needs nothing comes back unchanged. The last
  eight answers are kept by the SHA-256 of the stored bytes, so a campaign converts its header video
  once. Anything else, no sidecar, or a sidecar failure (logged) returns the file as stored.
  WhatsApp sends use it: Meta fails a fragmented MP4 with 131053, and accepts many H.264 files the
  phone then cannot play ("something is wrong with the video file", LZT-2853).
  Rust only: `FileToBase64` takes `forUpload` (false by default); with it, `result` is a short random
  ticket and the file waits in the request's context until a `CoreServices.REST.*` call of the same
  request has the ticket as a value of its `payload`, which sends the file and uses the ticket up.
  KIRun copies a value at every step it passes, so one 99 MB WhatsApp document took more than 1 GB
  of a core-exec limited to 2 GB (LZT-3168).
- **D32 the definition marker's value.** Java's message, file, e-mail, AI, notification and event
  functions compare `DefinitionFunction.CONTEXT_KEY` with `"true"`; core-exec only knows whether
  a definition is running, so "present but not true" (which core never sets) is unreachable.
  Outside a definition they answer as Java does: 500 "Context does not contain key: KIRun
  Runtime" where Java uses `ContextView.get`, 403 "<function> can only be called from a server
  function" for the WhatsApp number and caller-security families, and `false` where Java uses
  `getOrDefault` (the schedule functions).
- **D33 approximate texts and orders.** Jackson decode errors, Gson's `getAsInt` /
  `getAsBoolean` edge cases and some null-pointer texts (`Tuples.of` without an app or client,
  `Path.getFileName()` of `/`) are worded close to Java's, not byte for byte. `SendWhatsapp`'s
  output keys are `result` then `sessionCode` (Java's `Map.of` order varies by JVM). Query
  strings encode a space as `+` (Feign writes `%20`).
- **D34 the scheduler's loop** is not in core-exec: core-exec writes and cancels one-offs and
  changes a client's schedule switch as Java does; claiming and raising is core-scheduler's,
  running is core-events' (step 4, below).
- **Not run by the live parity:** anything that would send (REST to a real target, e-mail,
  WhatsApp, calls, AI) or publish (events, notifications) on the Java side. Those are covered by
  the unit tests against in-process fakes.

### Data notifications and the retired message functions (2026-10-22, Rust only)

- **D42 `CoreServices.Notification.SendDataNotification`.** A push to the open browser tabs of
  one user (`User Id`) or of a client's users (`Client Id`, `Client Code`), optionally only
  those holding `filterAuthorization`, that is never stored (no `notification_inapp` row, no
  bell entry). Arguments: `appCode`, `clientCode`, `targetType`, `targetId`, `targetCode`,
  `filterAuthorization` (as `SendNotification`), `eventName`, `data` (any JSON) and
  `ttlSeconds` (1 to 3600, default 60); output `{sent}`. The caller and hierarchy checks are
  `SendNotification`'s (`connections::notification::prepare`), and only inside a server
  function. The event name is 1 to 64 letters, digits, `_ . -`, not `init` or `notification`;
  the data at most 64 KB as JSON (400s `CORE.DATA_NOTIFICATION_EVENT_INVALID`,
  `CORE.DATA_NOTIFICATION_EVENT_RESERVED`, `CORE.DATA_NOTIFICATION_TOO_LARGE`). The message goes
  on the notifications exchange with `kind: DATA`, `eventName`, `data` and `expiresAt`; the
  notification service delivers it (crates/notification/DIFFERENCES.md). Its signature is
  built in Rust (`data_notification_signature`), not captured from Java, and `repositoryFind` /
  `repositoryFilter` list it after the 72 functions Java has.
- **D43 `CoreServices.Message.*` fail at once.** The message service is retired. The seven
  functions (`SendWhatsapp`, `MakeCall`, `LinkWhatsappNumber`, `ListWhatsappNumbers`,
  `GetWhatsappPairingCode`, `RemoveWhatsappNumber`, `SetDefaultWhatsappNumber`) stay registered
  under Java's signatures, because stored definitions still name them (on the local stack,
  2026-10-22: eight leadzumptwo server functions), but each answers 410
  `CORE.MESSAGE_SERVICE_RETIRED` before its arguments are even validated, and calls nothing.
  The message client (`message_calls.rs`) and `[message] upstream` are removed;
  `CORE.WHATSAPP_*` and `CORE.MESSAGE_*_FORBIDDEN` are no longer raised.
- **D44 `CoreServices.REST.*` downloads in webhook and event runs.** With `downloadAsAFile`,
  a run holding `Authorities._Webhook` (the internal webhook route) or
  `Authorities._Event_Runner` (an event without its own authentication) stores the response
  through files' internal create route as a **secured** file of the run's client (or of a
  `fileClientCode` the run's client manages), where Java stored nothing for an anonymous
  caller. The file's `url` is files' answer: `api/files/secured/file/<CLIENT>/<fileLocation>/<name>`.
  Rules in crates/connections/DIFFERENCES.md (30).
- **D45 a connection's `consentAuth`** (2026-10-23, added; no Java equivalent). The Connection
  document has an optional `consentAuth` (an authority expression, as a storage's `createAuth`),
  read by core-exec and written by core-editor (E14). `POST /api/core/connections/oauth/evoke`
  checks it against the caller with KIRun's evaluator (`authorities::KirunAuthorityCheck`, the
  one storage gates use) before a state row or consent URL is made, and answers 403
  `CORE.CONNECTION_CONSENT_FORBIDDEN` when the caller does not satisfy it. `GET
  /api/core/connections/oauth/revoke` checks it too, before anything is revoked (403
  `CORE.CONNECTION_REVOKE_FORBIDDEN`). Absent or blank: as before. The callback is not gated.
  Rules in crates/connections/DIFFERENCES.md (32).
- **D46 `CoreServices.Event.GetScheduleState`** (2026-10-23, Rust only). `eventName`,
  `appCode` and `clientCode` in; `exists`, `enabled`, `cron`, `clientCode`, `ownCopy` out: the
  schedule the caller's client runs on, from its effective definition (its own copy merged over
  the base, else the base) on the live surface, also when called on the draft surface. Access
  as `SetScheduleEnabled`: only inside a server function (else `exists` false), the app it runs
  in and the caller's own client; another `appCode` or `clientCode` is 403
  `CORE.SCHEDULE_STATE_FORBIDDEN`. `exists` is false for an event the app does not have or one
  without a schedule.
- **D47 `TemplateToPdf`'s `fileData.sha256`** (2026-11-01, Rust only). The output's `fileData`
  (the files service's details) also carries `sha256`: the SHA-256 of the PDF bytes core uploaded,
  64 lower-case hex digits, whichever renderer drew them (pdf-render or the text fallback). A
  signed form records the fingerprint of the unsigned one it was made from (CXZ-1318).
- **D48 `GetAuthentication`'s `clientIp` and `userAgent`** (2026-11-01, Rust only). The `auth`
  object has two more strings, signed in or not: `clientIp`, the address our own proxies wrote
  (`X-Real-IP`, which the load balancer's nginx sets from `$remote_addr` after its Cloudflare
  real-ip rule; else the last `X-Forwarded-For` hop, the one the gateway appended; never the
  first, which the browser can write; only a value that parses as an IP address), and
  `userAgent`, the `User-Agent` header trimmed to 300 characters. Both are empty for event and
  webhook runs. The `Security.Context.ContextAuthentication` schema lists them.
- **D49 contact codes for a caller who is not signed in** (2026-11-01, Rust only).
  `SendContactCode` and `VerifyContactCode` take `subjectKey`. A server function that has already
  checked something the caller holds (a sign link it found by its token, still live) passes its
  key; the codes then belong to that subject of the URL's client, not to a user, and only the same
  key checks them. Without a user and without a key the answer stays `SIGN_IN`; both still run
  only inside a server function. Limits for a subject: one code per target every 30 s, five an
  hour per subject, five an hour to one target over all subjects, five wrong tries, once, the app's
  OTP expiry. security-internal keeps a subject's rows in `security_otp` with no `USER_ID` and
  `PURPOSE` `CONTACT_SUBJECT:<sha256 of client code and key>`. The send also records the caller's
  address (D48) in `IP_ADDRESS`.
- **D50 `CoreServices.Connection.VerifySignature`** (2026-11-06, Rust only, LZT-2267). An HMAC
  webhook signature checked against a secret stored in a connection (`connectionName` plus
  `secretPath`, a dotted path into `connectionDetails`, e.g. `tokenDetails.queryParams.client_secret`),
  so the secret never enters KIRun scope. Answers only `isValid`, `configured` and `reason`
  (`VALID`, `INVALID_SIGNATURE`, `BAD_SIGNATURE_FORMAT`, `NO_CONNECTION`, `NO_SECRET`,
  `WEAK_SECRET`); nothing of the secret, not its length. Only inside a server function, only for
  the running definition's own app, the connection read as a REST step reads it (own client or
  app level, `onlyThruKIRun` honoured). No signing counterpart on purpose.
- **D51 Word templates** (2026-11-09, Rust only, CXZump Word uploads). A template of
  `templateType` `docx` is a builder's own Word file with Jinja tags, kept in the template's
  `resources.docx.path` (a secured files URL). `TemplateToPdf` and the template PDF preview post the
  file and the data to pdf-render's `/docx/render` (docxtpl in a sandbox, then LibreOffice), not the
  HTML body; there is no text fallback for them. The file must be in the secured files of the
  template's own client (`CORE.TEMPLATE_DOCX_FILE_INVALID`, 400); a preview, whose template the caller
  posts, uses the signed-in caller's own client instead of the posted `clientCode`.
- **D52 `CoreServices.REST.CallRequest` with no payload on a GET, HEAD, DELETE or OPTIONS**
  (2026-11-11, fixed on purpose, LZT-2319). An unset `payload` reaches the call as a JSON null,
  and Java sent it as a `{}` JSON body; Exotel refused such GETs with 403. Now an absent or empty
  payload (null, `{}`, `[]`, blank) on those methods sends no body and no `Content-Type` of ours,
  as `GetRequest` and `DeleteRequest` already did. A non-empty payload still goes out. Rules in
  crates/connections/DIFFERENCES.md (39).
- **D53 `CoreServices.Security.GetUserManager`** (2026-11-12, Rust only, LZT-2411). A user's
  reporting manager (`security_user.REPORTING_TO`), for server functions that must reach a
  person's manager without a signed-in user (an event runner, a webhook, an anonymous intake).
  `userId`, `clientCode` (optional) and `skipInactive` (true by default). The client is chosen as
  `GetUsersForDistribution` chooses it: the caller's own, or a related one named in `clientCode`
  (an unrelated one answers "no manager" rather than 403: a refusal raised inside a scheduled run
  cannot be caught by the calling definition and would fail the run). The user and every manager on the way must belong to that
  client, otherwise the answer is "no manager", never another tenant's user. With `skipInactive`
  a manager who is not ACTIVE is passed over for their own manager, at most 10 steps, never in a
  loop. Answers `found`, `managerId` (0 when none) and `manager` (`GetUsersByIds`' user fields,
  `{}` when none). A null, blank or 0 `userId` is "no manager". Only inside a server function.
- **D54 `CoreServices.Security.GetUsersWithAuthority`** (2026-11-14, Rust only, CXZ-1852). The
  ACTIVE users of a client whose authorities in the URL app meet `authority` (for example
  `Authorities.CXZUMP.ROLE_Payment_APPROVE`; held through any profile or role), for server
  functions that must tell the people who can act on something, also in a run without a
  signed-in user (a scheduled outbox drain). `authority` (required: blank is 400, since security
  reads a blank filter as everyone) and `clientCode` (optional). The client is chosen as
  `GetUsersForDistribution` chooses it; an unrelated one answers no users rather than 403, as
  `GetUserManager` does. Security-internal `POST /users/internal/notification` with
  `filterAuthorization` names the holders, `POST /users/internal/batch` reads them; only ACTIVE
  users of that client are kept. Answers `users`, `[{id, emailId, firstName, lastName}]` by id
  (fields without a value, and an `emailId` of `NONE`, left out). Only inside a server function.
- **D55 `CoreServices.Messaging.SendSms`** (2026-11-14, Rust only, PLAN-SMS-CONNECTION). One text
  message through a company's own SMS provider (a REST connection whose details carry an `sms`
  block, the one `SendContactCode` uses, with secrets in `credentials`), from one of its core
  templates of `templateType` `sms` (FreeMarker body in `templateParts.<lang>.body`, settings in
  `design.sms`: `status`, `dltTemplateId`, `senderId`, `language`, `registeredText`). Never free
  text. `appCode`, `clientCode` (the URL's when blank), `connectionName`, `phone` (with its country
  code), `templateName`, `vars`. Sends only an `ACTIVE` template; to +91 only with a DLT template
  id and while the body's DLT text (`${...}` as `{#var#}`, a link or url field as `{#url#}`) equals
  `registeredText` when one is kept. At most 300 an hour per company and 10 an hour to one number,
  per core instance. Refusals are answers (`INVALID`, `NO_SMS`, `NOT_ACTIVE`, `LIMIT`,
  `SEND_FAILED`, the last also for a 2xx reply matching `sms.errorWhen`). Answers `sent`, `reason`,
  `message`, `target`, `text`, `characters`, `parts`. Only inside a server function. A sent
  message is recorded against the company's `messages.sms` billing meter, one unit per part
  (`figures {parts, characters}`); a failed record is logged and the answer stays `sent`
  (PLAT-1646, 2026-12-02).
- **PLAT-1646 billing producers** (2026-12-02, Rust only). core-editor's 15-minute metering loop
  also sends `core.storage.count`: for each STORAGE_COUNT meter security lists, the billed
  client's live rows of `sourceConfig.storageName` (narrowed by `sourceConfig.filter`, a storage
  condition, when set), with the meter's `meterId`. The rows and the counts run apart; a failure
  to list one action's instructions still fails the run after the other ran.
  `CoreServices.Billing.RecordUsage`, `ReverseUsage` and `Allowed` take an optional `clientCode`
  (the company a webhook, an outbox drain or an outside user's action is for), accepted only when
  the signed-in or URL client is it or manages it (`doesClientManageClientCode`); otherwise
  `Allowed` and `ReverseUsage` fail with 403 `CORE.BILLING_CLIENT_FORBIDDEN`. `RecordUsage` never
  fails the run any more: a refused client or a security error answers `recorded` false and is
  logged (a use is recorded after the fact; a failed outbox send would be retried and the message
  sent twice).
- **D56 `CoreServices.Security.GetUsersOrg` and `GetClientOrg`** (2026-11-14, Rust only, HRMS
  phase 3). `GetUsersOrg(ids)` (at most 1000) answers `users`, `{<userId>: {reportingTo,
  designationId, designationName, departmentId, departmentName}}` for users of the signed-in
  caller's OWN client (managed clients and unknown ids are left out); `GetClientOrg()` answers that
  client's `departments [{id, name, parentDepartmentId}]` and `designations [{id, name,
  departmentId, parentDesignationId}]`. Readable by any signed-in user of the client (the callers
  gate them with their own roles); refused for an anonymous run. Security-internal `GET
  /users/internal/org` and `/users/internal/clientOrg`; the client is never an argument.
- **D57 `CoreServices.Security.SetUserActive`** (2026-11-14, Rust only, HRMS phase 3). `userId`,
  `active`: a login of the caller's own client made ACTIVE or INACTIVE through security's
  `makeUserActive` / `makeUserInActive` with the caller's own token (so `User_UPDATE`, the sub org
  rules, the audit and the managed-change notice stay security's). Refused for the caller themselves
  ("You cannot change your own login."), for a user of any other client (a managed one too) or an
  unknown user (`CORE.USER_OTHER_CLIENT`, "Access Denied" without `User_UPDATE`), and without a
  signed-in caller's request (anonymous, webhook, event). Answers `done`, `statusCode`.
- **D58 `CoreServices.Security.AssignProfile` / `RemoveProfile` by name** (2026-11-14, HRMS phase
  3). Besides `profileId`, `profileName` with `appCode` (the running function's app when blank):
  resolved by security-internal `GET /users/internal/profileCheck` among the app's profiles the
  caller's client sees (root name or the hierarchy's override name; the root id is assigned), and
  then only for a user of the caller's OWN client, and a profile that lets its holders change the
  app is refused (`CORE.PROFILE_BUILDER_REFUSED`): AppCustomizer, or any of `Page`, `Function`,
  `Storage`, `Schema`, `Theme`, `Role`, `Connection`, `Application` CREATE, UPDATE or DELETE or
  their Manager roles, read in the client's hierarchy. By `profileId` nothing changed: leadzumptwo's
  teammateCreate gives LeadZump Admin (Application_Manager), as CXZump may give CXZump Admin. Answers
  Java's `result` plus `assigned` / `removed`.
- **D59 `CoreServices.File.CreateSecuredKey` and `SaveSecuredFile`** (2026-11-14, Rust only, HRMS
  phase 3). A secured file of the signed-in caller's own client (`<clientCode>/...` from the
  context only), under the folder of the app that owns the running function (`hrms/` for HRMS), so
  the function decides who may open it and the files service's own path rules are not consulted.
  `CreateSecuredKey(path, minutes = 10 (1 to 1440), accessLimit = 0 (no limit))` answers `key` and
  `url` (`/api/files/secured/downloadFileByKey/<key>`), through files-manage's new internal `GET
  /internal/secured/createTimedKey` (a route of its own so an older files unit answers 404, never
  the year-long default of `createKey`). `SaveSecuredFile(path, fileName, base64, override = false)`
  writes at most 50 MB through the internal upload and answers `file`. `path` may be relative to the
  client, start with its code, or be the file's `/api/files/secured/file/...` URL; another client,
  another app's folder, `.`, `..` or empty segments are refused (`CORE.FILE_PATH_OUTSIDE_APP`). Only
  inside a server function, for a signed-in user.
- **D62 `CoreServices.File.MoveFolder`** (2026-12-31, Rust only). `MoveFolder(from, fromPath, to, toPath,
  remove = false)`: every file of a folder of the signed-in caller's own client goes from the public
  files to the secured ones or back (`static`, `secured`), keeping its place below the folder, copied
  inside the object store through files-manage's new internal `POST /internal/folder/move`. Both
  paths must be below the owning app's folder; a secured one may be below `_withInClient/<app>/`.
  Without `remove` the files are at both addresses, so what points at them can be changed first; the
  same call with `remove` then takes the old ones away and copies only what is missing, so a call cut
  short is finished by calling again. At most 2000 files. Answers `files`, `copied`, `removed`. Only
  inside a server function, for a signed-in user.
- **D60 `CoreServices.File.TemplateToDocx`** (2026-11-19, Rust only, CXZ-1959). `TemplateToPdf`'s
  arguments without `seal`; the file is written as an editable Word document (give `fileName` a
  `.docx` ending) and `fileData` is answered as `TemplateToPdf`'s is (with `sha256`). The template is
  found and rendered exactly as for a PDF (`TemplateToPdf::source`). A Word template (`templateType`
  `docx`, D51) is its .docx filled with the data, returned as it is (pdf-render `/docx/fill`); any
  other template's rendered HTML is turned into Word by pdf-render `/docx/from-html`
  (`deploy/pdf-render/docx_html.py`: CSS inlined, flex and columns as tables, `@page` as the page,
  the running header and footer as Word headers and footers, "Page x of y" as fields). Close to the
  PDF, not identical: no text fallback, so a sidecar that is down or cannot convert is an error.
- **D61 Remote repositories need a live entity-processor** (2026-12-02, Rust only, PLAT-502). An
  app listed in `core_remote_repositories` gets entity-processor's functions and schemas only while
  that upstream has somewhere to send to: a fixed address, or a `lighthouse:` name with an UP
  instance. entity-processor retired on 2026-10-18 but the default upstream is still
  `lighthouse:ENTITY-PROCESSOR`, so every lookup that reached the remote source (a function or
  schema not found locally, and every `repositoryFilter`) answered 500 "no UP instance of
  ENTITY-PROCESSOR in lighthouse". Now those rows are ignored: a missing name is not found (404)
  and the lists hold the local definitions only. Java called the service and failed the same way
  when it was down.

### Step 4: core-scheduler and core-events (the Java `worker` retired)

- **D35 publish mode only.** core-scheduler is `EventScheduler` without a `ScheduledEventRunner`
  (Java's "no runner" mode): every claimed tick and one-off is published to the events queue and
  run by core-events. The in-process mode (run slots, `runConcurrency`, `busy`) does not exist;
  `EventSchedulerInProcessTest` is not ported and `PassReport.busy` is always 0. Claims, the
  catch-up rule, leases, SKIPPED rows, the shuffled order, the client status checks and the
  `schedule_run` / `scheduled_event` rows are Java's (same store, same unique indexes, so a
  Java and a Rust scheduler on one database never run a tick twice).
- **One-offs swept every 5 s (LZT-3047, 22 Dec 2026).** Java swept one-offs only inside the full
  pass, every `tickMs` (30 s). A WhatsApp reply automation waits on a one-off, so a reply could wait
  up to 30 s more. Now `[core.scheduler.oneoff] tick_ms` (default 5000) sweeps the due one-offs alone
  between full passes; the recurring schedules still run every `tick_ms`. A sweep claims one-offs
  exactly as the pass does (same claim, lease and backoff). `tick_ms = 0`, or one not shorter than the
  pass, is the old behaviour.
- **D36 the consumer.** core-events is `EventsQueListener` over lapin: one consumer per queue,
  acked when the run ends, rejected without requeue when the message cannot be read, nacked
  with requeue when the run fails before its action could run (Spring's defaults). Java's
  prefetch is unbounded; `[events] prefetch` (16) bounds the runs in flight per channel.
- **D37 task errors.** A task's error and detail are the Rust error's text plus the KIRun step
  traces (see "Event runs"); Java's detail is the JVM stack. A task type the listener has no
  executor for is "Invalid task type : <type>" as in Java; an EventAction whose task type is
  not one of Java's enum values fails Java's read instead.
- **D38 the anonymous event-runner context** carries Java's fields; its `createdAt` /
  `updatedAt` are the consumer's clock, written as Jackson writes `LocalDateTime`, and
  `accessTokenExpiryAt` is `LocalDateTime.MAX`'s text.
- **D39 cron** (`crate::cron`): Spring 6.2.1's `CronExpression` and `CronGrid`, checked against
  Spring itself (`tools/cron_fixtures.jsh` regenerates `src/cron_fixtures.json`: 351 crons, 676
  zone ids, 3,456 `next` chains, 480 tick cases). Where Spring throws inside `next` (a date past
  year 999,999,999) the functions answer no tick, and a tick beyond chrono's range (year
  ~262,000) is none, where Spring answers it. Error texts of a refused cron are close to
  Spring's, not identical. Spring's DST behaviour is kept: in New York `0 30 2 * * *` skips the
  spring-forward day and `0 30 1 * * *` fires twice on the fall-back day.
- **D40 time-zone data:** chrono-tz 0.10.4 carries tzdata 2025b (the JDK 25 the fixture came
  from); the local JDK 21.0.7 has 2025a and the production image may be older, so a zone whose
  rules changed since can tick at another instant than the Java scheduler. chrono-tz stops at
  2099; later years reuse the rules of a year just before 2100 (checked against the JDK to 2250).
- **J1 Java's run slots** (`J1_java_run_slots_full`, `tools/parity_core_scheduler.py
  --real-load`). Java's scheduler runs what it claims in-process with `runConcurrency` slots
  (4) and claims a tick only with a slot free; on a busy stack it reaches a tick late (caught up
  only as the latest missed one) or not at all. core-scheduler only publishes, so it claims every
  due tick. A tick only Rust claimed is expected; a tick only Java claimed is a difference.
- **J2 a never-run schedule can starve in Java (a Java bug, the same rule in Rust).** In
  `EventScheduler.runClient` a tick older than the fresh window (three passes, at least 60 s)
  is due only when a run was recorded before it: `lastRun(...).map(last -> last.getTickAt()
  .isBefore(tick)).defaultIfEmpty(FALSE)`, so a schedule with no recorded run starts only if a
  pass reaches its tick while it is fresh. Java claims a tick only with a run slot free; with its
  slots saturated it can miss the fresh window of a never-run schedule every time, and then never
  runs it. Seen on the local stack on 2026-10-15 (`--real-load`): 12 leadzumptwo client
  overrides `{enabled: true}` of the per-client spread schedules had never run on Java (clients
  active per security): FHSO, KAILA231, MODLI6, NAGES, PARAS, SHIVA133, TEMPA, TEST27, TEST34,
  TESTM (LZ_CAMPAIGN_METRICS) and KAILA241, NAGEN15 (LZ_CAMPAIGN_DISCOVERY). core-scheduler keeps
  Java's rule exactly (a new schedule never fires for a tick it never had); it has no run slots,
  so it reaches each fresh tick unless a whole pass takes longer than the fresh window, and these
  schedules ran on Rust in the same window. No change to which ticks run.
- **D41 a one-off's data numbers.** `ScheduleEvent` stores `data` through kirun-java's
  `JsonUtil.toMap`, which keeps a number's own Java type unless Gson parsed it lazily: a whole
  number from a stored definition's literal can arrive as a `Long` and is stored as Int64, where
  the Rust port stores an Int32 whenever the value fits (what a parsed number gives in Java).
  The raised event carries the same JSON number either way.
- **Local configuration:** `config/core-scheduler.toml` keeps the scheduler OFF and both units
  on a scratch exchange (`rs_scratch_events`) and scratch queues, because the local Java core
  runs its own scheduler and consumer on the same Mongo and broker.

### Platform functions (`CoreServices.Platform.*`, Rust only; step 4)

Java has no such family: the Java `worker` ran these jobs on Quartz and called the services
through Feign. Here they are core functions that the `platform` app's EventActions (client
SYSTEM) call on the schedules of its EventDefinitions (`tools/platform_seed/definitions.json`).
`functions/platform.rs`, the calls in `platform_calls.rs`; Java has nothing to compare, so the
parity tools do not cover them and the unit tests run every job against fake services.

- **P1 what each calls.** Every call is a `POST` with the worker's `@RequestParam`s and no
  authentication, read as Feign read it (empty is `null`, a refusal is the service's status and
  message), the answer passed on as the `output` event's `result`:

  | Function (defaults) | Calls |
  |---|---|
  | `RenewCertificates(daysBeforeExpiry=30)` | security `/api/security/ssl/internal/renew-certificates?daysBeforeExpiry` |
  | `CleanupTokens(unusedDays=90)` | security `/api/security/internal/tokens/cleanup?unusedDays` |
  | `Meter(service)`: security, core, entity-processor, files | `/api/security/internal/billing/meter/security`, `/api/core/internal/billing/meter`, `/api/entity/processor/internal/billing/meter`, `/api/files/internal/billing/meter` |
  | `ReconcileBilling(services=[security, core, files])` | `.../internal/billing/reconcile` of each named service (security, core, entity-processor, files), in the order given, each once, no `date`. The worker reconciled all four; entity-processor retired with the switch (2026-10-18), so the default and the seeded BILLING_RECONCILE leave it out |
  | `CleanupExpiredFiles(limit=500)` | files `/api/files/internal/{secured,static}/cleanupExpired?limit`, then `/{secured,static}/applyRetention?limit`, raising core `/api/core/events/internal/raise` (`FILES_EXPIRED`, `{resourceType, paths}`, 500 paths an event) per returned group, then entity-processor `/api/entity/processor/whatsapp/internal/media/stampExpired?retentionDays=30&limit=1000` |
  | `CleanupTransports(service, retentionDays=90, limit=200)`: ui or core | `/api/ui/transports/internal/cleanupOlderThan`, `/api/core/transports/internal/cleanupOlderThan` |
  | `CleanupEventRuns(retentionDays=90, successRetentionDays=7, staleAfterHours=6, limit=50000)` | core `/api/core/eventRuns/internal/cleanupOlderThan` |

  The defaults are the worker's code defaults; the seeded job data (SSL `daysBeforeExpiry=4`, where
  the worker had 3, so that a renewal is tried before Grafana alerts at 3 days left; the rest equal to
  the defaults) is passed by the platform app's job functions (P5). `service` has
  no default (the worker refused to guess) and is trimmed and lower-cased.
- **P2 the guard.** Each runs only when `context::event_action()` is set (only core-events sets
  it, around one EventAction's tasks), that action is app `platform` and client `SYSTEM`
  (compared exactly), the caller is the event runner (`Authorities._Event_Runner`: the event was
  raised without a caller, by the scheduler; `CoreServices.Event.CreateEvent` lets a server
  function raise an app's event for a client it may act for (any, when SYSTEM owns the function),
  carrying the raiser's authentication), and no
  definition owned by another app is running (`context::owner_app_code()` is none or
  `platform`). Otherwise 403 "CoreServices.Platform.<name> runs only as a task of the platform
  app's events", before the arguments are read and with no call made: the execute route (signed
  in or anonymous), a page's or request's server function (the platform app's own included),
  another app's or client's EventAction, the platform action of an event a caller raised, another
  app's function run inside a platform action. A task spawned off the action does not carry it.
- **P3 not listed.** `functions/repositoryFind` and `repositoryFilter` leave the family out for
  every app but `platform` (Java lists none). Execution still resolves them, so a call from
  another app is the guard's 403, not a 404.
- **P4 failures.** A one-call function fails with the service's status and message, so the event
  run reads FAILED with the reason; the worker caught SSL, token and metering errors and wrote
  "Error: ..." into `LAST_FIRE_RESULT` as a completed fire. `ReconcileBilling` and
  `CleanupExpiredFiles` make every call whatever the others did (the worker's independence) and
  then fail with 502 naming each failed call and what every call answered. A refused or failed
  `FILES_EXPIRED` raise and a failed WhatsApp stamping stay best effort as in the worker:
  counted (`eventsFailed`) and listed in `errors`, never a failure.
- **P5 where the job parameters live.** A CALL_CORE_FUNCTION task passes only the event's data
  (under `functionParameterName`), and a scheduled tick's data is just its `_schedule` marker, so
  the job data cannot ride on the task. Each job's EventAction calls a stored function of the
  platform app, `Platform.Jobs.<JOB>` (`executeAuth: Authorities._Event_Runner`, so only the
  event runner may run it), whose one step calls the platform function with the worker's job data
  as literal arguments. Changing a job's parameters is editing that function, as it was editing
  the task row's `JOB_DATA`; its schedule is the EventDefinition's.
- **P6 schedules.** The Quartz crons are written as the five fields `CronGrid` takes (it
  prepends second 0; every worker cron fired at second 0): `0 0/15 * * * ?` is `*/15 * * * *`,
  `0 0 2 * * ?` is `0 2 * * *`, and so on, UTC, `perClient: false` (one run, for SYSTEM). The
  scheduler's catch-up rule replaces Quartz's misfire handling.
- **P7 not carried over from the worker.** `worker_tasks`' `LAST_FIRE_TIME` / `LAST_FIRE_RESULT`
  (the event run log has the outcome), the 2000-character result truncation, the per-call
  five-minute `runWithTimeout` (here the HTTP client's 300 s per call, the same bound), and the
  per-client schedule control (`worker_client_schedule_controls`): the EventDefinition's
  `schedule.enabled` switches a job off.

### Event runs (step 4: `EventRunService`, the run log routes, `CoreInternalEventController`)

Tagged `ER` so they do not collide with the step's other `D` entries.

- **ER1 step traces are collected beside the run.** kirun-java 4.9.2 adds a `KIRuntimeStepTrace`
  to the step's exception; kirun-rust's errors are text, so `step_trace::traced` collects them
  instead: inside it `DefinitionFunction` runs its runtime on a function repository whose
  functions record a trace when they fail (`step_trace::instrument`, `in_definition`). Same
  content (function, step, step function, bounded and masked arguments in Gson's text, or
  "before its arguments were evaluated"), innermost first, at most 20. The `DebugCollector`
  is not used: it keeps only 10 executions, needs `debug_mode` (every step's arguments and
  results copied) and is process-wide.
- **ER2 the arguments are read when the step fails**, from what its function holds: for a
  function validated against its signature, the validated arguments, kept to the statement's
  parameters that have references and a non-null value, in Java's `HashMap` order. A value the
  validation filled in or converted shows that way; Java shows the evaluated arguments.
- **ER3 a failure before the arguments are worked out.** kirun-rust's error names the
  expression, not the step: the trace goes on the first step of the definition with an
  `EXPRESSION` argument the error quotes (white space and brackets ignored). Two steps with the
  same expression: the first is named. A nested `{{ }}` part or an `executeIftrue` that cannot be
  evaluated names no step (Java traces only the arguments case too).
- **ER4 what is kept.** A step or definition that succeeds drops the traces of failures inside
  it (they were handled), as an exception that is caught takes its traces with it. Steps the
  runtime runs together that both fail are both listed (Java keeps the error that won). Work a
  function spawns onto another tokio task is not traced.
- **ER5 the detail has no stack.** `detail_of` is the steps (three with arguments, then where
  each is), a blank line, then the error and up to four causes, one per line, each its own text
  (`Caused by: ` before a cause; a `CoreError` with its status, `500 Internal Server Error:
  ...`). Java prints each exception's class and frames, folding Reactor's. An error with no
  message is written as its debug form (Java: the class and the first frame of our code).
  `error_of` uses a `CoreError`'s message without the status, as `GenericException.getMessage`.
- **ER6 lengths** are UTF-16 units as in Java (4000 for errors, 12000 for details, 2000 / 200 for
  arguments); a cut never splits a surrogate pair (Java can leave half of one). Numbers in the
  arguments are written as kirun-rust holds them (D1).
- **ER7 a refused read.** `@PreAuthorize("hasAuthority('Authorities.EventAction_READ')")`: a
  signed-in caller without it gets 403 `text/plain` `Access Denied`
  (`HttpStatusServerAccessDeniedHandler`), an anonymous one a bare 401 (Spring Security 6.4.2's
  `ExceptionTranslationWebFilter`, read from its source, not compared live). The service checks
  again and answers a `CoreError` 403 `Access Denied` when called directly.
- **ER8 parameter errors.** A parameter that does not convert is 400 with `debugMessage`
  `400 BAD_REQUEST "Type mismatch."` (Spring 6.2.1's `ResponseStatusException.getMessage`; D16
  applies). `from` / `to` beyond chrono's range (about 262,000 years) are a 500 with Java's
  `Invalid value for EpochDay` text, where Java accepts up to a billion years and then fails in
  MySQL. A `cleanupOlderThan` retention that reaches past that range deletes nothing (Java
  computes the date and asks MySQL).
- **ER9 the sweep's answer** is written `runsRemoved`, `successesRemoved`, `staleClosed`; Java's
  `Map.of` order differs from one JVM run to the next.
- **ER10 a raised event's `data`** goes on the wire in Java `HashMap` order
  (`EventMessage::to_json`), where Java keeps the order Jackson read the body in. The request's
  content type is not checked (Java answers 415 to a body that is not JSON by its header). A
  number in a text field reads as its shortest form (Jackson keeps the body's text, `1.50`).
- **ER11 display text.** Zones are chrono-tz's database (the JVM has its own copy); `ZoneId.of`
  is followed for region ids, offsets and `UTC` / `GMT` / `UT` with an offset. A schedule
  marker's `tickAt` / `runAt` is read as RFC 3339 with an upper-case `T` (`Instant.parse`; a
  lower-case `z` is accepted here).
- **ER12 small things.** The table is named without its schema (`core_event_runs` in the pool's
  database; jOOQ writes `core.core_event_runs`). An event without a name is not a hand-off (Java's
  `Set.of(...).contains(null)` throws). A null in security's `filterManagedClientCodes` answer is
  dropped (Java would fail on it). The switch is `[core.event_runs] enabled` (Java
  `core.eventRuns.enabled`).
- **ER13 a page window MySQL refuses** (`ER13_mysql_error_text`). `from` / `to` are epoch
  seconds; one past year 9999 (milliseconds sent by mistake) is refused by MySQL ("Incorrect
  DATETIME value"), an unknown error on both. Java's `debugMessage` is jOOQ's (the SQL, then the
  driver's message), core-exec's is the driver's message alone.

### Step 5: core-editor (the editing surface, port 8111)

core-editor serves every core controller that is not core-exec's, core-scheduler's or
core-events': the CRUD, drafts, fork and publish of functions, schemas, storages, connections,
templates, notifications, event definitions, event actions, workflows, workflow actions and
fillers; versions, publish-all, transport, `DELETE /api/core`; the event definitions' schedule
routes, the template previews, `notifications/internal/{name}`, the index, the caches and
billing. It also serves the run log and the event raise (step 4's routes, still on core-exec too),
so every internal route the platform jobs call is on one unit. The write path is the
`overridable` crate's (its `DIFFERENCES.md` holds too); `tools/parity_core_editor.py` checks it,
the evictions each write publishes included. Tags are the parity script's case names.

- **E1 the library's security fixes stay.** `create` never takes an id from the body (Java's
  `repo.save` upserted by it, so a caller allowed to create in its own client could overwrite
  any document); the cached list checks access before it is served; version reads are checked
  (`POST /versions/{id}/query` was unchecked); `clientOnly` on a list works (any value answered an
  empty page); `DELETE /api/core` evicts every name's caches, live and draft.
- **E2 filler, notification and workflow history** (`... version by id`). Java's
  `VersionService.mapAuthName` has no name for `FILLER`, `NOTIFICATION` and `WORKFLOW`, so its
  `GET /versions/{id}` refuses their rows to everyone (an empty 200) while the query showed them
  to anyone. With every version read checked, the editor maps them to `Application` (the
  filler's access-check name), `Notification` and `Workflow` (`EDITOR_AUTH_NAMES`).
- **E3 nested classes on a draft save.** A create or an update reads `StorageRelation`,
  `StorageIndex`, the column definitions, `EventActionTask`, `EventSchedule`,
  `NotificationTemplate`, `TriggerWorkflowStep` and the enums as Jackson does (unknown keys
  dropped, field defaults filled, an unknown constant a 400). A draft save stores its body as
  sent (the library's draft path has no hook); the classes are read when the draft is published.
- **E4 explicit nulls in a body.** `isAppLevel` / `onlyThruKIRun` of a connection and a
  notification's `notificationType` sent as `null` are stored as `false` / `INFO`, the values
  Java reads such a document back as (Java stores nothing and answers the create without them).
- **E5 a workflow trigger's `stepType`** is stored with the trigger. Java writes it only in
  JSON (a getter), into the version snapshots too; the answers are the same.
- **E6 a storage delta whose `textIndexFields` the base has and the body drops** is stored as
  null; Java fails with a `ClassCastException` (500).
- **E7 a derived storage with no copy anywhere up its base chain** is created with a new table
  name; Java's create comes back empty (a 200 with no body).
- **E8 definition trigger arguments** (`BEFORE_UPDATE_STORAGE` ... `AFTER_DELETE_STORAGE`) are
  the storage document as JSON with its nulls left out; Java hands the functions Gson's tree of
  the bean, so a field the bean holds in another shape (the dates) can read differently.
- **E9 order** (`write transport export`, `write transport import`). An export's objects are in
  service order; Java reads the services concurrently and writes them as they finish.
- **E10 template previews** render with the FreeMarker subset `crates/connections` implements
  (`process_lenient`: an element that fails is skipped, as `IGNORE_HANDLER` does), and the PDF
  with the same renderer as `CoreServices.File.TemplateToPdf` (D31).
- **E11 the schedule zones** are chrono-tz's IANA regions; Java lists its JDK's tz database. The
  two lists match locally; a tz release can add or rename a region on one side first.
- **E12 a refused anonymous caller.** Anything outside core's permitted paths answers an
  anonymous caller with a bare 401, without `WWW-Authenticate` (D15). As in Java, where Spring
  Security runs before routing, that includes paths nothing maps and methods a path does not
  take, in core-editor and core-exec alike (`crate::unmapped`); a signed-in caller there gets the
  dispatcher's 404 / 405 as `ControllerAdvice` writes it, without the `Allow` header axum adds.
- **E13 key orders Java picks per JVM run.** A page's `pageable` (`paged`/`unpaged`) and its
  sort orders (`ascending`/`descending`), whose getters Jackson lists in `getDeclaredMethods`
  order, which HotSpot sorts by symbol address, and a schedule zone's `zone`/`label` (`Map.of`,
  iterated in a per-run salted order) come out in either order from one Java restart to the
  next (measured: the core restarted at 21:01 on 2026-10-15 flipped all three). Rust writes one
  fixed order, the one Java core showed when this was ported; the parity script reports these
  as expected.
- **E14 connection saves** (2026-10-23, added; no Java equivalent). The editor keeps a
  connection's `consentAuth` (D45) on create and update (an update without it clears it, as
  every copied field), and its save-time address check follows `[connections]
  block_private_targets` (default true: unchanged). Set to false, which only the local
  `config/core-editor.toml` does, a connection may be saved pointing at a private, loopback or
  internal host (a local SMTP sink); the scheme rules still refuse. Rules in
  crates/connections/DIFFERENCES.md (33).
- **E15 a connection's credentials never leave core-editor** (2026-10-23, Rust only). Java
  answered a connection whole to a caller with `Connection_UPDATE` (the list's eager `data`,
  its drafts and its version history to anyone who could read them). Here every reply that
  carries a connection (`GET /{id}`, `?draft=true`, the eager list, create, update, draft
  save, publish, fork, `createForClient`, `PATCH /{id}/blueprint`, `/api/core/versions/{id}`
  and `/{id}/query`) has each secret in `connectionDetails` as `********`
  (`editor::secrets`; the key rule is crates/connections/DIFFERENCES.md, 34). A secret
  sent back absent from an object the save sends, null, empty or as `********` keeps the stored
  one on update, on a draft save (from the draft it replaces, else the document) and so on
  publish; a new value replaces it; on a create there is nothing to keep and such a secret is
  left out. A save without `connectionDetails` replaces the details, as in Java. The version
  rows keep the full object (publish's three-way merge reads them) and are masked when
  answered; a list filter or sort, or a version query condition or sort, naming
  `connectionDetails` answers an empty page. The code that opens connections reads the stored
  document and is unchanged, and the `/api/core/connections/internal/*` routes (other units
  sending mail and opening REST and app-data connections; nginx refuses every `/internal` path
  from outside) still answer the full connection. Core's transports never carried connections.
- **E16 the admin purge** (2026-10-26, Rust only, no Java counterpart). `DELETE
  /api/core/purge/client/{clientCode}?dryRun=` and `DELETE /api/core/purge/app/{appCode}?dryRun=`
  remove every core trace of a dead client, or of an app for every client (multi's clean-up
  calls them, then ui's and security's). Only a signed-in SYSTEM caller (`is_system_client`)
  holding `Authorities.Client_DELETE` (client) or `Authorities.Application_DELETE` (app) may
  call them (401 anonymous, 403 otherwise); `SYSTEM` and codes that are not letters and digits
  (an app code may also hold `_`) are a 400. `dryRun` is **true unless it is `false`**: a dry
  run counts and deletes nothing. A client's purge deletes every document in every `core`
  collection (listed at run time) whose `clientCode` is the client, every row of the core
  MySQL schema's tables having a `CLIENT_CODE` column with that value, and drops every tenant
  database and schema `<client>_<anything>` (the name split at its first `_`, the left part
  the client exactly) on the engines' default servers and every APP_DATA connection's server.
  An app's purge does the same keyed by app: documents whose `appCode` or `objectAppCode`
  (versions, drafts) is the app, rows with an `APP_CODE` column, and every
  `<client>_<app>` / `<client>_<app>_draft`. Names that cannot be tenant databases (no `_`,
  anything but letters, digits and `_`, the servers' and the platform's own: `admin`,
  `config`, `local`, `ui`, `core`, `security`, `information_schema`, `mysql`,
  `performance_schema`, `sys`, `entity_processor`, ...) are never dropped
  (`appdata::engine::PROTECTED_DATABASES`). The answer is a report, the same shape for both
  runs: `{"dryRun", "mongo": {"<db>.<collection>": n}, "mysql": {"<schema>.<table>": n},
  "dropped": [names], "errors": [...]}`; a dropped database is counted as `"<name>.*"` (Mongo
  `dbStats.objects`, MySQL the `table_rows` estimate). A failure is a line in `errors` and the
  rest goes on. A real run then evicts what `DELETE /api/core/internal/cache` does and, by
  name on every instance, the deleted definitions' caches, the affected apps' page caches, the
  engines' table and index caches of the affected apps' storages, and the inheritance,
  dependency and storage reference caches.
  Two later rules (2026-10-26): a collection of 64 MB or more is read only through its index on
  `objectAppCode` or `appCode` (as the ui purge does: a full scan of a big `version` collection
  took minutes a call on dev), and caches are evicted only when the purge dropped a database or
  deleted a document or row.
  Who may purge (2026-10-26): a client only by a client that manages it (security's
  `doesClientManageClientCode`), never by itself and never SYSTEM; an app only by SYSTEM.

Java's own behaviour kept (not differences, listed so nobody "fixes" them by accident):
`TransportService` exports and imports schemas, storages, functions, templates, event
definitions, event actions and fillers only (no connections, notifications, actions or
workflows); `DeletionService` leaves notifications out of an app's wipe; a workflow without a
trigger is a 500 (`workflow_trigger_missing`), and one with any step is a 500 (Jackson cannot
make the abstract `WorkflowStep`); `Notification.extractDifference` fills its unset scalars from
the base rather than clearing what equals it; a delete evicts only the deleting client's cache
key; `uniqueName` and a relation's `uniqueRelationId` are cut near 18 letters before their
random suffix, as `UniqueUtil.uniqueName` cuts them. core's `unknown_error_with_id` text has no
trailing space, unlike ui's, which the library writes; core-editor writes core's, and the
`Page` / `Sort.Order` property order core's JVM showed (E13).

## K: kirun-rust (kirun-js) vs kirun-java (all resolved 2026-10-17)

Each was fixed in the `kirun` crate (not here) so that it answers as kirun-java 4.9.2; the parity
scripts no longer have `K` rules, and every case they had is `SAME` (the `kirunlive` date
functions' clock-dependent fields are compared within 5 seconds). kirun-java tests were ported
into the crate (`tests/**/java_parity_test.rs`, with 500 operator and 944 date cases measured on
kirun-java).

- **K1 variable arguments keep nulls** (`K1_variable_argument_nulls`). Resolved 2026-10-17:
  a variable argument drops `null` values, as kirun-java's
  `ReactiveKIRuntime.getArgumentsFromParametersMap` (cxapp `fetchingRecordsFromStoragesSorted`
  answers its output).
- **K2 `System.Object.ObjectConvert` with a `$ref` schema** (`K2_object_convert_ref`).
  Resolved 2026-10-17: the conversion no longer requires a `type`; a `ref` is resolved and
  converted to, a typeless schema leaves the value as it is, and refusals read as kirun-java's
  (cxapp `abc`, rim `objectCreation`).
- **K3 date functions** (`K3_date_functions`). Resolved 2026-10-17: `System.Date.*` follow
  kirun-java's `java.time` code instead of luxon: names and outputs (`FromDateString` outputs
  `isoTimeStamp`), `ZoneId.of` zones (`local` is refused), Java formatter patterns and texts
  (`am`), weeks by locale (Sunday for en_US / en_IN), epoch units, `Difference`, the default
  zone and locale of the process (as the JVM's: `TZ` or `/etc/localtime`; `KIRUN_LOCALE`, else
  `LC_ALL` / `LC_TIME` / `LANG`, `C` read as en_US). The local Java core's JVM runs en_IN, so
  core-exec and core-editor are started locally with `KIRUN_LOCALE=en_IN`; a deployment sets it
  to the Java core's JVM locale. All `kirunlive` functions match.
- **K4 INTEGER range** (`K4_integer_range`). Resolved 2026-10-17: an `INTEGER` schema refuses a
  whole number outside the `int` range (`9007199254740993 is not a number of type Integer`), a
  `LONG` one outside `long`, as kirun-java; the storage create answers 500 as Java does.
- **K5 a bare word as an expression** (`K5_bare_word_expression`). Resolved 2026-10-17: a word
  that is not a path or a number evaluates to its text, as kirun-java (cxapp
  `getTransactionById`, `gettingTotalAmountPaidOfBooking`).
- **K6 a value that comes to nothing** (`K6_null_value_java_npe`). Resolved 2026-10-17:
  kirun-rust tells a missing value (Java `null`) from a JSON `null` where kirun-java does and
  fails with kirun-java's NullPointerException text and status (crmai `getUserRoles`: `t2`;
  kyc `getFilteredKycsByUserId` over GET: `value`).

## Agents: a new document kind (2027-01-01, Rust only)

Java has nothing like it. `Agent` (`crates/agentdef`, `crate::editor::agent`) says what one AI
agent of an app is and may use: its wording, who may talk to it, and the functions, storages,
connections, sites, programs and skills its scripts reach. `agents-exec` enforces it.

- Collection `agent`; routes, drafts, versions, publish, transport and index as every core kind
  (`/api/core/agents`). Who may write is who may change the app (`Application_*` and write access),
  as for a configuration: there are no `Agent_*` authorities.
- A definition that could not be enforced as it reads is refused on save.
- A company's copy changes `title`, `greeting`, `starters` and `instructions` only. Everything else
  is taken from the app's agent at every read.
- `POST /api/core/agents/check` answers `{errors, warnings}` for a body not yet saved: names that do
  not exist, items without an authority, a function marked as reading that runs something else.
- `GET /api/core/internal/agents/{name}` (core-exec, guarded as every internal route) answers the
  definition the caller's company resolves, for `agents-exec`. 404 `CORE.NO_AGENT`.
