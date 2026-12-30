# ui-engine, ui-shell and ui-editor: deliberate differences from the Java ui service

ui-engine serves the read routes of the Java `ui` service (`EngineController`,
`PersonalizationController`, and `repositoryFind` / `repositoryFilter` of `FunctionController`
and `SchemaController`) from the same Mongo database. ui-shell serves the rest of its request
time surface: `UniversalController` (the index page behind the hosting gate, the manifest,
`/js/dist/**`, `/apiDocs`, the URI path routes, ACME, `/hassso`, `/sso/{token}`),
`AnalyticsController` and `UICacheController`. Status codes, headers, bodies and the 304 rules
are the Java ones; `tools/parity_ui.py` and `tools/parity_ui_shell.py` check them case by case.
ui-editor serves every other ui controller (the editing surface: CRUD, drafts, fork and publish
of applications, pages, styles, themes, functions, schemas, URI paths and fillers, versions,
publish-all, transport, an app's wipe, mobile apps, the application index, page components and
events, function steps) on the `overridable` crate's write path; `tools/parity_ui_editor.py`
checks it, the evictions each write publishes included.
What follows is everything that differs on purpose, and why.

## Error bodies: coded, plain-language messages (all three units, 2026-10-17)

Every JSON error carries a stable code and a message written for the person reading it: `UI.*`
from `messages/en.toml` (`src/catalogue.rs`) for ui's own refusals, `DEF.*` for refusals on a
definition (the `overridable` crate's catalogue), and the platform's `COMMON.*`. Statuses are
Java's, unchanged; so is the 404-vs-403 split. HTML error pages ui-shell serves keep their shape.

| | Java | ui units |
|---|---|---|
| `message` | the bundle text (`Path string missing`) | the catalogue text in the request's language (`The URI path needs a path.`) |
| `debugMessage` | the same text | Java's text under its key (`[uri_path_string_null] Path string missing`); Spring's text for Spring's 400s; the cause for a 500 |
| added fields | none | `code`, `action`, `params` (the values, as words), `locale` |
| a page's permission not held | `Permission/Role <expression> is required...` | `UI.PAGE_PERMISSION_REQUIRED`, naming the permission in words when the expression is a plain one (`A` or `A or B`) |
| a URI path route's permission not held | `Authorization <expression> is required` | `UI.FORBIDDEN_EXECUTION`; an anonymous caller gets `UI.SIGN_IN_REQUIRED` ("Please sign in to continue.") |
| ui-editor `@PreAuthorize` | empty 401 (anonymous), 403 `text/plain` "Access Denied" | `COMMON.SIGN_IN_REQUIRED` / `COMMON.SIGNED_OUT` (401), `COMMON.PERMISSION_REQUIRED` naming the permission (403) |
| Spring's 400s, 415, the `ControllerAdvice` 500s | "Please try again. A server error - <id>" | `COMMON.PARAM_MISSING`, `PARAM_INVALID`, `BODY_MISSING`, `BODY_UNREADABLE`, `BODY_NOT_JSON`, `COMMON.HEADER_MISSING`; `COMMON.INTERNAL_ERROR` ("Something went wrong on our side. Error id <id>: give it to support.") |
| security refusing a credential without a message | empty 401 or 403 | `COMMON.SIGNED_OUT`, same status |

- Relayed errors pass on as they come, with their status: a security refusal (its coded error
  from the Rust security units, its message from Java's; `platform::security::refusal_error`),
  a core function's error (ui-shell's URI path routes) and a route's own error answer.
- The empty bodies Java answers on purpose (`nomap2`, a body method on a redirection, a bare
  firewall 400) stay empty.

Reproduced as Java does it, so not differences: the plain `OPTIONS` answer on every path
(`200`, `Allow: DELETE,POST,GET,PUT,PATCH,HEAD,OPTIONS`, an empty `Accept-Patch`, the security
headers); CORS preflights answered inside the security chain (security headers on, no
`Access-Control-Max-Age`); Spring Security's `StrictServerWebExchangeFirewall` (a bare 400 for
an encoded slash, backslash, percent, period, semicolon, NUL, CR or LF in the path, `//`, a `.`
or `..` segment, a line or paragraph separator, a method outside the seven; a 400 after the
headers for a control character in a query parameter name); and no `WWW-Authenticate` on a 401
(nocode-saas aca9929dd; the Java build running locally predates it and still sends it).

## ETags and caching

1. **ETag ids are content digests, not random ids.** Java gives every object a random
   `shortUUID` each time its definition cache is filled, and shares it between instances through
   the Redis L2 (Java-serialized, which Rust cannot read). ui-engine derives the id from a
   SHA-256 of the merged document (22 base62 characters, same alphabet). The tag *shapes* are the
   same (`W/`, `W/d-`, `W/nlg-`, `W/dlg-`, ...) and so are the 304 rules, including Java's
   substring test and its quirks (an empty `If-None-Match` answers 304; a stale page tag gets the
   page's id back without the login prefix). Consequences:
   - a tag issued by Java is not recognised by ui-engine, and the reverse, so a browser that
     moves between the two gets one extra 200 per object;
   - every ui-engine instance agrees on an object's tag without a shared cache, and a tag only
     changes when the content does (Java's changes on every eviction and restart).
2. **The engine response caches are not kept** (`applicationOUICache-*`, `pageOUICache-*`,
   `styleOUICache-*`, `themeOUICache-*`). They are keyed by the tag the client sends and only save
   recomputing a response; every ui-engine response is computed from the definition caches,
   which are kept under the Java names (`PageCache_<app>_<name>`, `..._DRAFT`,
   `ApplicationCache_<app>_cacheProperties_<app>`, `UIFunctionCache_...`, `inheritanceOrder`, ...)
   and evicted by the Java services' messages (prefix `cmn`). Java can keep answering 304 from
   those caches after something that does not evict them changes (a role granted to a user, an
   app's login page after a security change); ui-engine answers from current data.
3. **A cold Java cache filled by two requests at once** keeps whichever random id was written
   last, so Java can hand out a tag it then does not honour. ui-engine's ids are deterministic.
   The parity script re-asks Java when this happens and reports it.
4. **Security answers are cached for an hour in process** (`appStatus`, `appDepList`,
   `inheritanceOrder`). Java caches them in Caffeine for an hour and in Redis with no expiry, so
   Java may keep a stale answer until something evicts it; ui-engine refreshes within the hour.
5. **The draft filler cache is keyed per surface.** Java's `UIFillerCache_<app>_<app>_FILLER_READ`
   has no draft dimension, so a draft read and a live read share one entry and whichever comes
   first answers both. ui-engine keys draft reads `<client>:draft` in the same cache name, so
   Java's evictions (`:*`) still clear both.

## JSON

6. **Key order of maps.** Java writes every map as a `java.util.HashMap` (its copy constructors
   rebuild them), so the key order is the table order: by `String.hashCode()` bucket, then by
   insertion within a bucket. ui-engine reproduces that (capacities by puts and by copy
   constructor), so most responses are byte-identical. Within a bucket, the insertion order of a
   merged map is not stable in Java: the merge runs on a scheduler and keys land as their merges
   finish, and Java instances that load an object from Redis rebuild its maps with different
   capacities. ui-engine puts keys settled on the spot first and merged keys after, in visiting
   order. The parity script compares values and reports key-order differences separately.
7. **Stored dates.** Java writes a stored date as `LocalDateTime` epoch seconds read in the
   JVM's zone, which shifts the number by the JVM's UTC offset. ui-engine applies the configured
   `ui.java_zone_offset` (a fixed offset, `+05:30` locally, `+00:00` where the JVMs run in UTC).
   A zone with daylight saving would need the zone's rules; none of the deployments use one.
8. **Untyped values Mongo rarely holds** (dates, ObjectIds, decimals inside a definition's maps)
   are written as ISO strings / hex strings. Java would write a date the same way but an
   ObjectId as Jackson's `{timestamp, date}` bean. None occur in the local `ui` database
   (checked over every collection on 2026-10-15).
9. **`urlDetails`** writes `appCode` then `clientCode`; Java's `Map.of` order changes with each
   JVM start.
10. **A schema's multi-valued `type`** keeps the stored order; Java holds it in a `HashSet` of
    enums whose order changes with each JVM start. The parity script compares these as sets.

## Errors

11. **Error bodies carry no stack trace** (`stackTrace` is empty, as in every Rust unit), and for
    unexpected errors `debugMessage` repeats the message instead of Java's exception text. A
    refusal relayed from security keeps security's status and message; Java's `debugMessage`
    there is Feign's text.
12. **Paths ui-engine does not serve** (anything outside the routes above) are answered as the
    Java `UniversalController` answers a request without `X-Forwarded-Host` (400), and 404
    otherwise, and a method a route does not have (`POST /api/ui/application`) is a 405 with
    `Allow`; Java hands both to `UniversalController`, which ui-shell serves. Route only the
    listed GETs (and the personalization methods) to ui-engine, everything else to ui-shell.

## Robustness

13. **The `baseClientCode` chain is followed at most 32 levels.** Java follows it without a
    bound, so a cycle never finishes there.
14. **Personalization saves update in place on the stored version** (`$set` filtered by
    `version`) instead of replacing the whole document. A save that races another gets the Java
    412 "Please reload..." instead of silently overwriting it; fields the save does not touch
    keep their stored form.

## KIRun built-ins

15. **`includeKIRunRepos=true` is answered from a snapshot.** The built-in functions and schemas
    live in kirun-java, and Java answers `repositoryFind` for them with Gson / Jackson of
    kirun-java's own objects (some of which Java cannot serialize and answers 500). ui-engine
    serves the same names, bodies and 500s from `src/kirun_catalog.json`, captured from the Java
    ui (kirun-java 4.9.2) by `tools/capture_kirun_catalog.py`. Re-run it when the Java services
    move to a new kirun-java.
16. **Repositories across app dependencies** are asked in dependency order (the app first).
    Java asks them concurrently: `repositoryFind` answers with whichever finds the object first
    and `repositoryFilter` lists names in completion order. The parity script compares filter
    lists as sets.
17. **A JSON `null` in a schema's `defaultValue` / `constant`** is treated as absent. Gson reads
    it as `JsonNull`, which Java's Jackson then cannot write (500).
18. **A request without a `clientCode` header** (ui-engine and ui-shell): Java asks security
    without one, security fails, and Java relays a 500. The platform security client sends an
    empty `clientCode`, security answers for an anonymous caller, and the controller's own
    header check answers 400 `Required header 'clientCode' is not present.` Through the gateway
    the header is always set.

## ui-shell

19. **The page's entry scripts are read once, at start** (an `asset-manifest.json` file if
    configured, else `https://<cdnHostName>/js/dist/asset-manifest.json`, else `vendors.js` +
    `index.js`), as Java reads them in `@PostConstruct`. Two instances started on either side of
    a CDN deploy list different scripts (and so give the page different ETags); restart both,
    or call neither, after a deploy. The parity script normalises the script tags.
20. **Its caches are local only**: the index page (`ApplicationCache_<app>_indexNewCache_<app>`,
    per client and surface), the JS files (one cache per path), the route patterns
    (`URIPatternCache`), the analytics answers (`analyticsQueryCache`). Java also writes them to
    the Redis L2; ui-shell never reads or writes the hashes, and Java's evictions (an app saved,
    a URI path saved) reach it on the eviction channel.
21. **`GET /api/ui/internal/cache` and `/stats` describe this instance's caches**, which are not
    Caffeine's: the names are the ones it has used; `hitCount` / `missCount` / `hitRate` count
    since start; `evictionCount` counts entries dropped for size or age; `entries` is Moka's
    estimate; `weightedBytes` is -1 (no weigher). `DELETE /api/ui/internal/cache` walks the
    Redis `cmn-*` hashes as Java does (announce, then delete) and also clears this instance's own
    caches outright, since Rust caches never appear in Redis. Another Rust instance (ui-engine)
    drops only the caches whose names it hears; the rest expire within the hour.
22. **Header names passed to a URI path's function.** Without a `headersMapping`, Java passes
    every request header to the function as a parameter under its own spelling. Hyper lower
    cases header names, so ui-shell restores the spelling of the headers the gateway and the
    proxies set (`appCode`, `clientCode`, `X-Forwarded-Host`, `-Port`, `-For`, `-Proto`,
    `-Prefix`, `X-Real-IP`, `X-appCode`, `X-clientCode`, `X-Full-URL`, `Host`, `Authorization`,
    `Content-Type`) and passes the others lower case, which is how HTTP/2 clients send them
    anyway. A `headersMapping` looks headers up case-insensitively in both, so mapped routes do
    not differ.
    Credential headers (`Authorization`, `Cookie`, `Proxy-Authorization`) are left out of an
    unmapped GET route's arguments (PLAT-823). Those arguments become the query string of the
    internal core call, so Java put the caller's token and cookies in a URL that proxy and access
    logs, traces and the 500 debug text record. The token still reaches core as the
    `Authorization` header; a route that wants one as an argument maps it in `headersMapping`.
23. **Route candidates are tried in inheritance order** (root client first). Java merges the
    clients' pattern lists concurrently and takes the first match to arrive, so when two clients
    both have a matching pattern either can win there.
24. **A request body that is not JSON at all** (sent as JSON or with no content type; forms,
    multipart and text are read by their type since item 38) is a 500 in both; Gson's `debugMessage` (line,
    column, path, troubleshooting link) is not reproduced. A body that is JSON but not an object
    (an array, `null`, a string) gets Gson's exact message, and Gson's lenient forms (unquoted
    names and strings, single quotes, `=`/`=>`, `;`, comments, `)]}'`) are read as Gson reads
    them, numbers kept digit for digit.
25. **`outputEventParamName` with a range (`[1..3]`) or an expression in brackets** is a 500
    with its own message. Paths, indexes (negative ones too), quoted keys and `length` behave as
    kirun-java 4.9.2's `ArgumentsTokenValueExtractor`, its `ExpressionEvaluationException`
    messages included; every route on the local stack uses a plain path.
26. **A Feign error that is not a JSON one** (core or security answering text, or not
    answering) is the generic 500 in both; the `debugMessage` names the call in Feign's words
    but not in Feign's exact text.
27. **`crawlerVisits` is answered for an app without `properties.analytics.enabled`** (Rust
    only, PLAT-1551). Crawler visits are reported by the SSR, not the beacon, and record no
    person, so the app's opt-in to measuring its visitors does not gate them; sign in,
    `Application_UPDATE`, write access and the managed-client check still do. Every other widget
    keeps the 403.
48. **An app may collect its analytics at its owner** (Rust only). With
    `properties.analytics.collectAt` = `owner`, a query by the app's owner client reads every
    client of the app as one (`<app>_*` to the engine), or one of them named by the body's
    `client`. Without it, or with `client` (the default), a query reads the requested client's
    own numbers as before, and a body naming another client is refused
    (`UI.ANALYTICS_CLIENT_NOT_MANAGED`, 403). Events are still filed under the client they
    happened at, so the setting also covers what was collected before it.

## ui-editor

The write path is the `overridable` crate's, so its differences hold here too
(`crates/overridable/DIFFERENCES.md`). The ones a ui caller can see:

27. **The library's security fixes stay.**
    - `create` never takes an id from the body. Java's `repo.save` upserted by the body's `id`,
      so a caller allowed to create in its own client could overwrite any document, another
      tenant's included.
    - The cached list (`_READ_PAGE`) checks access before it is served. Java served a cached
      page to any caller on the same client code, an anonymous one included.
    - Version reads are checked: `POST /api/ui/versions/{id}/query` (unchecked in Java) and
      `GET /api/ui/versions/{id}` both require the type's `_READ` authority, read access to the
      app, and the version's client in the caller's chain.
    - `clientOnly` on a list works. In Java any `clientOnly` value answered an empty page.
    - `DELETE /api/ui?deleteAppCode=` evicts every name's caches, live and draft. Java's per-name
      evictions were never subscribed.
28. **URI path and filler history is read with the application's authorities.** Java's
    `VersionService` has no authority name for `URIPATH` and `FILLER`, so its `GET
    /versions/{id}` refuses their rows to everyone (an empty 200) while its unchecked query
    shows them to anyone. With every version read checked, the editor maps both to
    `Application` (`EDITOR_AUTH_NAMES`): a caller who may read the application sees their
    history through either route.
29. **Evictions Java leaves out are added.** They only make caches fresher; no answer changes.
    - Create of an application, page, style or theme clears the application and page OUI caches
      (and the style's or theme's own) and publishes the SSR invalidation; an application's
      create also clears its index, manifest and properties caches. Java's create clears none,
      so a cached "not found" (or an app's index page) outlived the create.
    - Update clears the UI caches of the stored app as well as of the app the body names (Java
      keys them on the body's `appCode`, which an update cannot change).
    - A page component `PATCH` and an event `PUT` clear the page and application OUI caches and
      publish the SSR invalidation. Java's patches clear only the definition caches, so the
      engine kept serving the page from before the patch.
    - Delete clears every client's cached copy of the object (`<Cache>` and `<Cache>_DRAFT`, all
      keys). Java evicts only the deleting client's key, so a derived client's cached merge
      kept serving a deleted base.
    - A filler's draft save, draft discard and fork clear its `FILLER_READ` cache (the library's
      item 7).
30. **Spring's own 400s** (an unreadable body, a missing or unconvertible parameter, a missing
    header) are written as Java's `ControllerAdvice` writes them: the generic message with an
    exception id and Spring's text as the debug message. For a missing forwarded header on the
    wipe or a transport import, the debug text does not name the header.
31. **Order.** An export's objects come in service order; Java reads the services concurrently
    and writes them in whatever order they finish (the library's item 8).
32. **A `NullPointerException` in Java** (a function or schema without a `definition`, a URI
    path without `pathDefinitions`, a component patch without `componentData`) is the same 500
    with the generic message; the debug message is not the JVM's text.
33. **The Android keystore is built without a JDK.** A new mobile app gets a JKS keystore
    (`0xFEEDFEED` v2, the `KeyProtector` key encryption, a SHA-1 integrity seal) holding a fresh
    RSA 2048 key and a self-signed SHA256withRSA certificate with Java's subject (`CN=Modlix
    Team, OU=Mobile Development, O=Modlix, L=Karnataka, ST=Karnataka, C=IN`), alias `modlix`
    and validity, and random store and key passwords as Java makes them. `keytool` reads it
    (the ignored `keytool_reads_it` test). The certificate carries no extensions, as Java's.
34. **Paths and methods the editor does not serve** are answered as ui-engine answers them
    (item 12): a 400 without `X-Forwarded-Host`, a 404 with it, and a 405 with `Allow` for a
    method a route lacks (`PATCH /api/ui/pages`); Java hands both to `UniversalController`. The
    engine's `repositoryFind` / `repositoryFilter` routes are not here: on ui-editor
    `GET /api/ui/functions/repositoryFind` would read a function with that id (a 404). Route
    them to ui-engine first.
35. **App Store Connect** is called with the same requests and error handling, from the
    `editor.apple_*` settings (`MODLIX__EDITOR__APPLE_API_KEY_CONTENT` for the key); nothing is
    configured locally, where `GET /api/ui/applications/apple/certificates` is an empty 500 in
    both.
36. **Key orders Java picks per JVM run.** A `Page`'s properties, its `pageable` and its sort
    orders are written in the order Jackson finds their getters, which is `getDeclaredMethods`
    order, and HotSpot sorts methods by symbol address: the same jars give a different order after
    a restart (measured on 2026-10-15: the Java ui restarted at 21:01 moved `last`, `sort` and
    `first`). Rust writes one fixed order; `tools/parity_ui_editor.py` reports a difference in
    only these orders as expected.
37. **The seed of a client's first copy** (`PageService.createForTarget`, the page as the
    target's base client sees it) is read without the definition cache's clone, through the
    read's own steps. The clone gives every component the class's full shape, which the
    difference extraction would see as changed, storing every component instead of the one
    changed; Java compares beans, where the two are equal. The `forbiddenPage` and permission
    rules of `applyChange` are applied to the seed as Java applies them.

## URI path bodies, webhook routes and address lists (Rust only, 2026-10-22)

38. **Request bodies are read by their content type** (every URI path, `crates/ui/src/shell/webhook.rs`).
    Java took JSON only: a form was a 415 and any other text a 500.
    - JSON, or no content type: as before (item 24).
    - `application/x-www-form-urlencoded`: an object of the decoded fields; a repeated name
      becomes a list of its values (`a=1&a=2` is `{"a": ["1", "2"]}`), a name without a value is
      `""`.
    - `multipart/form-data`: its text fields, the same way; file parts are left out; a body
      without a boundary or that does not parse is a 400 (`COMMON.BODY_UNREADABLE`).
    - `text/*`, `application/xml` and `*+xml`: the `body` argument with the text. A text body
      that is a JSON object stays the object (what a text body could carry before); a blank one
      is `{}`.
    The parsed fields are the function's arguments as a JSON body's are; mapped path, query and
    header values still go over them.

39. **Webhook routes: `webhook: true` on a URI path.** For a provider (WhatsApp Cloud API,
    Exotel, TeleCMI, ...) calling an app for one tenant.
    - **URL.** `https://<app host>/<appCode>/<CLIENTCODE>/api/webhooks/<provider>`: the gateway
      takes the codes in front of `/api/` when they name a real app and client (the client owns
      the app or has access to it; gateway DIFFERENCES.md, "URL codes in front of `/api/`");
      codes that do not are ignored and the host decides, as before. The older
      `/<appCode>/<CLIENTCODE>/page/api/webhooks/<provider>` also works (codes after a `/page/`
      count unchecked, as in Java). The codes are not checked against the host: anyone can post
      to any tenant's URL, so **the function must verify the provider's signature before it
      acts** (or the route's definition names the provider's addresses, item 41).
    - **Lookup.** The route is found in the URL client's inheritance order, so a tenant with no
      copy of its own is served the app owner's (item 23); the URI path is read for that client.
    - **Who runs it.** Any caller, whatever the route's `permission`; a signed-in caller's token
      is not passed on, and an `Authorization` header that security refuses does not stop a
      webhook route (it stops every other route as before; the function sees the header).
      ui-shell calls core's internal `POST /api/core/function/internal/webhook/{ns}/{name}`
      (`crates/core/src/handlers/webhook.rs`) with the URL's `appCode` and `clientCode`; core
      runs the function as that client's anonymous user (`_Anonymous`, URL codes the given
      ones) with the authorities `Authorities._Anonymous` and `Authorities._Webhook`. Only
      that route grants `_Webhook`: a browser's anonymous call through `execute` has
      `_Anonymous` alone, and core-events' anonymous runner has `_Event_Runner` instead. A
      tenant storage that takes webhook data sets `createAuth` (and `updateAuth` if it updates)
      to `Authorities._Webhook`; a function only for webhooks sets it as its `executeAuth`.
    - **Arguments.** The body's fields (item 38; a body that does not read gives none, and no
      body is allowed), then, over any field of the same name:
      - `rawBody`: the body's exact bytes as UTF-8 text (spaces, order and escapes as sent), or
        base64 when they are not UTF-8;
      - `rawBodyEncoding`: `utf8` or `base64`;
      - `headers`: every request header, names lower case, repeated ones joined by `, `;
      - `query`: every query parameter, a repeated one as a list (`Arguments.query["hub.challenge"]`).
      The route's path, query and header mappings go over these. The body limit is the shell's
      64 MB.
    - **Reply control.** When the output event (the route's `outputEventName`, at its
      `outputEventParamName` if set) is an object with any of `status`, `contentType`, `headers`,
      `body`, the route answers with them: `status` a whole number from 100 to 599 (200 when
      absent; anything else is a 500, `UI.WEBHOOK_REPLY_STATUS_INVALID`); `body` a string as
      text (`text/plain;charset=UTF-8` unless a type is given), anything else as JSON
      (`application/json;charset=UTF-8`), absent or null an empty body; `headers` an object of
      names and values (`Content-Length`, `Transfer-Encoding` and `Connection` are the
      server's); `contentType` over everything. Meta's `hub.challenge` is
      `{"body": Arguments.query["hub.challenge"]}`, an Exotel connect applet a JSON body, a
      provider that wants an empty 200 `{"status": 200}`. Without those keys the answer is
      today's; error events answer as before.
    - **Hand-off to the tenant (`forwardClientCode`).** A provider that calls ONE URL for all
      tenants (Meta's app-level callback) reaches the route of the client in that URL. When the
      output object has `forwardClientCode` (a code of letters, digits, `_`, `-`, at most 64)
      and, optionally, `forwardPath` (under `/api/`, no `..`, `?` or `#`; the request's own path
      when absent), ui-shell runs the same request (same body bytes, headers and query, same
      method) through that client's webhook route of the same app at that path, as that
      client's webhook user, and answers with that route's reply. Only when the forwarding
      route is the app owner's own document run on the owner's URL (the URI path's
      `clientCode` is the URL client), never to the URL client itself, and once (the second
      route's own `forwardClientCode` is not followed). It never leaves this environment: no
      network call, the route is run in-process. When the client has no webhook route there
      (or none for the method) the answer is `502 No webhook route for client X` so the
      provider retries. The second function verifies the provider's signature again over the
      same bytes. Example: leadzumptwo `/api/webhooks/whatsapp/app` (LeadZumpV2.waRoute) finds
      the tenant of a WhatsApp payload by its `phone_number_id` and hands it to that tenant's
      `/api/webhooks/whatsapp`.
    - **Durability.** A webhook function should verify the signature (`CoreServices.Crypto.
      SignatureValidator` over `rawBody`: Meta's `X-Hub-Signature-256` is `HmacSHA256`, hex,
      after `sha256=`; HmacSHA1 is there for providers that sign with it), write the raw event to
      the tenant's storage (`createAuth: "Authorities._Webhook"`), schedule its processing with
      `CoreServices.Event.ScheduleEvent` (saved, retried with backoff) and answer at once:
      providers retry or give up on slow answers, and the processing then never runs inside the
      provider's request.
    - **Internal route.** `/api/core/function/internal/...` is refused from outside by nginx's
      `location ~/internal { deny all; }` (every app server block), as every other internal
      route; the gateway passes `/internal` paths that name their codes straight to the unit.
      Nothing else guards it: a caller inside the network can run any app's function as any
      client's webhook user.

40. **The editor keeps `webhook`.** `webhook` is a field of the URI path document (a boolean;
    anything else reads as not set), saved on create and update and inherited by a client copy
    that does not set it.

41. **A path definition's `whitelist` and `blacklist` are enforced** (every URI path, webhook or
    not; `crates/ui/src/shell/ipfilter.rs`). Java stored both on each method's definition and
    never read them.
    - **Entries.** IPv4 or IPv6 addresses and CIDR ranges (`203.0.113.0/24`, `2001:db8::/32`),
      as a JSON array of strings or one string (a string may hold several, separated by commas
      or spaces). A blank entry is nothing. An entry that does not read, or is not a string, is
      logged (`not an IP address or CIDR range, skipped`) and never matches; the rest of the list
      still counts. An IPv4 address written as IPv6 (`::ffff:10.0.0.1`) is that IPv4 address.
    - **Rule**, before the route runs (after its `permission` check): an address on the
      `blacklist` is refused (`UI.URI_PATH_ADDRESS_BLOCKED`, 403); a `whitelist` that names
      anything (even only entries that do not read) lets in only the addresses on it
      (`UI.URI_PATH_ADDRESS_NOT_ALLOWED`, 403). The blacklist wins over the whitelist. A caller
      whose address is unknown matches no list, so a whitelist refuses it. Each method's
      definition has its own lists (a `GET` without lists stays open while `POST` is guarded).
    - **The caller's address** is `X-Real-IP`: every app server block of the load balancer's
      nginx sets it to `$remote_addr`, replacing anything the visitor sent, and `$remote_addr`
      is the visitor's own address (behind Cloudflare through `real_ip`, trusting Cloudflare's
      ranges only). `X-Forwarded-For` is not trusted for this: nginx passes on what the visitor
      wrote there and the gateway appends its hop. Without `X-Real-IP` (no nginx in front, as on
      a local stack) the last `X-Forwarded-For` entry, the address the gateway saw, then the
      connection's peer. An `X-Real-IP` that does not read is an unknown address.
    - The editor saves the lists as they come (they are inside `pathDefinitions`, which it
      copies whole), so nothing changed there.
    - **Rate limit (2026-11-11).** A route that runs a function, for a caller who is not signed
      in or any webhook run, counts against the per address limit core-exec's execute routes
      share (`[ratelimit]`, 600 a minute; 429 `CORE.TOO_MANY_REQUESTS` with `Retry-After`;
      `crates/core/DIFFERENCES.md`, "Per address limit on anonymous function runs"). A method
      whose definition has a `whitelist` is exempt. The caller's address goes on to core-exec as
      `X-Real-IP`.

## Admin purge (Rust only, 2026-10-26)

42. **`DELETE /api/ui/purge/client/{clientCode}?dryRun=` and `DELETE
    /api/ui/purge/app/{appCode}?dryRun=`** (ui-editor; no Java counterpart) remove every ui
    trace of a dead client, or of an app for every client (multi's clean-up calls core's, then
    these, then security's). Only a signed-in SYSTEM caller (`is_system_client`) holding
    `Authorities.Client_DELETE` (client) or `Authorities.Application_DELETE` (app) may call them
    (401 anonymous, 403 otherwise); `SYSTEM` and codes that are not letters and digits (an app
    code may also hold `_`) are a 400. `dryRun` is **true unless it is `false`**: a dry run
    counts and deletes nothing. A client's purge deletes every document in every `ui`
    collection (listed at run time: application, page, function, theme, style, uri_path,
    schema, filler, mobileApp, personalization, version, draft, transport, ...) whose
    `clientCode` is the client; an app's every document whose `appCode` or `objectAppCode`
    (versions, drafts) is the app, whoever owns it. The ui has no tenant data. The answer is
    the report core answers too: `{"dryRun", "mongo": {"ui.<collection>": n}, "mysql": {},
    "dropped": [], "errors": [...]}`; a failure is a line in `errors` and the rest goes on. A
    real run then evicts what `DELETE /api/ui/internal/cache` does (every cache Redis knows,
    and the SSR caches whole) and, by name on every instance, the deleted definitions' caches
    on both surfaces, each affected app's page, OUI, index, manifest and properties caches,
    its URI patterns and the inheritance order.
    Two later rules (2026-10-26, after the first dev dry run timed out): a collection of 64 MB
    or more is read only through its index on `objectAppCode` or `appCode` (an app purge
    filters on that field alone; a client purge on `{field: {$in: every value of it, null},
    clientCode}`), because `ui.version` is 27 GB on dev and the `$or` scanned it whole (217 s
    a call, now 2 to 3 s); and the evictions run only when the purge deleted something, so a
    sweep of thousands of empty clients does not keep the environment's caches cold.
    Who may purge (2026-10-26): a client only by a client that manages it (security's
    `doesClientManageClientCode`), never by itself and never SYSTEM; an app only by SYSTEM.
43. **Push notifications on mobile apps (Rust only).** A mobile app's `details` gain
    `pushNotifications` and `publishMode`, and the app gains `firebaseAndroid` (`apiKey`,
    `appId`, `projectId`, `messagingSenderId`) and `iosPushReady`. `publishMode` is one choice
    of developer accounts for both stores (`PLATFORM_ACCOUNT` or `TENANT_ACCOUNT`); Java has only
    `iosPublishMode`, which is kept equal to it (an app saved before reads its `iosPublishMode`).
    Neither set means `PLATFORM_ACCOUNT` for both stores, and a save writes it (Kiran,
    2026-11-02); Java and the build machine read a missing `iosPublishMode` as `TENANT_ACCOUNT`.
    With push on, an app on the platform's accounts gets its Android package registered in the
    platform's Firebase project (`editor.firebase_credentials`, Firebase Management API) and,
    on iOS, Push Notifications turned on for its bundle with a new App Store profile, once. An
    app on the client's own accounts must carry the client's own complete Firebase values, and
    never the platform's project (`UI.MOBILE_APP_PUSH_NEEDS_OWN_FIREBASE`, 400); nothing is
    registered for it. Its push keys (the Firebase service account, the Apple `.p8`) are not on
    the mobile app: the screens upload them to notification's `POST /api/notification/push/keys`,
    which keeps them (crates/notification/DIFFERENCES.md, "Uploaded keys").
44. **An app's PWA manifest is served (Rust only, Kiran 2026-11-02).** Java's `applyChange` removed
    `properties.manifest` before anything read it, so `manifest.json` was always empty and no page
    linked it. The read keeps it: the application definition the browser gets carries it, the
    shell's index page links it when it is a non-empty object, and `GET /manifest/manifest.json`
    answers it, also as `GET /api/manifest/manifest.json` because nginx forwards only `/api/`
    paths. The link is `api/manifest/manifest.json`, relative like the app's icon links (the
    gateway cuts whatever comes before `/api/`); SSR and the dev server's page write the same link.
45. **Discovery files and IndexNow (Rust only, AEO: PLAT-1547, PLAT-1549, PLAT-1550, SZ-930,
    2026-11-06).** Java had no `/robots.txt`, `/sitemap.xml` or `/llms.txt`: they fell to the
    index page. ui-shell now answers them, and `/indexnow.txt`, per app and client from the host
    (the gateway's `appCode` / `clientCode`, then the hosting gate), with every address on the
    host the request came to (`src/aeo.rs`, `src/shell/discovery.rs`). `Cache-Control: no-cache`
    with an ETag; a missing file is a plain 404.
    - The switches are the app's `properties.aiVisibility` (`allowSearchBots`,
      `allowTrainingBots`, `llmsTxt`, each on unless `false`); the bot lists are
      `aeo::SEARCH_BOTS` and `aeo::TRAINING_BOTS`. robots.txt lets everyone crawl everything
      (`/api/` included: a crawler that renders the page shell needs it), gives each switched off
      group `Disallow: /`, and names the sitemap. It never names a page.
    - The sitemap and llms.txt list the app's live pages for the client (each client's copy laid
      over the ones below it, projected fields only), except pages with a `permission` (signed
      in), pages whose `seo.robots` says `noindex`, and the app's login, not found, forbidden,
      shell and consent pages. The default page is `/`, any other `/<name>`; a page's static
      `seo.paths` map (PLAT-1546's proposal) adds `/<name>/<slug>`; a URI path that is a literal
      path redirecting (GET, `REDIRECTION`) to a relative address of a listed page adds its own
      path. `lastmod` is the page's newest `updatedAt`. At most 5,000 addresses.
    - `properties.seoFiles.robotsTxt` / `.llmsTxt` (strings) replace the generated text.
      `llmsTxt: false` answers 404 even then. A draft (preview) host answers a robots.txt that
      disallows everything and 404 for the rest.
    - Cached as `aeoFilesCache-<app>` (key client, surface, host, file); every editor write of
      the app, a page, style or theme (`UiEvictions::ui_base`) and every URI path write clears it.
    - ui-editor pings IndexNow when a page's live copy is written (a publish, or a save to the live
      copy; also a page created live): one ping with the page's addresses on security's app URL
      for the page's client (else `og.canonicalBase`), never for a page the sitemap leaves out or
      an app with search crawlers off, at most once per page per `[aeo]
      indexnow_min_interval_seconds` (600). The key is derived (`aeo::indexnow_key`: SHA-256 of
      `<indexnow_key_salt>:<app>`, 32 hex), so nothing is stored; the ping names
      `https://<host>/indexnow.txt` as `keyLocation`. `[aeo] indexnow_enabled` is off by default
      (and on local): the body is logged instead of sent.
46. **One mobile app build at a time (Rust only, LZT-3043).** `status` also takes `CANCELLED`, and
    the record gains `buildId`, `queuedAt`, `claimedAt` and `heartbeatAt`. A save queues a new
    build (a new `buildId`, `queuedAt` now) and is refused with `UI.MOBILE_APP_BUILD_RUNNING`
    (409, nothing saved) while the last build is PENDING or IN_PROGRESS; a save without an id
    finds the app and client's record, and a new record's id is derived from the app and client,
    so a double click makes one record. `GET mobileApps/next` takes the oldest PENDING build only
    while it is still PENDING (a guarded write), sets it IN_PROGRESS with `claimedAt` and
    `heartbeatAt`, and answers it. A builder's report naming another `buildId` answers
    `{"stale": true}`, and any report on a CANCELLED record `{"cancelled": true}`, both changing
    nothing; `{"buildId", "heartbeat": true}` only sets `heartbeatAt`. Reads of the apps, a save,
    a cancel and `next` fail a build queued over 30 minutes or with no sign of life for 20
    (`PENDING_TIMEOUT_SECS`, `RUNNING_TIMEOUT_SECS`), and store it. `POST
    /api/ui/applications/{appCode}/mobileApps/{id}/cancel` cancels a queued or running build
    (`UI.MOBILE_APP_NOTHING_BUILDING`, 409, when there is none).
    The platform that is not being built may still be asked for (LZT-3152): a save with
    `buildAndroid` / `buildIos` true only for platforms not queued or building, and with the same
    `details`, joins instead of the 409. While the build is PENDING the platform goes into it (a
    new `buildId`); while it is IN_PROGRESS the platform is PENDING with its build flag false, and
    when that build ends or times out the record goes PENDING again for it alone, under a new
    `buildId`. There is still one build of an app at a time, and a cancel stops both.
47. **A renamed iOS app keeps its bundle id everywhere (Rust only, LZT-3043).** The saved
    `iosBundleId` never changes, but Java (and Rust until now) asked Apple for the profile and
    turned push on by the bundle id made from today's name, so a renamed app got a profile of
    another bundle and its iOS build failed. Later saves look the bundle up by the saved id
    (`Apple::app_bundle`; an id that is not `<prefix>.<client>.` is still looked up by name) and
    name a renamed app's profile after its bundle, as Apple refuses a profile name in use. A
    stored profile made for another bundle is replaced on the next save, and push is set up again
    for the app's own bundle (`iosPushReady` starts over).
