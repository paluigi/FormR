# FormR

Simple forms, embeddable.

FormR is a self-hosted form backend with a small builder. You create forms in
a web interface, embed them on any website or share them as standalone pages,
and receive every submission by email and Telegram. One admin user, one Docker
container, one SQLite file.

- One static binary, SQLite with automatic migrations, no Node build step
- Field types: text, email, number, textarea, checkbox, dropdown, radio
  buttons, checkbox groups, file, and free text checked against a regular
  expression
- Mandatory fields are marked with an asterisk before anything is submitted
- Embed code is a plain, unstyled HTML snippet that inherits the host page's CSS
- A standalone page per form (responsive, Pico CSS) for sharing by link
- Notifications by email (SMTP) and Telegram, with recipients per form and a
  delivery status per submission
- File uploads to S3-compatible storage (RustFS, MinIO, Amazon S3)
- Submissions viewer and Excel export
- Allowed origins, honeypot, per-IP rate limit and body size limit; every
  answer is checked and bounded before it is stored
- Server-side sessions you can end one by one, and optional two-factor
  authentication with a QR code

The image is published on Docker Hub as
[`paluigi/formr`](https://hub.docker.com/r/paluigi/formr).

## Quick start

You need Docker with Compose, Nginx Proxy Manager (NPM), and a Docker network
that both NPM and FormR are attached to. It is called `mycloud` here; create it
if it does not exist yet:

```sh
docker network create mycloud
```

### 1. Configure

```sh
cp .env.example .env
```

Open `.env` and set at least:

| Variable | Value |
| --- | --- |
| `APP_URL` | Public address of the app, e.g. `https://forms.example.com` |
| `ADMIN_USERNAME` | Login name |
| `ADMIN_PASSWORD` | Login password of at least 12 characters, or an Argon2id hash (see [Operations](#operations)) |
| `SESSION_SECRET` | Random string of at least 32 characters: `openssl rand -hex 32` |

`APP_NAME` is optional: it replaces the name shown in the navigation and in
page titles (see [Configuration](#configuration)).

Keep the file next to `compose.yaml`; Compose reads it automatically. Never
commit it. Values that contain a `$` must be single-quoted, otherwise Compose
reads the `$` as a variable reference.

### 2. Start

```sh
docker compose up -d
docker compose logs -f formr
```

Compose pulls the image from Docker Hub on the first start. `compose.yaml`
pins one release, `v0.2.0`, so a new deployment gets exactly what was tested;
`latest` follows the newest release. The published image covers `linux/amd64`
and `linux/arm64`.

The last line should read `FormR is listening`. The container publishes no
port; it is only reachable over the `mycloud` network. It runs with a
read-only filesystem, no capabilities and no way to gain privileges: only the
`/data` volume is writable.

### 3. Proxy host in NPM

In NPM choose *Hosts → Proxy Hosts → Add Proxy Host*:

| Setting | Value |
| --- | --- |
| Domain Names | `forms.example.com` |
| Scheme | `http` |
| Forward Hostname / IP | `formr` |
| Forward Port | `8080` |
| Websockets Support | off |

On the SSL tab request a Let's Encrypt certificate and enable *Force SSL*.
`APP_URL` must be the same `https://` address, because the session cookie is
only sent over TLS when it is.

If uploads fail with status 413 although they are smaller than
`MAX_UPLOAD_SIZE_MB`, add `client_max_body_size 25m;` on the *Advanced* tab so
that the proxy accepts the same size as the app.

### 4. First steps in the interface

1. Open `APP_URL` and log in.
2. Under *Settings → Allowed origins* enter every website that will embed a
   form, one origin per line, for example `https://www.example.com`. Save.
3. Under *Forms* choose *New form*, add fields and save.
4. Use *Copy embed code* for your website or *Copy link* for the standalone
   page.
5. Under *Settings → Services* you can see which integrations are active and
   send yourself a test email or Telegram message.
6. Recommended: under *Settings → Two-factor authentication* scan the QR code
   with an authenticator app (Google Authenticator, Aegis, …) and confirm with
   the code it shows. Keep the backup codes it hands out; each lets you sign in
   once without the app.

## Embedding a form

The embed code is a native `<form>` with a small script, nothing else. Paste it
wherever the form should appear:

```html
<form data-formr="1a2b3c4d5e6f7a8b" action="https://forms.example.com/api/submit/1a2b3c4d5e6f7a8b" method="post" enctype="multipart/form-data">
  <!-- your fields -->
  <button type="submit">Send</button>
  <div data-formr-status role="status" aria-live="polite"></div>
</form>
<script>/* sends the form with fetch() and shows the success message */</script>
```

The script is what keeps the visitor on the page: the button is disabled while
the request runs, the fields are cleared and the form's *Success message*
appears under the form. There is no redirect. When the server refuses a
submission, every field at fault is marked, its own message appears right
under it, and the first of them receives the focus; the mark goes away as
soon as the field is changed. Without JavaScript the browser navigates to the
endpoint and shows the same answer as JSON.

The markup brings no styles of its own, so it fits the design of the page
around it. It uses a few helper classes you may style: `formr-required`, on the
asterisk that marks a mandatory field; `formr-hint`, on the line that explains
the mark; `formr-error`, on the message under a field the server refused; and
`formr-invalid`, on a group of radio buttons or checkboxes in that case. The
host page does not need to load anything from FormR.

Every form also has a standalone page at `APP_URL/f/<form id>`, which renders
the same form with Pico CSS and works on phones.

Rules of the submission endpoint (`POST /api/submit/<form id>`):

- Requests that carry an `Origin` header must come from an origin on the
  allowed list, otherwise they are refused with 403. The standalone page is
  always allowed.
- Requests without an `Origin` header, for example from `curl` or another
  server, are accepted and rate limited.
- Required fields are checked on the server, whatever the browser did.
- Every answer has a maximum length, set per field (see [Field
  types](#field-types)); a longer one is refused with a message under the
  field.
- A filled-in honeypot field gets a normal success answer, but nothing is
  saved.
- Too many requests from one IP address get 429 with a `Retry-After` header.
- A submission may carry at most 200 000 characters of answers, 100 parts and
  25 files, whatever the fields allow; anything beyond is refused with 413.

## Field types

| Type | What the visitor fills in | Settings |
| --- | --- | --- |
| Single line text | One line of text | Placeholder, maximum length |
| Email | An email address | Placeholder, maximum length |
| Number | A number | Placeholder |
| Multi line text | Several lines of text | Placeholder, maximum length |
| Checkbox | A single box, for a consent or similar | |
| Dropdown | One choice out of a list | Options |
| Radio buttons | One choice out of a list, every option visible | Options |
| Checkboxes | Any number of choices out of a list, none included | Options |
| Custom validation | One line of text that must match a regular expression | Regular expression, maximum length |
| File upload | One or more files; needs storage | Allow several files |

*Maximum length* bounds an answer in characters, in the browser (through the
`maxlength` attribute) and on the server. Leave it empty for the default,
1 000 characters for a single line and 20 000 for multi-line text; the most it
can be set to is 50 000.

Every field but *Checkboxes* can be *Required*: leaving every box of a group
unticked is an answer like any other. A mandatory field carries an asterisk
next to its label, and the form starts with a line that explains the mark, so
visitors see what is mandatory before they submit. The server checks every
answer again, whatever the browser did.

List options one per line; a comma may be part of an option. For *Checkboxes*,
the ticked options are stored, shown and exported as a single value joined by
`|`, such as `Rome, Italy|Paris, France`. An option of a checkbox group cannot
contain that character.

With *Custom validation* the whole answer has to match the expression, as with
the HTML `pattern` attribute: `[A-Z]{2}-\d{4}` accepts `AB-1234`, but neither
`AB-123` nor `XAB-1234`. The browser checks it where it can and names the
expected format in a tooltip; the server always checks it. Look-ahead and
back-references are not supported, and the expression may be at most 200
characters long. In browsers `\w` and `\d` match ASCII characters only, so
prefer `[A-Za-z]` and `[0-9]`.

## Notifications

Each form has its own recipients under *Notifications*: *Email recipients*
(addresses) and *Telegram chat IDs*. Separate several with commas or put each
on its own line, at most 10 of each. Leave both empty to collect submissions
in the interface only. A notification carries at most 1 000 characters of any
one answer, with the rest of the submission on its page.

A submission is always saved first and then delivered in the background, so a
slow or failing mail server never blocks visitors or loses data. The
submissions list shows the outcome for each:

| Status | Meaning |
| --- | --- |
| `sent` | Delivered to every recipient |
| `skipped: not configured` | The service has no variables set |
| `skipped: no recipients` | The form lists no recipients for it |
| `failed: …` | One or more recipients failed; the error follows |

The admin links in the messages point to `APP_URL/admin/submissions/<id>`.

### Email

Set `SMTP_HOST` and `MAIL_FROM`; the remaining `SMTP_*` variables are optional.
Without `SMTP_SECURE`, port 465 means implicit TLS and any other port means
STARTTLS. Set `SMTP_SECURE=true` or `false` to choose explicitly.

### Telegram

1. In Telegram, talk to [@BotFather](https://t.me/BotFather), send
   `/newbot` and copy the token you receive into `TELEGRAM_BOT_TOKEN`.
2. Open a chat with your new bot and press *Start* (or send any message). A bot
   cannot write to somebody who has never written to it.
3. Find the chat ID, in one of these ways:
   - Open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser and
     read `message.chat.id` from the newest message.
   - Ask a bot that reports the chat ID of a conversation, such as
     [@userinfobot](https://t.me/userinfobot). These are third-party bots.
4. Enter the ID under *Telegram chat IDs* on the form.

For a group, add the bot to the group, post a message in it and read the ID the
same way; group IDs are negative.

## File uploads

Uploads need an S3-compatible service: RustFS, MinIO, Amazon S3 or similar.
Create a bucket, then set these variables in `.env`:

```sh
S3_ENDPOINT_URL=https://files.example.com
S3_BUCKET_NAME=formr
S3_ACCESS_KEY=…
S3_SECRET_KEY=…
```

`S3_REGION` and `S3_FORCE_PATH_STYLE` have sensible defaults for self-hosted
services. While these are not set, forms offer no file fields and existing file
fields are shown disabled.

`S3_ENDPOINT_URL` has to be an address that the **admin's browser can open**:
the file links on a submission's page are signed URLs to that address, valid
for 15 minutes. Put the storage service behind NPM as well and make sure the
FormR container can reach that same address.

Files are stored as `forms/<form id>/<submission id>/<random>_<name>`. Deleting
a submission or a form in the interface removes its files from the storage
service as well. A download link saves the file to disk under its original
name; the browser never opens an upload, whatever its type.

## API

Programs and AI agents can do what the admin pages do with the allowed origins,
the forms and the submissions, through a JSON API under `APP_URL/api/v1`. It is
documented from the code that serves it, so the two cannot drift:

- `APP_URL/api/v1/openapi.json` is the OpenAPI 3.1 document. Point an agent at
  this address: it starts with what a caller needs to know (how to sign in, the
  one shape of every error, paging, the rate limit) and describes every call,
  with examples.
- `APP_URL/api/v1/docs` is the same, as Swagger UI: to read, and to try calls
  from the browser.

Both can be read without a key.

### Making a key

Under *Settings → API keys*, give the key a name, choose what it may do, and
enter the admin password:

- **Read-only** reads everything and changes nothing.
- **Full access** reads, changes and deletes everything, for good, exactly as
  the admin pages do.

The key is shown once, in the message at the top of the page; only its hash is
stored, so copy it there. A lost key is revoked and replaced. There can be 20
keys at once. Each is listed with its first characters, when it was made and
when it was last used, and revoking one takes effect with the next request.

### Calling the API

Send the key in every request:

```sh
curl -H "Authorization: Bearer $FORMR_KEY" https://forms.example.com/api/v1/forms
```

| Method and path (under `/api/v1`) | Does |
| --- | --- |
| `GET /services` | Check whether optional services (uploads, email, Telegram) are enabled |
| `GET`, `PUT`, `POST /origins` | Read the allowed origins, replace the list, or add one |
| `PUT`, `DELETE /origins/{origin}` | Change one origin, or stop allowing it |
| `GET`, `POST /forms` | List every form, or make one |
| `GET`, `PUT`, `PATCH`, `DELETE /forms/{form_id}` | Read one; replace it whole; change only its name, message or recipients; or delete it with its submissions and files |
| `GET /forms/{form_id}/submissions` | Page through what a form received, with `limit`, `offset`, `since` and `until` |
| `GET`, `DELETE /submissions/{submission_id}` | Read one, or delete it with its files |

A form comes back with the address of its page (`url`) and its embed code
(`embed_code`), so an agent can make a form and put it on a website in two
calls; the website's origin has to be allowed (see
[Embedding a form](#embedding-a-form)). A submission comes back with its
answers, by field name, and a link for every file, valid for 15 minutes.

A request that changes something answers with the object as it stands
afterwards. Every refusal has the same shape:

```json
{"error": "validation_failed", "message": "The form could not be saved.",
 "errors": ["Field 2 (Email): the label is required."]}
```

`error` is a stable name to go by (`unauthorized`, `invalid_key`,
`read_only_key`, `not_found`, `already_exists`, `validation_failed`,
`rate_limited`, …) and `errors` lists everything that was wrong, at once. A
read-only key gets `403 read_only_key` from anything that changes something.

A session cookie is never accepted by the API, and a key never opens the admin
pages: with a key, no other key can be made and nothing can be configured. A
key may make `API_RATE_LIMIT_PER_MINUTE` requests a minute; wrong keys are
counted per address, 30 a minute, and never towards the lockout of the login.
Every change made through the API is in the log with the key's name and first
characters, never the key itself.

## Configuration

All variables are read from the environment; blank values count as unset.

| Variable | Default | Description |
| --- | --- | --- |
| `APP_URL` | `http://localhost:8080` | Public origin, no path. Used for links and embed code |
| `APP_NAME` | `FormR` | Site name, shown in the navigation, in page titles and in test messages. At most 60 characters |
| `PORT` | `8080` | Listening port inside the container |
| `DATABASE_URL` | `sqlite:///data/forms.db?mode=rwc` | SQLite database |
| `ADMIN_USERNAME` | required | Login name |
| `ADMIN_PASSWORD` | required | Password of at least 12 characters, or an Argon2id hash starting with `$argon2` |
| `SESSION_SECRET` | random | Keys the security tokens of the admin pages. At least 32 characters |
| `MAX_UPLOAD_SIZE_MB` | `25` | Largest accepted request body |
| `RATE_LIMIT_PER_MINUTE` | `10` | Submissions per minute and IP address |
| `API_RATE_LIMIT_PER_MINUTE` | `120` | Requests per minute and API key; see [API](#api) |
| `TRUSTED_PROXIES` | private ranges | Proxies whose `X-Forwarded-For` and `X-Real-IP` are believed; see [Security](#security) |
| `RUST_LOG` | `info,tower_http=warn` | Log verbosity |
| `S3_ENDPOINT_URL` | unset | S3 service address; all four `S3_*` values are needed |
| `S3_BUCKET_NAME` | unset | Bucket for uploads |
| `S3_ACCESS_KEY` | unset | Access key |
| `S3_SECRET_KEY` | unset | Secret key |
| `S3_REGION` | `us-east-1` | Region name |
| `S3_FORCE_PATH_STYLE` | `true` | Address buckets as `<endpoint>/<bucket>` |
| `SMTP_HOST` | unset | Mail server; enables email |
| `SMTP_PORT` | `465` or `587` | Chosen to match `SMTP_SECURE` |
| `SMTP_SECURE` | by port | `true`: implicit TLS on 465; `false`: STARTTLS on 587 |
| `SMTP_USER` | unset | Username, together with `SMTP_PASSWORD` |
| `SMTP_PASSWORD` | unset | Password |
| `MAIL_FROM` | unset | Sender address, required for email |
| `MAIL_FROM_NAME` | unset | Sender name |
| `TELEGRAM_BOT_TOKEN` | unset | Bot token in the form `<digits>:<secret>` |

The app refuses to start with an explanation when a required variable is
missing or malformed. Partially configured services are switched off, and the
*Settings → Services* page shows which variables are still needed.

Without `SESSION_SECRET` a random secret is generated on every start. Logins
live in the database and survive restarts either way; with a changing secret,
a page left open from before a restart fails its next change until reloaded.

## Operations

**Backup.** Everything is in the `formr-data` volume. Stop the container first
so the copy is consistent:

```sh
docker compose stop formr
docker compose cp formr:/data ./formr-backup
docker compose start formr
```

**Update.** Take the new `compose.yaml` from the repository, or set the new tag
under `image` yourself, then run `docker compose up -d`. Compose pulls the
image if it is not present yet. Database migrations run automatically at
start.

**End sessions.** *Settings → Sessions* lists every login with its last use,
address and browser; end any one of them, or every other one at once. A
session ends by itself after 30 days, or after 14 days without being used.
Changing `ADMIN_PASSWORD` or `ADMIN_USERNAME` and restarting ends all of them.

**Store only a password hash.** Instead of the plain password in `.env`, keep
an Argon2id hash:

```sh
docker compose run --rm formr --hash-password
```

Put the printed hash into `ADMIN_PASSWORD`, single-quoted because it contains
`$`. FormR verifies a password against it with Argon2id. Only hashes made this
way, or by a tool that writes the same 32-byte Argon2id form, are accepted: a
value that starts like a hash but is damaged would otherwise lock you out
without a word, so the app refuses to start with it instead.

**Check that it is up.** `GET /healthz` answers `ok` when the server runs and
can reach its database, and 503 otherwise. The same question can be asked
from inside the container, which is what Compose does for its health check:

```sh
docker compose exec formr formr --healthcheck
```

**Building from source.** To run your own changes, build it under the tag
`compose.yaml` expects. Built on the target machine, the image matches that
machine's architecture:

```sh
docker build -t paluigi/formr:v0.2.0 .
docker compose up -d
```

## Security

**What is checked before anything is stored.** Every answer is checked against
its field: the shape of an email or a number, membership of a choice, the
whole value against the regular expression. An answer is bounded by its
field's maximum length, a submission by 200 000 characters, 100 parts and 25
files. Control characters are refused (line breaks are allowed in multi-line
text only), and so are parts named after fields the form does not have.
Values are stored through bound SQL parameters and rendered escaped, so
nothing a visitor types is ever read as code, markup or query.

**Uploads are inert.** A file is stored as an opaque download
(`application/octet-stream`, `Content-Disposition: attachment`), and the
signed link says the same: the browser saves it, whatever its name or the type
it was declared with. A visitor's HTML never runs on the storage service's
origin.

**Sessions.** A login is a row in the database; the browser holds a random
token of which only a hash is stored. The cookie is `HttpOnly` and
`SameSite=Lax`; over https it is `Secure` and carries the `__Host-` prefix, so
no other host, a sibling sub-domain included, can set or replace it. Sessions
can be ended one by one from *Settings → Sessions* (see
[Operations](#operations)).

**Two-factor authentication** is optional. Once it is on, the password only
opens a session as far as a page that asks for a six-digit code from an
authenticator app (RFC 6238: Google Authenticator, Aegis, …), or for one
of ten backup codes that are handed out once and stored hashed. The QR code is
drawn by FormR itself, so the secret is never sent to a third party. Accepted
time steps are recorded so a code cannot be replayed within the skew window.
That page gives up after ten minutes and five wrong codes a minute, and every
other device is asked for a code the next time it is used.

**API keys.** A key is 160 random bits behind a `formr_` prefix. Only its hash
is stored, and it is shown once, when it is made; making one asks for the admin
password again, under the login's rate limit. A key is either read-only or has
full access, and is looked up by its hash on every request, so revoking one
takes effect at once. Cookies are never accepted by the API and a key never
opens the admin pages, so a leaked key cannot make another key or change the
settings. Each key is rate limited on its own; wrong keys are counted per
address and never towards the lockout of the login. The documents that
describe the API need no key and are kept out of search engines; the Swagger UI
page loads everything from FormR itself, with its online validator switched
off, so nothing about an instance reaches a third party.

**The admin area.** Pages are served only to a session that gave its second
factor where one is required, refuse framing, and carry a strict Content
Security Policy with nothing inline. Every state-changing request must carry
its session's CSRF token, in a header for htmx or a hidden field for a plain
form, and must come from the app's own origin. Changing the two-factor
settings asks for the password again, under the login's rate limit; giving up
a set-up that was started but not confirmed asks for nothing but that token,
since its secret is not in use.

**Guessing.** The login allows 10 attempts a minute per address, and counts
the budget before it checks anything. 20 failures within 15 minutes, from any
addresses, lock the login for everyone for a minute, doubling up to 15 minutes
with each further lock. Second-factor codes get 5 attempts a minute. IPv6
addresses count by their /64 network.

**Proxies and addresses.** A visitor's address is read from `X-Forwarded-For`
(right-to-left, skipping trusted proxies) with a fallback to `X-Real-IP` only
when the connection comes from a trusted proxy: by default loopback, private,
link-local and shared-address ranges, which covers NPM on the same Docker
network, plus whatever `TRUSTED_PROXIES` lists. From anybody else the
connection's own address counts, so nobody can choose the address they are
rate-limited by.

**Passwords.** A plain `ADMIN_PASSWORD` needs at least 12 characters and may
not be a placeholder from the example files; it is compared in constant time.
An Argon2id hash is verified with Argon2id. The app checks all of this when
it starts, and says what is wrong instead of starting.

**Requests.** A request body may be at most `MAX_UPLOAD_SIZE_MB`, and 2 MB at
the API. A request that takes longer than 30 seconds is cut off (120 for
submissions and in the admin area), and no more than 8 submissions are handled
at once. Work that is
cut off while storing or removing files finishes that on its own, so nothing
is left behind.

**Response headers.** Every response carries a Content Security Policy,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`,
`Cross-Origin-Opener-Policy: same-origin`,
`Cross-Origin-Resource-Policy: same-origin` and a `Permissions-Policy` that
turns camera, microphone, geolocation and payment off. Over https,
`Strict-Transport-Security` asks for a year. The admin and sign-in pages, and
the API's documents, are kept out of search engines with
`X-Robots-Tag: noindex`, and `robots.txt` says the same; the standalone form
page and the Swagger UI page refuse framing as well.

**Container.** The app runs as an unprivileged user on a read-only filesystem
with every capability dropped and no way to gain privileges.

FormR is built for one administrator and a moderate volume of submissions. It
has no CAPTCHA, no user accounts for senders and no spam filtering beyond the
honeypot and the rate limit.

## Development

```sh
cargo build
cargo test
```

To run locally, set the same variables as in production:

```sh
ADMIN_USERNAME=admin ADMIN_PASSWORD=a-local-dev-password SESSION_SECRET=0123456789abcdef0123456789abcdef \
  DATABASE_URL=sqlite://forms.db?mode=rwc cargo run
```

The form page is at `http://localhost:8080`, the interface under `/admin`.
`cargo run -- --hash-password` prints a password hash. Templates and static
files are compiled into the binary, so a restart is needed after changing them.

**Cutting a release.** Bump `version` in `Cargo.toml`, publish the image under
both tags, and name the new version in `compose.yaml` and in this README:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t paluigi/formr:v0.2.0 -t paluigi/formr:latest --push .
```

On an amd64 machine the arm64 build runs under emulation and is slow. Docker's
build cache keeps the compiled dependencies of both platforms for the next
release.

Built with Rust, axum, askama, sqlx, htmx, Pico CSS, the AWS SDK for S3,
lettre, reqwest, rust_xlsxwriter and utoipa. Pico CSS and htmx are bundled in
the binary; `static/vendor/` lists their versions and licences. Swagger UI comes
bundled in the crate that serves it.

## Licence

MIT
