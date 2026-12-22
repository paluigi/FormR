# FormR

Simple forms, embeddable.

FormR is a self-hosted form backend with a small builder. You create forms in
a web interface, embed them on any website or share them as standalone pages,
and receive every submission by email and Telegram. One admin user, one Docker
container, one SQLite file.

- One static binary, SQLite with automatic migrations, no Node build step
- Field types: text, email, number, textarea, checkbox, select, file
- Embed code is a plain, unstyled HTML snippet that inherits the host page's CSS
- A standalone page per form (responsive, Pico CSS) for sharing by link
- Notifications by email (SMTP) and Telegram, with recipients per form and a
  delivery status per submission
- File uploads to S3-compatible storage (RustFS, MinIO, Amazon S3)
- Submissions viewer and Excel export
- Allowed origins, honeypot, per-IP rate limit and body size limit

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
| `ADMIN_PASSWORD` | Login password, or an Argon2id hash (see [Operations](#operations)) |
| `SESSION_SECRET` | Random string of at least 32 characters: `openssl rand -hex 32` |

Keep the file next to `compose.yaml`; Compose reads it automatically. Never
commit it. Values that contain a `$` must be single-quoted, otherwise Compose
reads the `$` as a variable reference.

### 2. Start

```sh
docker compose up -d
docker compose logs -f formr
```

Compose pulls the image from Docker Hub on the first start. `compose.yaml`
pins one release, `v0.1.0`, so a new deployment gets exactly what was tested;
`latest` follows the newest release. The published image covers `linux/amd64`
and `linux/arm64`.

The last line should read `FormR is listening`. The container publishes no
port; it is only reachable over the `mycloud` network.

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
appears under the form. There is no redirect. Without JavaScript the browser
navigates to the endpoint and shows the same answer as JSON.

The markup carries no classes and no styles, so it fits the design of the page
around it. The host page does not need to load anything from FormR.

Every form also has a standalone page at `APP_URL/f/<form id>`, which renders
the same form with Pico CSS and works on phones.

Rules of the submission endpoint (`POST /api/submit/<form id>`):

- Requests that carry an `Origin` header must come from an origin on the
  allowed list, otherwise they are refused with 403. The standalone page is
  always allowed.
- Requests without an `Origin` header, for example from `curl` or another
  server, are accepted and rate limited.
- Required fields are checked on the server, whatever the browser did.
- A filled-in honeypot field gets a normal success answer, but nothing is
  saved.
- Too many requests from one IP address get 429 with a `Retry-After` header.

## Notifications

Each form has its own recipients under *Notifications*: *Email recipients*
(addresses) and *Telegram chat IDs*. Separate several with commas or put each
on its own line. Leave both empty to collect submissions in the interface only.

A submission is always saved first and then delivered, so a failing mail
server never loses it. The submissions list shows the outcome for each:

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
a submission or a form in the interface removes the database entry, not the
files; remove those in the storage service when you no longer need them.

## Configuration

All variables are read from the environment; blank values count as unset.

| Variable | Default | Description |
| --- | --- | --- |
| `APP_URL` | `http://localhost:8080` | Public origin, no path. Used for links and embed code |
| `PORT` | `8080` | Listening port inside the container |
| `DATABASE_URL` | `sqlite:///data/forms.db?mode=rwc` | SQLite database |
| `ADMIN_USERNAME` | required | Login name |
| `ADMIN_PASSWORD` | required | Password, or Argon2id hash starting with `$argon2` |
| `SESSION_SECRET` | random | Signs the session cookie. At least 32 characters |
| `MAX_UPLOAD_SIZE_MB` | `25` | Largest accepted request body |
| `RATE_LIMIT_PER_MINUTE` | `10` | Submissions per minute and IP address |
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

Without `SESSION_SECRET` a random secret is generated on every start and you
are logged out after each restart.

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

**Log everybody out.** Change `SESSION_SECRET` and restart. Sessions are valid
for 30 days and cannot be revoked one by one.

**Store only a password hash.** Instead of the plain password in `.env`, keep
an Argon2id hash:

```sh
docker compose run --rm formr --hash-password
```

Put the printed hash into `ADMIN_PASSWORD`, single-quoted because it contains
`$`. FormR verifies both forms of the value in constant time.

**Building from source.** To run your own changes, build it under the tag
`compose.yaml` expects. Built on the target machine, the image matches that
machine's architecture:

```sh
docker build -t paluigi/formr:v0.1.0 .
docker compose up -d
```

## Security

- The session cookie is `HttpOnly` and `SameSite=Lax`, and `Secure` when
  `APP_URL` is `https`.
- The admin pages are only served to a signed-in browser, reject framing and
  send a strict Content Security Policy. State-changing requests must come
  from the app's own origin.
- Login allows 10 attempts per minute and IP address, independently of the
  submission limit.
- The visitor's IP address is taken from `X-Real-IP` or the first entry of
  `X-Forwarded-For`. These headers can be forged by whoever connects directly,
  which is why the container should stay unreachable except through the proxy.
- Uploaded files are never served by FormR itself; the browser fetches them
  from the storage service through short-lived signed URLs.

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
ADMIN_USERNAME=admin ADMIN_PASSWORD=secret SESSION_SECRET=0123456789abcdef0123456789abcdef \
  DATABASE_URL=sqlite://forms.db?mode=rwc cargo run
```

The form page is at `http://localhost:8080`, the interface under `/admin`.
`cargo run -- --hash-password` prints a password hash. Templates and static
files are compiled into the binary, so a restart is needed after changing them.

**Cutting a release.** Bump `version` in `Cargo.toml`, publish the image under
both tags, and name the new version in `compose.yaml` and in this README:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  -t paluigi/formr:v0.1.0 -t paluigi/formr:latest --push .
```

On an amd64 machine the arm64 build runs under emulation and is slow. Docker's
build cache keeps the compiled dependencies of both platforms for the next
release.

Built with Rust, axum, askama, sqlx, htmx, Pico CSS, the AWS SDK for S3,
lettre, reqwest and rust_xlsxwriter. Pico CSS and htmx are bundled in the
binary; `static/vendor/` lists their versions and licences.

## Licence

MIT
