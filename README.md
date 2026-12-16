# sling

All the code here is written by AI (Claude Code) and has not been reviewed.

A fake Ping Identity cloud tenant (PingOne Advanced Identity Cloud, formerly ForgeRock Identity
Cloud), running locally on one port.

It serves the URLs of the real tenant: login journeys, OAuth2 and OIDC tokens, IDM users,
environment variables and secrets. Point a service, a Lambda or a browser at its base URL.
Mails, SMS and one-time codes are not sent; they go to an outbox you can read.

It runs a fr-config-manager folder or a Frodo export. Not everything of the real tenant is there:
`bb coverage <dir>` shows what of your configuration runs.

## What you need

- Java 21 or newer, the Clojure CLI and bb
- Podman, only for the container image and the HR database fixture

On a Mac:

    brew install --cask temurin@21
    brew install clojure/tools/clojure borkdude/brew/babashka

## Run your fr-config-manager folder

The folder is the one that holds `realms/`. It is only read, never written.

1. See what runs, without starting anything:

       bb coverage <env folder>

   Each journey and IDM script line starts with `RUNS` or `FAIL`, and failing journeys are
   repeated under the journey count. `RUNS` means nothing is missing that this check can see, not
   that the journey works. The end of the output counts what the failing IDM scripts need and lists
   the values it did not find. `${NAME}` and `${BASE64:NAME}` in the ESV and OAuth2 client files are
   filled from the folder's `.env` or from the environment, as `fr-config-push` does it: give it the
   values your push gets.

2. Write `users.edn`. A config folder holds no users:

   ```clojure
   {:users {"me" {:password "me-pw" :attrs {"mail" ["me@example.test"]}}}  ; add :realm "bravo" for that realm
    :esv {"esv.name.of.tenant.url" "http://localhost:8080"}                 ; an ESV that holds the tenant's address
    :passthrough ["https://dev.example.test/"]                              ; outside calls that may really be made
    :http [{:match "https://risk.example.test/*"                            ; canned answers for the others
            :response {:status 200 :body {:score 12}}}]
    :clients {"my-spa" {:clientType "Public" :redirectUris ["http://localhost:4200"]}} ; a local callback
    :login-origin "http://localhost:4200"}                                  ; your own login UI, run locally
   ```

   Leave out what you do not need. An outside call that matches neither `:passthrough` nor `:http`
   gets a 599.

3. Start:

       bb serve --fr-config <env folder> --services users.edn --public-url http://localhost:8080

4. Open `http://localhost:8080/am/XUI/?realm=/alpha&authIndexType=service&authIndexValue=<journey>`.

## The debug page

`http://localhost:8080/sling/ui`, while `bb serve` runs.

- **Runs**: what each request did, live. Filter it, click a line to open it, double click a value
  that was missing to set it. Under a journey step: run it again, with other state or with the
  failing node made to say something else, draw it, or save the sign-in as a test.
- **Journeys**: the journey drawn, the way a run went in green.
- **Values**: double click an ESV to change it. No restart.
- **Calls**: per start of a URL: call the real service, refuse, send it to another address, or give
  a fake answer. "keep this answer" on a seen call turns it into the fake.
- **Users** and **Sessions**: add and change test users, sign in as one, see sessions and token
  claims.
- **Mail**: the codes and links the journeys sent.
- **Search**: where a value, an ESV name or a script id is used.
- **Check**: the `bb coverage` lists.

Changes go to `local/overrides.edn`, which git ignores. A saved script or config file is picked up
by itself. A change to the code needs a restart.

## Saved sign-ins

"save as test" writes `local/tests/<name>.edn`, with what was typed, passwords included. Run them
all again, with the same options as `bb serve`:

    bb replay --fr-config <env folder> --services users.edn --public-url http://localhost:8080

Each prints `PASS`, or `FAIL` with the first node that went another way.

## Breakpoints

`bb serve` opens a JavaScript debugger on port 9229. In IntelliJ IDEA Ultimate: Run > Edit
Configurations > + > Attach to Node.js/Chrome, port 9229, then Debug. Open a script's `.js` file
from the config folder, click in the margin, sign in. `--debug <port>` picks another port,
`--debug 0` turns it off.

For a REPL, connect to the nREPL port printed at start and `(require '[sling.dev :refer :all])`.

## A browser app with a dev proxy

If the app's dev server sends `/am` to a mock server, point those proxy entries at
`http://127.0.0.1:8080` and leave the other entries on the mock. Start sling with the app's own
address as `--public-url`, for example `http://localhost:4200`.

If the app reads the tenant's address from a config file of its own, put `http://localhost:8080`
there and use that as `--public-url`.

## Start

    bb serve                          # http://127.0.0.1:8080, the tenant in tenant/
    bb serve 8090                     # on another port
    bb serve --fr-config <env folder> # a fr-config-manager folder
    bb serve --frodo <export-dir>     # a Frodo export of a real tenant

More options: `--services <edn>`, `--overrides <edn>`, `--debug <port>`, `--realm alpha,bravo`,
`--modules oauth,idm` (only some parts),
`--bind 0.0.0.0 --public-url <url>` (for containers), `--token-format jwt|opaque`,
`--write true` (changes go back into the Frodo export files).

## What it serves

| part     | URLs |
|----------|------|
| journeys | `/am/json/realms/.../authenticate`, the trees, nodes and scripts |
| oauth    | `/am/oauth2/...` |
| idm      | `/openidm/managed/...`, endpoints, connectors, recon, config |
| am       | server info, sessions, the login page, `/am/UI/Logout`, `/sling/outbox` (mails, SMS, codes, resume links), `/sling/sync` |
| esv      | `/environment/variables`, `/environment/secrets` |

A call into a part that is off answers 404 with the name of the part. `X-Sling-Debug: true` on
`/authenticate` returns the reason and the trace of the nodes.

## Other commands

    bb test                  # the tests
    bb demo                  # the test fr-config folder in the browser
    bb image                 # container image localhost/sling:<VERSION>
    bb coverage <dir>        # what of a configuration runs here, and what blocks the rest
    bb replay ...            # run the saved sign-ins again
    bb deploy --base URL --token T [--dry-run]    # put tenant/ onto a tenant API
    bb login --base URL --user U --password P     # log in like a client would
    bb hrdb:up / bb hrdb:down                     # the HR database (Postgres in Podman)

## What it does on your machine

- Listens on 127.0.0.1 (unless you pass `--bind`).
- `bb serve` also opens the script debugger (port 9229) and an nREPL (a free port, printed, and
  written to `.nrepl-port` if there is none), both on 127.0.0.1 only. Either one lets a program on
  your machine run code in it.
- The debug page shows secrets and changes values. It and its `/sling/api` answer only this
  machine, as localhost. The rest of the fake tenant is as open as a test tenant: the outbox
  (`/sling/outbox`) needs no token, and the dev token `local-dev` reads and writes ESVs. Do not
  `--bind` it to a network you do not trust.
- Reads the tenant from `tenant/`, a fr-config-manager folder or a Frodo export. With `tenant/`,
  journeys, nodes and scripts changed through the API are written back, so `git diff` shows them.
  Other changes stay in memory.
- Journeys and endpoints call out only to the URLs in `:passthrough`. A connector's scripts are
  not limited by it: they reach whatever they are written to reach, a database or a service.
- `bb deploy` and `bb login` call the URL you give them.
- Downloads: the first run gets the dependencies from Maven Central and Clojars, `bb image` and
  `bb hrdb:up` pull images from Docker Hub.
