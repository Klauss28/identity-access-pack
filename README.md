# Identity and access pack

Single sign-on with a second factor on Keycloak, and the tools around it: a read-only access report, a Keycloak setup
that shows its plan before it changes anything, and an inventory workbook that follows Albania's cyber security law.

Everything runs on a made-up clinic, "Klinika Demo". The commands need Python 3.11 or newer and no other packages.
Written by Klaus Kaliaj.

## The live demo

```
python -m idpack demo --download
```

This starts Keycloak in Docker (also Docker inside WSL) and two small web applications next to it: Kartelat, the patient
files, and Faturimi, the billing. `--download` allows it to fetch the Keycloak image the first time (265 MB). You make up
two passwords, one for the administrator and one for the demo users. Then the command prints what to click.

What it shows:

- one sign-in for both applications, with OpenID Connect (authorization code flow, PKCE, state and nonce)
- a second factor that everyone has to set up at the first sign-in, with an authenticator app
- roles: reception sees the invoices but not the patient files
- one sign-out that ends the session in both applications

`python -m idpack demo --check` goes through the same sign-in without a person, in about a minute. It prints `ok` or
`failed` for each of the 8 steps. Everything listens on this computer only, and Ctrl+C removes the container.

## The tools

| Command | What it does |
|---|---|
| `python -m idpack report` | Who has access to what: unused accounts, administrators without MFA, generic accounts. Writes a page and two CSV files. Without options it uses the made-up clinic. |
| `python -m idpack keycloak --settings examples/klinika-demo.json --url URL --username NAME` | Sets up a realm from one file: password rules, second factor, roles, groups, applications, event log. It shows the plan and changes nothing without `--apply`. On an existing realm it keeps every setting that is already stricter. |
| `python -m idpack inventory new --org "Klinika Demo" --demo` | Makes an Excel workbook for the inventory of systems, their hosting, access and security measures. `inventory check FILE` lists the gaps, `inventory print FILE` makes a page to print. |

Each command explains its options with `--help`. Results go to the folder `out/`. Reports and workbooks come in English, or
in Albanian with `--lang sq`.

Passwords are typed or read from the environment, never given as options and never saved.

## Good to know

- The report reads Keycloak and Microsoft Entra ID, and changes nothing in either. The Keycloak side runs on Keycloak 26.8.4. The Entra side is written from Microsoft's documentation and has not run on a real tenant.
- What the report was not allowed to read is shown as unknown, with the reason, not as "no".
- Keycloak's built-in flow for a forgotten password signs a person in after the link in the mail, without asking for the
  second factor. The setup uses its own copy, which ends after the new password, so the normal sign-in follows.
- The workbook is a working template, not an official form. [docs/law.md](docs/law.md) lists the articles and measures it
  follows, with links to the official texts.

## Tests

```
pip install pytest
python -m pytest
```

The tests bring their own small Keycloak and Microsoft Graph stand-ins, so they need no server and no Docker.
`python -m idpack demo --check` is the test against a real Keycloak.

## Where things are

| Path | Content |
|---|---|
| `idpack/demo.py`, `demo_apps.py` | The live demo and its two applications |
| `idpack/keycloak.py` | Plan and setup of a realm |
| `idpack/report.py`, `sources.py` | The access report, and reading Keycloak and Entra |
| `idpack/inventory.py`, `measures.py`, `xlsx.py` | The workbook, the measures of decision 531, and reading and writing Excel files |
| `examples/klinika-demo.json` | The settings of the made-up clinic |

The fonts in `assets/fonts` are Red Hat's, under the SIL Open Font License.
