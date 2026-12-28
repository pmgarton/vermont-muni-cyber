# Municipal Cybersecurity Dashboard (prototype)

A prototype web app that turns public cybersecurity advisories into a short,
plain-language list for small-town staff who have no IT department.

**Status:** working prototype. This is not an official State of Vermont service,
and nothing here should be relied on for security decisions.

## What it does

1. Pulls public advisories: the CISA Known Exploited Vulnerabilities catalog,
   Microsoft's monthly security updates, Cisco, Fortinet and Palo Alto Networks
   security advisories, and MS-ISAC public advisories. For a few CVEs that no
   source scores, it looks up the score at NIST NVD.
2. Merges records that describe the same flaw, using the CVE number.
3. Matches each advisory to every kind of equipment and maker it names, using a
   generic device catalogue (`prototype/device_catalogue.json`), keeps those that
   pass a fixed keep rule, and ranks them. Items count for 45 days, and flaws
   known to be used in attacks for 90, from the day they were published or added
   to the CISA catalog. Microsoft's fixes are grouped by product family and month.
   Flaws that only CISA reports, with no Microsoft or vendor advisory, are grouped
   when it added them for one product on one day.
4. Asks a language model to write each kept item as a plain-language notice with a
   technical section for the town's IT vendor. Every model request is stored.
5. Shows one page with three steps:
   - **Assessment:** 19 plain-language questions, and one follow-up, based on the State's 14
     cybersecurity pillars.
   - **Your next steps:** a level from 0 to 3 for each pillar and up to five
     actions to take first, worked out by fixed rules in the browser.
   - **Current bulletins:** a Basic view (red, yellow and green action items for
     each kind of equipment) and an Advanced view (every bulletin in full).
     Viewers can choose the equipment their office uses.
6. Explains its methods, sources and live checks on a separate page
   (`/how-it-works`).

Assessment answers and equipment choices are never sent to the server. They are
stored in the browser only if the viewer asks. The questions, level mapping and
effort estimates are drafts that the State has not confirmed.

Known limit: Palo Alto Networks bulletins about flaws in other companies'
software may not appear under firewalls, because its public feed does not say
which of its products they affect.

Known limit: the makers' public lists hold only their newest entries and may not
go back 90 days, so an attacked flaw that only the maker reported could be missing.

Only public sources are used; none needs an account or key. The app holds no
town-specific or non-public data.

## Technology

- Python (Flask, gunicorn), packaged as a container and run on Azure Container Apps
- Azure SQL Database (serverless, Microsoft Entra authentication only)
- A Claude model deployed in Microsoft Foundry
- The app reaches the database and the model with its managed identity: no
  passwords or keys in the code, the image or the configuration
- The page sets a Content-Security-Policy: only its own scripts may run, and
  it may not connect anywhere or submit forms

A one-page diagram of the Azure resources, how information moves between them, and
the code files is in [docs/Azure_and_Code_Resources.pdf](docs/Azure_and_Code_Resources.pdf).

## Repository layout

- `prototype/app.py`: the web page
- `prototype/pillars.json`: assessment questions, levels, next steps and draft estimates
- `prototype/static/`: styles and the scripts that run in the viewer's browser, with no network
  requests: `steps.js` (the three steps), `assessment.js` (questions and next steps), `easy.js`
  (Basic view of the bulletins) and `panel.js` (equipment choices and the Advanced view)
- `prototype/feeds.py`: CISA and Microsoft feed readers
- `prototype/vendor_feeds.py`: Cisco, Fortinet, Palo Alto Networks, MS-ISAC and NVD readers
- `prototype/screening.py`: matching across sources, the device catalogue, the keep rule and ranking
- `prototype/cards.py`: the prompt and the model call for each notice
- `prototype/refresh.py`: the refresh run, started by an operator
- `prototype/sql/`: table scripts, run by an administrator in order
- `prototype/device_catalogue.json`: kinds of equipment, makers, matching rules and presets
- `prototype/db_setup.py`: one-time database setup for the app's managed identity
- `prototype/Dockerfile`, `prototype/requirements.txt`: the container image and its Python packages
- `docs/Azure_and_Code_Resources.pdf`: one-page diagram of the Azure resources and the code

## Refresh

A refresh is started from the command line, never from the page. It runs in the
background inside the container, so a dropped connection does not stop it. Keep the
app awake (minimum one replica) until the log says it has finished:

```bash
az containerapp update -n <app> -g <resource-group> --min-replicas 1 -o none
az containerapp exec -n <app> -g <resource-group> --command "python refresh.py --detach"
az containerapp exec -n <app> -g <resource-group> --command "python refresh.py --log"
az containerapp update -n <app> -g <resource-group> --min-replicas 0 -o none
```

A refresh takes roughly 10 to 12 minutes before the AI writing starts. Most of that
is waiting between downloads, because some sites ask automated readers to go slowly.

Only one refresh runs at a time: a second start is refused while another that
began in the last 90 minutes has not finished. The command returns 0 only when the
new bulletins were published (1: failed, 3: another refresh is running, 4: finished
without publishing, as with `--no-cards`).

Other options: `--screen-only` re-screens stored advisories without downloading
(for example after editing the catalogue); `--no-cards` stops before calling the model.

### As a Container Apps job (not set up yet)

The same image can run the refresh as an Azure Container Apps job with the command
`python refresh.py`. A job starts its own container and ends by itself, so nothing
has to be kept awake and no terminal has to stay open. It is meant to be started by
hand at first. The page still cannot start it. It needs its own managed identity,
with the same rights as the app's, no automatic retries, and a time limit of at most
90 minutes.

## License

Not yet licensed. All rights reserved until a license is added.
