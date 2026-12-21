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
3. Keeps the items relevant to a generic small-town technology profile
   (`prototype/town_profile.json`) that pass a fixed keep rule, and ranks them.
4. Asks a language model to write each kept item as a plain-language notice with a
   technical section for the town's IT vendor. Every model request is stored.
5. Shows the notices, the screening decisions and the feed status on one page.

Only public sources are used; none needs an account or key. The app holds no
town-specific or non-public data.

## Technology

- Python (Flask, gunicorn), packaged as a container and run on Azure Container Apps
- Azure SQL Database (serverless, Microsoft Entra authentication only)
- A Claude model deployed in Microsoft Foundry
- The app reaches the database and the model with its managed identity: no
  passwords or keys in the code, the image or the configuration

## Repository layout

- `prototype/app.py`: the web page
- `prototype/feeds.py`: CISA and Microsoft feed readers
- `prototype/vendor_feeds.py`: Cisco, Fortinet, Palo Alto Networks, MS-ISAC and NVD readers
- `prototype/screening.py`: matching across sources, the town profile and the keep rule
- `prototype/cards.py`: the prompt and the model call for each notice
- `prototype/refresh.py`: the refresh run, started by an operator
- `prototype/sql/`: table scripts, run by an administrator in order
- `prototype/town_profile.json`: the generic town profile

## Refresh

A refresh is started from the command line, never from the page:

```bash
az containerapp exec -n <app> -g <resource-group> --command "python refresh.py"
```

## License

Not yet licensed. All rights reserved until a license is added.
