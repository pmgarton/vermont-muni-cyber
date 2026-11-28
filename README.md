# Vermont Municipal Cybersecurity Assistant (prototype)

A prototype web app that turns public cybersecurity advisories into a short,
plain-language list for small-town staff who have no IT department.

**Status:** early prototype. Step 1 of 5: a single page deployed to Azure.
This is not an official State of Vermont service, and nothing here should be relied on
for security decisions.

## What it will do

1. Pull public advisories (starting with the CISA Known Exploited Vulnerabilities
   catalog and Microsoft's security updates).
2. Merge records that describe the same flaw, using the CVE number.
3. Keep the items relevant to a generic small-town technology profile.
4. Use a language model to write a plain-language summary and a suggested next step.
5. Show the results as cards, each linking to the original source.

Only publicly released sources are used. The app holds no town-specific or
non-public data.

## Technology

- Python (Flask), packaged as a container and run on Azure Container Apps
- Azure SQL Database
- A language model deployed in Microsoft Foundry
- Managed identity and Microsoft Entra ID sign-in (no passwords in code)

## Repository layout

- `prototype/`: the web app (`app.py`, `requirements.txt`, `Dockerfile`)

## Run locally

```bash
conda create -n vt-muni-cyber python=3.12
conda activate vt-muni-cyber
pip install -r prototype/requirements.txt
python prototype/app.py
```

Then open http://localhost:8000.

## License

Not yet licensed. All rights reserved until a license is added.
