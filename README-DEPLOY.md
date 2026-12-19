# TrustHandshake — temporary Railway deployment

Application Go source and embedded web assets are taken from the feature/trusthandshake-foundation source snapshot at the commit listed in SOURCE-COMMIT. The Dockerfile, bootstrap, and Railway settings are deployment-only additions. They initialize an empty persistent /data volume with fictional details and execute the app as nonroot. No copied database, personal contact config, or deployment credential is included.

From your Mac terminal (after extracting this archive):

```sh
brew install railway
cd ~/Downloads/TrustHandshake-Railway
railway up --project 39a52cb5-13f8-4725-a253-f6f7414e6111 --environment d397bbe3-963c-477f-b6d8-250ca5a972a6 --service 5d653b1f-b340-4ab9-b46e-0e458d2b11b9
```

If the CLI requests authentication, sign in to the Railway account that owns the TrustHandshake project; never send passwords or tokens in chat. The service, mounted volume, domain, and runtime variables are already configured in that account.

Once the deployment is successful, open https://trusthandshake-production.up.railway.app/share and create a demo account. Use fictional information only. Email delivery requires separate SMTP configuration. Do not migrate any existing production contact data to this trial server.

Health check: /healthz. Persistent database: /data. Public origin: HTTPS Railway domain. The Railway account's usage and trial limits apply. No paid subscription is required for this trial deployment.
