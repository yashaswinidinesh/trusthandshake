# TrustHandshake

Private deployment copy of the TrustHandshake enhancements to Oswaldo's [share-contact](https://gitlab.com/villatux/share-contact) project. The application source is from Yashaswini Dinesh's feature branch; see `SOURCE-COMMIT` for the source revision.

A Go and SQLite application for consent-based professional contact sharing, QR and NFC invitations, member identity, versioned grants, and authorization replay. The Railway service uses separate fictional demo data and persistent `/data` storage. The upstream GitLab repository remains the source of record.

## Deployment

Railway builds the included Dockerfile and checks `/healthz`. Runtime credentials belong in service variables, never in this repository. Email delivery requires separate secure SMTP configuration. Do not use real personal contact information in the trial environment.
