package handlers

// Existing tag management remains independent of the versioned grants. The
// fixed URL and handout/switch/deactivate actions are intentionally retained.
const rfidAdminHTML = pageStart + `<title>NFC &amp; RFID tags · TrustHandshake</title>` + themeHTML + `</head><body>` + shellStart + `
<div class="topbar">Workspace / NFC &amp; RFID tags</div>
<header class="page-heading"><h1>NFC &amp; RFID tags</h1><p class="sub">Manage fixed sticker URLs, assign a card to the next person, and deactivate existing handouts.</p></header>
{{if .Message}}<div class="notice" role="status">{{.Message}}</div>{{end}}
<div class="grid"><div class="stack"><section class="panel"><h2>Create a sticker tag</h2><p class="sub">Each physical sticker uses a stable URL. Only its active handout changes.</p>
<form method="POST" action="/admin/tags">
<div class="field"><label for="tagid">Tag path</label><input type="text" id="tagid" name="id" placeholder="rfid-contact" required pattern="[a-z0-9][a-z0-9-]{2,39}"><p class="sub" style="margin-top:6px">3–40 lowercase letters, digits or hyphens.</p></div>
<div class="field"><label for="taglabel">Label (optional)</label><input type="text" id="taglabel" name="label" placeholder="e.g. Conference NFC sticker"></div>
<div class="actions"><button type="submit" class="button block">Create tag</button></div></form></section>
<section class="panel"><h2>How it works</h2><div class="hint-box">These existing tags use the classic handout rules. Switching to a new person closes the previous handout. They are not yet bound to recipient-specific, versioned grants.</div></section></div>
<div class="stack"><section class="panel"><h2>Assigned tags</h2><p class="sub">Activate or deactivate the contact displayed by a sticker.</p></section>
{{range .Tags}}<section class="panel">
<div class="status-header"><div><h2>{{if .Tag.Label}}{{.Tag.Label}}{{else}}NFC sticker{{end}}</h2><p class="mono">{{.Tag.ID}}</p></div>{{if .Active}}<span class="pill">Active</span>{{else}}<span class="pill" data-state="empty">Empty</span>{{end}}</div>
<span class="tag-url mono">{{$.BaseURL}}/t/{{.Tag.ID}}</span>
<div class="field">{{if .Active}}<p><strong>{{if .Active.RecipientName}}{{.Active.RecipientName}}{{else}}Unnamed recipient{{end}}</strong></p><p class="sub">{{.ActiveText}} · {{.Scans}} scan{{if ne .Scans 1}}s{{end}}</p>{{else}}<p class="sub">{{.ActiveText}}</p>{{end}}</div>
<form method="POST" action="/admin/tags/{{.Tag.ID}}/handouts"><div class="field"><label for="r-{{.Tag.ID}}">Hand to next person</label><input type="text" id="r-{{.Tag.ID}}" name="recipient" placeholder="Recipient name" required></div><div class="actions"><button type="submit" class="button">Switch recipient</button></div></form>
<div class="line"></div><form method="POST" action="/admin/tags/{{.Tag.ID}}/deactivate"><button type="submit" class="button danger">Deactivate tag</button></form>
</section>{{else}}<section class="panel"><div class="empty">No tags yet. Create a sticker tag to get started.</div></section>{{end}}
</div></div>` + shellEnd
