"""Opt-in browser smoke test for the independent Railway demonstration.

No genuine personal data, secrets in source, screenshots, or credential artifacts.
Random synthetic account passphrases stay in a private ephemeral runner file only.
A real phone-camera or physical NFC tap cannot be verified by browser emulation.
"""
import json
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright, expect

ORIGIN = "https://trusthandshake-production.up.railway.app"
STATE = Path(os.environ["RUNNER_TEMP"]) / "trusthandshake-browser-persistence.json"
PHONE = "SYNTHETIC-CONTROLLED-PHONE"


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def persist(state):
    fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f)


def nav(page, key):
    page.locator(f'nav.nav button[data-action="nav:{key}"]').click()


def account(page, handle, password, signup=True):
    if signup:
        page.get_by_role("button", name="Create an account", exact=True).click()
    page.locator("#handle").fill(handle)
    page.locator("#password").fill(password)
    page.locator("#auth-form button[type=submit]").click()


def heading(page, name):
    expect(page.get_by_role("heading", name=name, exact=True)).to_be_visible(timeout=20_000)


def notice(page, text):
    expect(page.get_by_role("status")).to_contain_text(text, timeout=20_000)


def mobile_width(page, step):
    box = page.evaluate("() => ({viewport: innerWidth, documentWidth: document.documentElement.scrollWidth})")
    require(box["documentWidth"] <= box["viewport"] + 2, f"Horizontal overflow in mobile {step}")
    print(f"PASS: mobile {step} layout fits viewport ({box['viewport']} CSS px)", flush=True)


def api(page, endpoint, body):
    # Playwright fetches as the synthetic account's own isolated browser session.
    return page.request.post(ORIGIN+"/trust/members/api/"+endpoint,
                             data=body,
                             headers={"X-Trust-Request":"1","Origin":ORIGIN})


def browser_flow():
    suffix = secrets.token_hex(6)
    owner = {"handle": "ui-owner-"+suffix, "password": secrets.token_urlsafe(32)}
    peer = {"handle": "ui-peer-"+suffix, "password": secrets.token_urlsafe(32)}
    marker = "Synthetic persistence marker "+suffix
    stage = "start browser"
    browser = desk = phone = None
    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=True)
            desk = browser.new_context(viewport={"width":1280,"height":900})
            phone = browser.new_context(**pw.devices["iPhone 13"])
            owner_page, peer_page = desk.new_page(), phone.new_page()
            owner_page.set_default_timeout(15_000)
            peer_page.set_default_timeout(15_000)
            stage = "desktop account registration"
            owner_page.goto(ORIGIN+"/share", wait_until="domcontentloaded")
            heading(owner_page,"Welcome back")
            account(owner_page,owner["handle"],owner["password"])
            heading(owner_page,"Your networking workspace")
            print("PASS: desktop registration into actual member workspace", flush=True)
            stage = "owner profile"
            nav(owner_page, "profile")
            heading(owner_page,"My profile")
            owner_page.locator("#p-name").fill(marker)
            owner_page.locator("#p-phone").fill(PHONE)
            owner_page.locator("#p-title").fill("Synthetic developer")
            owner_page.get_by_role("button",name="Save profile",exact=True).click()
            notice(owner_page,"Profile saved.")
            stage = "generate QR"
            nav(owner_page,"share")
            heading(owner_page,"Create an invitation")
            owner_page.locator('#invite-form input[value="phone"]').check()
            owner_page.locator("#ttl").select_option("1")
            owner_page.get_by_role("button",name="Generate invitation",exact=True).click()
            expect(owner_page.get_by_alt_text("Invitation QR code")).to_be_visible(timeout=20_000)
            owner_page.wait_for_function("() => {const e = document.querySelector('.qrbox img'); return e && e.complete && e.naturalWidth > 0}")
            invitation = owner_page.locator(".qrbox .link").inner_text().strip()
            proof = owner_page.locator(".pairing-secret strong").inner_text().strip()
            parsed = urlparse(invitation)
            require(parsed.scheme == "https" and parsed.netloc == urlparse(ORIGIN).netloc
                    and parsed.path.startswith("/trust/members/join/") and proof not in invitation,
                    "QR invitation must be an opaque HTTPS link")
            stage = "mobile recipient registration"
            peer_page.goto(invitation,wait_until="domcontentloaded")
            heading(peer_page,"Welcome back")
            mobile_width(peer_page,"login")
            account(peer_page,peer["handle"],peer["password"])
            heading(peer_page,"Accept a connection")
            mobile_width(peer_page,"invitation")
            peer_page.locator("#join-code").fill(proof)
            peer_page.get_by_role("button",name="Verify & request",exact=True).click()
            heading(peer_page,"Incoming connections")
            peer_page.get_by_role("button",name="View current profile",exact=True).click()
            expect(peer_page.get_by_text("Awaiting the owner's approval.",exact=True)).to_be_visible(timeout=20_000)
            expect(peer_page.get_by_text(PHONE,exact=True)).to_have_count(0)
            print("PASS: independent emulated-mobile account and approval gate", flush=True)
            stage = "desktop approval, mobile current view"
            owner_page.goto(ORIGIN+"/share?view=outgoing",wait_until="domcontentloaded")
            heading(owner_page,"Outgoing connections")
            owner_page.get_by_role("button",name="Approve",exact=True).click()
            notice(owner_page,"Connection updated.")
            peer_page.get_by_role("button",name="Refresh authorized view",exact=True).click()
            expect(peer_page.get_by_text(PHONE,exact=True)).to_be_visible(timeout=20_000)
            mobile_width(peer_page,"authorized profile")
            print("PASS: desktop owner approval releases only approved data to mobile recipient", flush=True)
            stage = "permission reduction"
            owner_page.get_by_role("button",name="Reduce permissions",exact=True).click()
            owner_page.locator('#grant-form input[value="phone"]').uncheck()
            owner_page.get_by_role("button",name="Save version",exact=True).click()
            notice(owner_page,"Grant version updated.")
            peer_page.get_by_role("button",name="Refresh authorized view",exact=True).click()
            expect(peer_page.get_by_text(PHONE,exact=True)).to_have_count(0,timeout=20_000)
            expect(peer_page.get_by_text("Grant v2 · active",exact=True)).to_be_visible()
            stage = "authorization replay"
            nav(owner_page,"audit")
            heading(owner_page,"Authorization replay")
            rows=owner_page.locator("tbody tr").filter(has_text="Phone").filter(has_text="v1").filter(has_text="v2")
            require(rows.count()>0,"no phone replay row linked version 1 to version 2")
            require(any("allow" in x.lower() and "deny" in x.lower() for x in rows.all_inner_texts()),"replay did not compare historical allow with current deny")
            print("PASS: permission reduction, new grant version, authorization replay and mobile refresh", flush=True)
            stage = "revoke"
            nav(owner_page,"outgoing")
            owner_page.get_by_role("button",name="Revoke",exact=True).click()
            notice(owner_page,"Future access revoked.")
            peer_page.get_by_role("button",name="Refresh authorized view",exact=True).click()
            expect(peer_page.get_by_text("Access is no longer available.",exact=True)).to_be_visible(timeout=20_000)
            expect(peer_page.get_by_text(PHONE,exact=True)).to_have_count(0)
            print("PASS: revocation blocks subsequent mobile view", flush=True)
            stage = "NFC workspace layout"
            nav(peer_page,"tags")
            heading(peer_page,"NFC & RFID tags")
            mobile_width(peer_page,"NFC workspace")
            stage = "save synthetic persistence marker and log out"
            # Leave only the fictional marker, not other fields.
            response=api(owner_page,"profile",{"name":marker})
            require(response.status==200,"unable to save persistence marker")
            persist({"owner":owner,"marker":marker})
            for page in (owner_page,peer_page):
                page.get_by_role("button",name="Sign out",exact=True).click()
                heading(page,"Welcome back")
            print("PASS: browser sign-out and synthetic persistence marker prepared",flush=True)
        except Exception as exc:
            # Avoid Playwright error text that might contain a random test passphrase or invitation code.
            print("FAIL: browser stage: "+stage+" ("+type(exc).__name__+")", file=sys.stderr, flush=True)
            raise SystemExit(1)
        finally:
            # Best-effort revoke only synthetic grants; no genuine account data or existing connections are read.
            if desk is not None:
                try:
                    res=desk.request.get(ORIGIN+"/trust/members/api/workspace")
                    if res.ok:
                        for c in res.json().get("connections",[]):
                            if c["status"] in ("pending","active","invited"):
                                desk.request.post(ORIGIN+"/trust/members/api/connections/"+c["id"]+"/decision",
                                    data={"decision":"revoke"},headers={"X-Trust-Request":"1","Origin":ORIGIN})
                except Exception:
                    print("WARNING: cleanup of synthetic grants not confirmed",flush=True)
                desk.close()
            if phone is not None: phone.close()
            if browser is not None: browser.close()


def check_persistence():
    state=json.loads(STATE.read_text())
    try:
        with sync_playwright() as pw:
            browser=pw.chromium.launch(headless=True)
            ctx=browser.new_context()
            page=ctx.new_page()
            page.goto(ORIGIN+"/share",wait_until="domcontentloaded")
            heading(page,"Welcome back")
            account(page,state["owner"]["handle"],state["owner"]["password"],signup=False)
            heading(page,"Your networking workspace")
            nav(page,"profile")
            expect(page.locator("#p-name")).to_have_value(state["marker"],timeout=20_000)
            print("PASS: fresh login and exact synthetic SQLite profile verified; restart evidence must be checked separately",flush=True)
            require(api(page,"profile",{"name":"Retired synthetic browser test account"}).status==200,"retirement save failed")
            page.get_by_role("button", name="Sign out", exact=True).click()
            heading(page,"Welcome back")
            ctx.close();browser.close()
    except Exception:
        print("FAIL: post-restart fresh login or profile persistence",file=sys.stderr)
        raise SystemExit(1)
    finally:
        STATE.unlink(missing_ok=True)


if __name__ == "__main__":
    if os.environ.get("TRUST_E2E_ORIGIN")!=ORIGIN:
        raise SystemExit("Only the authorized independent Railway demo can be tested")
    if len(sys.argv)!=2 or sys.argv[1] not in ("browser","persistence"):
        raise SystemExit("Choose browser or persistence")
    (browser_flow if sys.argv[1]=="browser" else check_persistence)()
