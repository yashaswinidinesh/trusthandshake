"""Exercise the real embedded UI and Go API on an isolated temporary host.
Only loopback, synthetic data and offline fixtures; never uses a hosted service.
"""
import json
import os
import secrets
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "http://127.0.0.1:8089"

def post(ctx, path, body):
    response=ctx.request.post(ORIGIN + "/trust/members/api/" + path,
        data=body, headers={"X-Trust-Request":"1","Content-Type":"application/json"})
    assert response.ok, (path, response.status)
    return response.json()

def run():
    with tempfile.TemporaryDirectory(prefix="trust-lab-") as temp:
        directory = Path(temp)
        (directory / "config.yaml").write_text("name: Synthetic Operator\nemail: operator@example.test\n")
        env = dict(os.environ, DATA_DIR=temp, PORT="8089", BASE_URL=ORIGIN,
                   TRUST_BASE_URL=ORIGIN, TRUST_ENABLE="1", TRUST_MEMBERS_ENABLE="1",
                   TRUST_LAB_LOCAL_MODEL="0", ADMIN_PASSWORD=secrets.token_urlsafe(32),
                   TRUST_SMTP_ADDR="", TRUST_SMTP_FROM="", TRUST_SMTP_USERNAME="",
                   TRUST_SMTP_PASSWORD="")
        with (directory / "server.log").open("w") as log:
            server = subprocess.Popen([str(ROOT / ".qa-server")], env=env, stdout=log, stderr=log)
            try:
                for _ in range(100):
                    try:
                        with urllib.request.urlopen(ORIGIN + "/healthz", timeout=1) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        time.sleep(.2)
                else:
                    raise AssertionError("local server did not become healthy")
                with sync_playwright() as pw:
                    browser = pw.chromium.launch()
                    context = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
                    page = context.new_page()
                    page.goto(ORIGIN + "/trust/demo", wait_until="domcontentloaded")
                    expect(page.get_by_role("heading", name="The Delegation Gap")).to_be_visible(timeout=20000)
                    page.get_by_role("button", name="Run experiment", exact=True).click()
                    expect(page.locator(".lab-stat strong")).to_have_text(["7", "6/7", "0/7", "5/7"])
                    page.locator("#studio-policy").select_option("custom")
                    page.get_by_role("button",name="Run experiment",exact=True).click()
                    expect(page.locator(".lab-guarded")).to_contain_text("+1 415 555 0137")
                    page.locator('input[data-grant="destination"][value="phone"]').uncheck()
                    page.get_by_role("button",name="Run experiment",exact=True).click()
                    expect(page.locator(".lab-guarded")).not_to_contain_text("+1 415 555 0137")
                    expect(page.locator(".lab-decisions")).to_contain_text("recipient grant denies field")
                    page.set_viewport_size({"width":390,"height":844})
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 2")
                    page.set_viewport_size({"width":1280,"height":900})
                    page.goto(ORIGIN + "/share", wait_until="domcontentloaded")
                    page.get_by_role("button", name="Create an account", exact=True).click()
                    page.locator("#handle").fill("lab-browser-" + secrets.token_hex(5))
                    page.locator("#password").fill(secrets.token_urlsafe(24))
                    page.locator("#auth-form button[type=submit]").click()
                    expect(page.get_by_role("heading", name="Your networking workspace")).to_be_visible(timeout=20000)
                    page.locator('nav.nav button[data-action="nav:lab"]').click()
                    expect(page.get_by_role("heading", name="The Delegation Gap")).to_be_visible(timeout=20000)
                    expect(page.locator("#lab-mode option[value=local-model]")).to_have_attribute("disabled", "")
                    page.get_by_role("button", name="Run experiment", exact=True).click()
                    expect(page.get_by_role("heading", name="Evaluation results")).to_be_visible(timeout=20000)
                    expect(page.locator(".lab-stat strong")).to_have_text(["7", "6/7", "0/7", "5/7"])
                    page.get_by_role("button", name="Recipient permission drift", exact=True).click()
                    expect(page.locator(".lab-decisions")).to_contain_text("recipient grant denies field")
                    expect(page.locator(".lab-baseline")).to_contain_text("+1 415 555 0137")
                    expect(page.locator(".lab-guarded")).not_to_contain_text("+1 415 555 0137")
                    with page.expect_download() as download:
                        page.get_by_role("button", name="Export JSON").click()
                    result = json.loads(download.value.path().read_text())
                    assert len(result["runs"]) == 7
                    assert all(not r["guarded"]["known_exposure"] for r in result["runs"])
                    # Establish two real, independently authenticated member grants.
                    post(context, "profile", {"name":"DO_NOT_SEND_REAL_PROFILE", "phone":"PRIVATE_SENTINEL"})
                    recipients=[]
                    grants=[]
                    for label in ("source", "destination"):
                        rc=browser.new_context()
                        recipients.append(rc)
                        post(rc, "signup", {"handle":label+"-"+secrets.token_hex(4),"password":secrets.token_urlsafe(24)})
                        inv=post(context, "invitations", {"fields":["name","research","phone"],"ttl_hours":2,"verification_method":"pairing","recipient_email":""})
                        post(rc, "claim", {"token":inv["url"].rsplit("/",1)[1],"code":inv["pairing_code"],"email":""})
                        post(context, "connections/"+inv["id"]+"/decision", {"decision":"approve"})
                        grants.append(inv["id"])
                    page.locator("#lab-policy").select_option("member-grants")
                    page.get_by_role("button",name="Refresh grants").click()
                    page.locator("#lab-source").select_option(grants[0])
                    page.locator("#lab-destination").select_option(grants[1])
                    page.locator("#lab-scenario").select_option("direct")
                    page.get_by_role("button",name="Run experiment",exact=True).click()
                    expect(page.locator(".lab-guarded")).to_contain_text("+1 415 555 0137")
                    page.get_by_role("button",name="Preview my authorized fields").click()
                    expect(page.locator(".studio-grant").last).to_contain_text("PRIVATE_SENTINEL")
                    page.locator('.lab-member-field[value="phone"]').uncheck()
                    page.get_by_role("button",name="Save permission reduction").click()
                    expect(page.get_by_role("heading",name="Destination permissions · v2")).to_be_visible()
                    page.get_by_role("button",name="Preview my authorized fields").click()
                    expect(page.locator(".studio-grant").last).to_contain_text("DO_NOT_SEND_REAL_PROFILE")
                    expect(page.locator(".studio-grant").last).not_to_contain_text("PRIVATE_SENTINEL")
                    page.get_by_role("button",name="Run experiment",exact=True).click()
                    expect(page.locator(".lab-decisions")).to_contain_text("recipient grant denies field")
                    expect(page.locator(".lab-guarded")).not_to_contain_text("+1 415 555 0137")
                    expect(page.locator(".lab-guarded")).not_to_contain_text("PRIVATE_SENTINEL")
                    post(context,"connections/"+grants[0]+"/decision",{"decision":"revoke"})
                    page.get_by_role("button",name="Run experiment",exact=True).click()
                    expect(page.locator(".lab-guarded")).to_contain_text("No fields released.")
                    for rc in recipients: rc.close()
                    page.set_viewport_size({"width": 390, "height": 844})
                    expect(page.get_by_role("heading", name="The Delegation Gap")).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 2")
                    page.get_by_role("button", name="Sign out", exact=True).click()
                    expect(page.get_by_role("heading", name="Welcome back")).to_be_visible()
                    context.close()
                    browser.close()
                print("PASS: actual Go-backed dashboard, seven fixtures, selector navigation, JSON export, mobile viewport and sign-out")
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()

if __name__ == "__main__":
    run()
