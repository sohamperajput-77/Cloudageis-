"""Optional integration test. Run after npm run build."""

import os, tempfile, threading
from cryptography.fernet import Fernet
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

with tempfile.TemporaryDirectory() as d:
    os.environ.update(
        SECRET_KEY=os.urandom(24).hex(),
        DATA_KEY=Fernet.generate_key().decode(),
        DATABASE_URL="sqlite:///" + d + "/browser.db",
        ENVIRONMENT="development",
        SMTP_HOST="",
    )
    import app as a

    mailbox = []

    def mail(u, kind):
        token = a.uid()
        a.add(u.id, kind, {}, key=a.digest(token))
        mailbox.append(token)

    a.mail = mail
    with a.app.app_context():
        a.db.create_all()
    server = make_server("127.0.0.1", 0, a.app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:" + str(server.server_port)
    with sync_playwright() as browser:
        session = browser.chromium.launch(
            executable_path=os.getenv("CHROME_PATH"), args=["--no-sandbox"]
        )
        page = session.new_page()
        page.set_default_timeout(4000)
        page.on("pageerror", lambda e: print("Page error", e))

        def click(name):
            page.get_by_role("button", name=name, exact=True).first.click()

        def submit(**values):
            for k, v in values.items():
                page.locator("#account-" + k).fill(v)
            click("Continue")
            if "name" not in values:
                page.get_by_role("dialog").wait_for(state="hidden")
            else:
                page.get_by_text("Analyst sign in", exact=True).wait_for()

        page.goto(base)
        click("Create account")
        user = dict(email="smoke@example.org", password="abc123")
        submit(name="Test", confirm=user["password"], **user)
        page.get_by_role("dialog").get_by_role("button", name="Close").click()
        page.goto(base + "/?verify=" + mailbox.pop())
        page.wait_for_url(base + "/")
        click("Sign in")
        submit(**user)
        click("Log collection")
        page.locator("input[type=file]").set_input_files("sample.json")
        page.get_by_text("StopLogging", exact=True).first.wait_for()
        click("Incident response")
        click("Investigate")
        page.locator("textarea").fill("Test review")
        click("Save incident update")
        page.get_by_role("dialog").wait_for(state="hidden")
        click("Overview")
        with page.expect_download() as dl:
            click("Export report")
        assert dl.value.path().read_bytes().startswith(b"%PDF")
        click("Sign out")
        page.set_viewport_size({"width": 390, "height": 844})
        click("Try Live Demo")
        page.get_by_text("Security overview", exact=True).first.wait_for()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        print("Browser workflows passed")
        session.close()
    server.shutdown()
