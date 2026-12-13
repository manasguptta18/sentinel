"""Optional browser check with a harmless fake sensor; no NIC is opened."""
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

from dashboard.cic_v2_server import Native, ROOT, Server
from dashboard.live_monitor import LiveMonitor
from dashboard.test_live_monitor import FAKE_RULE

with tempfile.TemporaryDirectory() as folder:
    fixture = Path(folder) / "sensor.py"
    fixture.write_text(FAKE_RULE)
    monitor = LiveMonitor(fixture, "auto", Path(folder) / "state",
                          command_prefix=[sys.executable, "-u"], seconds=10)
    server = Server(("127.0.0.1", 0), Native(ROOT / "build-csv/sentinel-cic-v2-predict"), None, monitor)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, executable_path="/usr/bin/chromium",
                                                  args=["--no-sandbox"])
            for width, height in ((1280, 800), (375, 812)):
                page = browser.new_page(viewport={"width": width, "height": height})
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.add_init_script("""window.__soundStarts=0;
                  window.AudioContext=class {constructor(){this.currentTime=0}
                    resume(){return Promise.resolve()}
                    createOscillator(){return {frequency:{value:0},connect(){return this},start(){window.__soundStarts++},stop(){}}}
                    createGain(){return {gain:{setValueAtTime(){},exponentialRampToValueAtTime(){}},connect(){return this}}}}
                """)
                page.goto(f"http://127.0.0.1:{server.server_port}", wait_until="networkidle")
                page.get_by_role("button", name="Start monitoring").click()
                page.locator("#live-alerts .event-row").first.wait_for(state="visible")
                for _ in range(50):
                    if page.evaluate("window.__soundStarts") >= 1:
                        break
                    page.wait_for_timeout(100)
                assert page.evaluate("window.__soundStarts") >= 1
                assert "2001:db8::1" in page.locator("#live-alerts").inner_text()
                assert "NORMAL" in page.locator("#live-activity").inner_text()
                assert "SUSPICIOUS" in page.locator("#live-activity").inner_text()
                page.get_by_role("button", name="Mute sound").click()
                assert page.get_by_role("button", name="Unmute sound").get_attribute("aria-pressed") == "true"
                page.get_by_role("button", name="Stop", exact=True).click()
                page.get_by_text("Sensor: complete").wait_for(state="visible")
                assert "complete" in page.locator("#live-alerts").inner_text()
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 2")
                assert not errors, errors
                print(f"{width}x{height}: start, alert, mute, stop, history and layout passed")
                page.close()
            browser.close()
    finally:
        monitor.stop()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
