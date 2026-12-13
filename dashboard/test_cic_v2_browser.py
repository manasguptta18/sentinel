"""Optional headless desktop/mobile smoke check (requires Playwright and Chromium)."""
import threading
from playwright.sync_api import sync_playwright
from dashboard.cic_v2_server import Native, ROOT, Server

server = Server(('127.0.0.1', 0), Native(ROOT / 'build-csv/sentinel-cic-v2-predict'), None)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
url = f'http://127.0.0.1:{server.server_port}'
try:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, executable_path='/usr/bin/chromium', args=['--no-sandbox'])
        for width, height in ((1280, 800), (375, 812)):
            page = browser.new_page(viewport={'width': width, 'height': height})
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.goto(url + '/manual', wait_until='networkidle')
            page.get_by_role('button', name='Missed SSH case').click()
            page.get_by_role('button', name='Run native classification').click()
            page.locator('#classification').wait_for(state='visible')
            assert page.locator('#classification').inner_text().lower() == 'normal'
            assert 'SSH-Patator' in page.locator('#example-note').inner_text()
            page.get_by_role('button', name='Malicious Hulk').click()
            page.get_by_role('button', name='Run native classification').click()
            page.locator('#classification').wait_for(state='visible')
            assert page.locator('#classification').inner_text().lower() == 'malicious'
            assert page.locator('#metrics .metric').count() == 4
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 2')
            assert not errors, errors
            print(f'{width}x{height}: native classifications, evidence cards, and responsive layout passed')
            page.close()
        browser.close()
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
