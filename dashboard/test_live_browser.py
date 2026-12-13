"""Controlled browser acceptance and visual screenshots; no NIC is opened."""
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

from dashboard.cic_v2_server import Native, ROOT, Server
from dashboard.live_monitor import LiveMonitor
from dashboard.test_live_monitor import FAKE_RULE

LATE = '''emit(sys.stdout, {"type":"traffic_prediction", "method":"rule", "classification":"suspicious", "confidence":None,
                 "rule_id":"port_scan", "window_start_ns":1700000002000000000,"source":"192.0.2.10",
                 "destination":"192.0.2.20","protocol":"TCP","packets":30,"ip_bytes":1200})
'''
FIXTURE = FAKE_RULE.replace('def stop(*_):\n', 'def stop(*_):\n    ' + LATE.replace('\n', '\n    ').rstrip() + '\n')
SCREENSHOTS = Path('/tmp/sentinel-dashboard-screenshots')
SCREENSHOTS.mkdir(exist_ok=True)

with tempfile.TemporaryDirectory() as folder:
    fixture = Path(folder) / 'sensor.py'
    fixture.write_text(FIXTURE)
    monitor = LiveMonitor(fixture, 'auto', Path(folder) / 'state',
                          command_prefix=[sys.executable, '-u'], seconds=10)
    server = Server(('127.0.0.1', 0), Native(ROOT / 'build-csv/sentinel-cic-v2-predict'), None, monitor)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, executable_path='/usr/bin/chromium',
                                                  args=['--no-sandbox'])
            for width, height in ((1440, 900), (390, 844)):
                page = browser.new_page(viewport={'width': width, 'height': height})
                errors = []
                page.on('pageerror', lambda error: errors.append(str(error)))
                page.add_init_script('''window.__soundStarts=0;
                  window.AudioContext=class {constructor(){this.currentTime=0;this.state='suspended';this.destination={}}
                    resume(){this.state='running';return Promise.resolve()}
                    createOscillator(){return {frequency:{setValueAtTime(){}},connect(){return this},start(){window.__soundStarts++},stop(){}}}
                    createGain(){return {gain:{setValueAtTime(){},linearRampToValueAtTime(){},exponentialRampToValueAtTime(){}},connect(){return this}}}}
                ''')
                page.goto(f'http://127.0.0.1:{server.server_port}', wait_until='networkidle')
                assert page.title() == 'SENTINEL | Live Detection'
                assert page.locator('nav a').count() == 2
                assert page.locator('#page-manual').is_hidden()
                page.screenshot(path=str(SCREENSHOTS / f'live-{width}.png'), full_page=True)
                if width < 850:
                    page.get_by_role('button', name='Open menu').click()
                page.get_by_role('link', name='Manual Check').click()
                assert page.url.endswith('/manual')
                assert page.locator('#page-live').is_hidden()
                page.get_by_role('button', name='Malicious Hulk').click()
                page.get_by_role('button', name='Run native classification').click()
                page.locator('#classification').wait_for(state='visible')
                assert page.locator('#classification').inner_text().lower() == 'malicious'
                page.evaluate('window.scrollTo(0, 0)')
                page.screenshot(path=str(SCREENSHOTS / f'manual-{width}.png'), full_page=True)
                if width < 850:
                    page.get_by_role('button', name='Open menu').click()
                page.get_by_role('link', name='Live Detection').click()
                page.get_by_role('button', name='Test Sound').click()
                for _ in range(50):
                    if page.evaluate('window.__soundStarts') >= 3:
                        break
                    page.wait_for_timeout(100)
                assert page.evaluate('window.__soundStarts') >= 3
                assert page.locator('#audio-status').inner_text() == 'Enabled'
                page.locator('#alert-volume').fill('40')
                assert page.locator('#volume-value').inner_text() == '40%'
                page.get_by_role('button', name='Start monitoring').click()
                page.locator('#live-alerts .event-row').first.wait_for(state='visible')
                for _ in range(50):
                    if page.evaluate('window.__soundStarts') >= 6:
                        break
                    page.wait_for_timeout(100)
                assert page.evaluate('window.__soundStarts') >= 6
                first_sound_count = page.evaluate('window.__soundStarts')
                page.wait_for_timeout(1200)
                assert page.evaluate('window.__soundStarts') == first_sound_count, 'same alert sounded twice'
                assert '2001:db8::1' in page.locator('#live-alerts').inner_text()
                assert 'NORMAL' in page.locator('#live-activity').inner_text()
                assert 'SUSPICIOUS' in page.locator('#live-activity').inner_text()
                assert page.locator('#stat-normal').inner_text() == '1'
                assert page.locator('#stat-suspicious').inner_text() == '1'
                assert page.locator('#protocol-udp').inner_text() == '200'
                page.locator('#activity-search').fill('no-match')
                assert 'No matching activity' in page.locator('#live-activity').inner_text()
                page.locator('#activity-search').fill('')
                page.locator('#activity-filter').select_option('suspicious')
                assert page.locator('#live-activity tr').count() == 1
                page.locator('#activity-filter').select_option('all')
                if width < 850:
                    page.get_by_role('button', name='Open menu').click()
                page.get_by_role('link', name='Manual Check').click()
                assert page.locator('#page-live').is_hidden()
                if width < 850:
                    page.get_by_role('button', name='Open menu').click()
                page.get_by_role('link', name='Live Detection').click()
                page.get_by_role('button', name='Stop', exact=True).click()
                page.get_by_text('Monitoring complete').wait_for(state='visible')
                for _ in range(50):
                    if page.evaluate('window.__soundStarts') >= first_sound_count + 3:
                        break
                    page.wait_for_timeout(100)
                assert page.evaluate('window.__soundStarts') >= first_sound_count + 3
                assert '192.0.2.10' in page.locator('#live-alerts').inner_text()
                page.get_by_role('button', name='Mute sound').click()
                assert page.get_by_role('button', name='Unmute sound').get_attribute('aria-pressed') == 'true'
                muted_count = page.evaluate('window.__soundStarts')
                page.get_by_role('button', name='Start monitoring').click()
                page.get_by_text('Monitoring active').wait_for(state='visible')
                page.get_by_role('button', name='Stop', exact=True).click()
                page.get_by_text('Monitoring complete').wait_for(state='visible')
                page.wait_for_timeout(1200)
                assert page.evaluate('window.__soundStarts') == muted_count, 'muted alert sounded'
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth + 2')
                assert not errors, errors
                print(f'{width}x{height}: two routes, native ML, live API, charts, filters, first/late audio, mute and layout passed')
                page.close()
            blocked = browser.new_page()
            blocked.add_init_script('window.AudioContext=class {constructor(){throw new Error("audio device blocked")}}')
            blocked.goto(f'http://127.0.0.1:{server.server_port}', wait_until='networkidle')
            blocked.get_by_role('button', name='Test Sound').click()
            assert blocked.locator('#audio-status').inner_text() == 'Blocked'
            assert 'audio device blocked' in blocked.locator('#audio-error').inner_text()
            blocked.close()
            unavailable = browser.new_page()
            unavailable.add_init_script('window.AudioContext=undefined;window.webkitAudioContext=undefined')
            unavailable.goto(f'http://127.0.0.1:{server.server_port}', wait_until='networkidle')
            assert unavailable.locator('#audio-status').inner_text() == 'Unavailable'
            unavailable.close()
            browser.close()
    finally:
        monitor.stop()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
