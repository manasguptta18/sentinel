"""Optional browser acceptance tests;not a dashboard runtime dependency."""
import asyncio,importlib.util,json,os,shutil,threading,unittest
from pathlib import Path
from dashboard.server import NativeEngine,Server
from dashboard.build import BINARY,build
AVAILABLE=importlib.util.find_spec('playwright') is not None and bool(os.environ.get('CHROMIUM_BINARY') or shutil.which('chromium'))

@unittest.skipUnless(AVAILABLE,'Playwright and Chromium required for browser acceptance tests')
class BrowserTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        if not BINARY.exists():build()
        cls.http=Server(('127.0.0.1',0),NativeEngine());cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.thread.start();cls.url=f'http://127.0.0.1:{cls.http.server_port}'
    @classmethod
    def tearDownClass(cls):cls.http.shutdown();cls.http.server_close();cls.thread.join()
    async def asyncSetUp(self):
        from playwright.async_api import async_playwright
        self.p=await async_playwright().start();self.browser=await self.p.chromium.launch(executable_path=os.environ.get('CHROMIUM_BINARY') or shutil.which('chromium'),headless=True,args=['--no-sandbox']);self.page=await self.browser.new_page(viewport={'width':1440,'height':1100});self.errors=[];self.requests=[];self.page.on('pageerror',lambda error:self.errors.append(str(error)));self.page.on('request',lambda req:self.requests.append(req.url));await self.page.goto(self.url);await self.page.wait_for_selector('#dur')
    async def asyncTearDown(self):
        self.assertEqual(self.errors,[]);await self.browser.close();await self.p.stop()
    async def classify(self,example):
        await self.page.locator('#load-'+example).click();await self.page.locator('#predict-button').click();await self.page.wait_for_selector('#prediction-result:not([hidden])')
    async def test_real_native_normal_and_malicious(self):
        self.assertEqual(await self.page.locator('#feature-form input').count(),27)
        for sample,expected in [('normal','Normal'),('malicious','Malicious')]:
            await self.classify(sample);self.assertEqual(await self.page.locator('#class-badge').inner_text(),expected);self.assertIn('µs',await self.page.locator('#inference-time').inner_text())
        self.assertTrue(all(x.startswith(self.url) for x in self.requests))
    async def test_mobile_and_tablet_views_have_no_page_overflow(self):
        for width in [390,768]:
            await self.page.set_viewport_size({'width':width,'height':844})
            for section in ['classifier','evidence','guide']:
                await self.page.goto(self.url+'/#'+section);await self.page.wait_for_selector('#dur',state='attached');self.assertFalse(await self.page.evaluate('document.documentElement.scrollWidth>innerWidth'))
        await self.page.goto(self.url+'/#classifier');await self.page.wait_for_selector('#dur');await self.classify('malicious');self.assertEqual(await self.page.locator('#class-badge').inner_text(),'Malicious')
    async def test_invalid_field_prevents_request(self):
        await self.page.locator('#sttl').fill('256');before=sum(x.endswith('/api/predict') for x in self.requests);await self.page.locator('#predict-button').click();await self.page.wait_for_timeout(100);self.assertEqual(sum(x.endswith('/api/predict') for x in self.requests),before);self.assertFalse(await self.page.locator('#sttl').evaluate('(x)=>x.validity.valid'))
    async def test_edit_clears_prediction_and_ground_truth_caption(self):
        await self.classify('normal');await self.page.locator('#dur').fill('2.5');self.assertTrue(await self.page.locator('#prediction-result').is_hidden());self.assertIn('Custom input',await self.page.locator('#example-note').inner_text());await self.page.locator('#reset').click();self.assertEqual(await self.page.locator('#dur').input_value(),'')
    async def test_engine_error_never_shows_fake_prediction(self):
        await self.page.route('**/api/predict',lambda route:route.fulfill(status=503,json={'error':'Native inference unavailable. No prediction was produced.'}));await self.page.locator('#predict-button').click();await self.page.wait_for_selector('#error-message:not([hidden])');self.assertTrue(await self.page.locator('#prediction-result').is_hidden())
    async def test_late_response_cannot_overwrite_edited_record(self):
        from playwright.async_api import expect
        async def delayed(route):
            response=await route.fetch();await asyncio.sleep(.3);await route.fulfill(response=response)
        await self.page.route('**/api/predict',delayed);await self.page.locator('#predict-button').click();await self.page.locator('#dur').fill('3.5');await expect(self.page.locator('#predict-button')).to_be_enabled();self.assertTrue(await self.page.locator('#prediction-result').is_hidden())
    async def test_evidence_and_field_guide(self):
        await self.page.locator('nav a[href="#evidence"]').click();self.assertIn('93.07%',await self.page.locator('#metric-grid').inner_text());self.assertIn('14.2',await self.page.locator('#metric-grid').inner_text());self.assertIn('130.86',await self.page.locator('#resource-details').inner_text());await self.page.locator('nav a[href="#guide"]').click();self.assertEqual(await self.page.locator('#guide-body tr').count(),27);self.assertIn('timebase',await self.page.locator('#guide-view').inner_text())

if __name__=='__main__':unittest.main()
