import unittest

from playwright.sync_api import sync_playwright
import browser_inventory as browser


class LoginPopupLifecycle(unittest.TestCase):
    def test_delayed_owned_popup_after_authorization(self):
        self.check_flow("return", "returned_to_site", True)

    def test_consent_is_reported_on_authorize_url(self):
        self.check_flow("consent", "github_consent", False)

    def test_verification_page_is_reported_without_interacting(self):
        self.check_flow("verify", "github_verification", False)

    def test_linuxdo_preapproved_return(self):
        self.check_flow("return", "returned_to_site", True, "linuxdo")

    def test_linuxdo_login_is_not_a_model_page(self):
        self.check_flow("verify", "linuxdo_verification", False, "linuxdo")

    def check_flow(self, mode, expected, success, method="passkey"):
        origin = "https://catalog.test"
        authorize = "https://connect.linux.do/oauth2/authorize" if method == "linuxdo" else "https://github.com/login/oauth/authorize"
        provider = "LinuxDO" if method == "linuxdo" else "GitHub"
        with sync_playwright() as pw:
            chrome = pw.chromium.launch(executable_path=browser._chrome(), headless=True, chromium_sandbox=True)
            try:
                context = chrome.new_context()
                def serve(route):
                    url = route.request.url
                    if url == origin + "/login":
                        body = f"""<button onclick="setTimeout(()=>window.open('{authorize}'),900)">Continue with {provider}</button>"""
                    elif url == authorize:
                        if mode == "consent":
                            body = "<button>Authorize example</button>"
                        elif mode == "verify":
                            body = "<script>location.replace('/login')</script>"
                        else:
                            body = f"<script>setTimeout(()=>location.replace('{origin}/dashboard'),650)</script>"
                    elif url == "https://github.com/login":
                        body = "Sign in to GitHub"
                    else:
                        body = "<button>Sign out</button>"
                    route.fulfill(status=200, content_type="text/html", body=body)
                context.route("**/*", serve)
                preexisting = context.new_page()
                preexisting.goto(origin + "/dashboard")
                page = context.new_page()
                page.goto(origin + "/login")
                evidence = {}
                returned = browser._wait_for_operator_login(page, origin + "/pricing", origin + "/login",
                                                            method, timeout_ms=3500, provider_status=evidence)
                self.assertEqual(evidence["project_oauth"], expected)
                if success:
                    self.assertIsNot(returned, preexisting)
                    self.assertIs(returned.opener(), page)
                    self.assertEqual(returned.url, origin + "/dashboard")
                else:
                    self.assertIsNone(returned)
            finally:
                chrome.close()
