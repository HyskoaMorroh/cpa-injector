"""Optional proxy transports retain consent, deny and secret-redaction boundaries."""
import base64
import io
import unittest
from unittest.mock import patch
import urllib.error

import probe


class ProxyAdapterPolicyTests(unittest.TestCase):
    def test_ipv6_proxy_policy_uses_bracketed_host_and_does_not_misparse_port(self):
        for uri in ('http://[::1]:8080', 'https://[2001:db8::1]:443', 'socks5h://[::1]:1080'):
            with self.subTest(uri=uri):
                self.assertTrue(probe._proxy_policy(uri))
    def test_all_supported_proxy_schemes_obey_permanent_deny(self):
        for scheme in ('http', 'https', 'socks5', 'socks5h'):
            for host in ('motomoto.lol', 'sub.jianzhile.vip.', 'api.facai.cloudns.org'):
                with self.subTest(scheme=scheme, host=host), patch.object(probe, '_opener') as opener:
                    result = probe._request_once('https://fixture.invalid/v1/models', {}, None,
                        scheme + '://' + host + ':8080', 1, [], enabled=True)
                    self.assertIsNone(result[0])
                    opener.assert_not_called()

    def test_socks_selection_reaches_explicit_adapter_and_never_ambient_proxy(self):
        for scheme in ('https', 'socks5', 'socks5h'):
            uri = scheme + '://user:password@proxy.invalid:1080'
            with self.subTest(scheme=scheme), patch('proxy_probe_adapter.ProxyOpener') as adapter:
                result = probe._opener(uri)
                adapter.assert_called_once_with(uri)
                self.assertIs(result, adapter.return_value)

    def test_proxy_auth_echo_is_redacted_and_http_error_stream_closed(self):
        token = base64.b64encode(b'synthetic-user:synthetic-password').decode()
        error = urllib.error.HTTPError('https://fixture.invalid/v1/models', 407, 'Denied', {},
            io.BytesIO(('{"error":{"message":"Basic ' + token + '"}}').encode()))
        class Opener:
            def open(self, *args, **kwargs): raise error
        uri = 'socks5h://synthetic-user:synthetic-password@proxy.invalid:1080'
        with patch.object(probe, '_opener', return_value=Opener()), patch.object(probe, '_wait_for_host'):
            result = probe._request('https://fixture.invalid/v1/models', {}, proxy_url=uri, enabled=True)
        self.assertEqual(result[0], 407)
        self.assertNotIn(token, result[3])
        self.assertIn('REDACTED', result[3])
        self.assertTrue(error.closed)


if __name__ == '__main__':
    unittest.main()
