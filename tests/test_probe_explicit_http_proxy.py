"""Explicit metadata-probe HTTP proxies override environment bypass rules."""
import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import probe



@contextmanager
def endpoint(body=b'{}'):
    observations = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            observations.append({'path':self.path, 'proxy_authorization':self.headers.get('Proxy-Authorization')})
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval':.01}, daemon=True)
    worker.start()
    try:
        yield server.server_port, observations
    finally:
        server.shutdown()
        server.server_close()
        worker.join(3)


class ExplicitHTTPProxyTests(unittest.TestCase):
    def test_explicit_http_proxy_ignores_ambient_no_proxy(self):
        with endpoint(b'origin') as (origin_port, origin), endpoint(b'proxy') as (proxy_port, proxy):
            target = f'http://127.0.0.1:{origin_port}/v1/models'
            proxy_url = f'http://127.0.0.1:{proxy_port}'
            with patch.dict(os.environ, {'NO_PROXY':'*','no_proxy':'*'}, clear=False):
                result = probe._request_once(target,{},None,proxy_url,2,[],enabled=True)
            self.assertEqual(result[:2], (200,b'proxy'))
            self.assertEqual(len(proxy),1)
            self.assertEqual(origin,[])
            self.assertEqual(proxy[0]['path'],target)

    def test_empty_password_is_sent_as_preemptive_basic_auth(self):
        with endpoint(b'proxy') as (proxy_port, observed):
            proxy_url = f'http://synthetic-user:@127.0.0.1:{proxy_port}'
            with patch.dict(os.environ, {'NO_PROXY':'','no_proxy':''}, clear=False):
                result = probe._request_once('http://127.0.0.1:1/v1/models',{},None,proxy_url,2,[],enabled=True)
            self.assertEqual(result[0],200)
            self.assertEqual(len(observed),1)
            expected = 'Basic '+base64.b64encode(b'synthetic-user:').decode()
            self.assertEqual(observed[0]['proxy_authorization'],expected)

    def test_http_proxy_connect_auth_stays_out_of_origin_headers(self):
        proxy_url = 'http://synthetic%2Duser:@127.0.0.1:8123'
        opener = probe._opener(proxy_url)
        handler = next(value for value in opener.handlers if isinstance(value,urllib.request.ProxyHandler))
        request = urllib.request.Request('https://origin.example/v1/models')
        request.timeout = 1
        with patch.object(urllib.request,'proxy_bypass',return_value=True) as bypass:
            handler.proxy_open(request,proxy_url,'https')
        response = SimpleNamespace(reason='OK')
        connection = Mock()
        connection.sock = None
        connection.getresponse.return_value = response
        factory = Mock(return_value=connection)
        urllib.request.HTTPSHandler().do_open(factory,request)
        expected = 'Basic '+base64.b64encode(b'synthetic-user:').decode()
        factory.assert_called_once_with('127.0.0.1:8123',timeout=1)
        connection.set_tunnel.assert_called_once_with('origin.example',headers={'Proxy-Authorization':expected})
        self.assertNotIn('Proxy-Authorization',connection.request.call_args.args[3])
        bypass.assert_not_called()

    def test_https_proxy_failure_is_safe_and_never_bypasses_selected_route(self):
        private_uri = 'https://synthetic-user:synthetic-private@127.0.0.1:8123'
        with patch.object(probe.socket,'create_connection',side_effect=OSError('synthetic dial forbidden')) as dial:
            result = probe._request_once('https://origin.example/v1/models',{},None,private_uri,1,[],enabled=True)
        self.assertIsNone(result[0])
        self.assertNotIn(private_uri,result[3])
        self.assertNotIn('synthetic-private',result[3])

    def test_default_direct_and_none_ignore_environment_proxy(self):
        with endpoint(b'origin') as (origin_port, origin), endpoint(b'proxy') as (proxy_port, proxy):
            ambient = f'http://127.0.0.1:{proxy_port}'
            environment = {name:ambient for name in ('HTTP_PROXY','http_proxy','HTTPS_PROXY','https_proxy','ALL_PROXY','all_proxy')}
            environment.update(NO_PROXY='',no_proxy='')
            with patch.dict(os.environ,environment,clear=False):
                for selected in ('','direct',' NoNe '):
                    with self.subTest(selected=selected):
                        result = probe._request_once(f'http://127.0.0.1:{origin_port}/v1/models',{},None,selected,2,[],enabled=True)
                        self.assertEqual(result[:2],(200,b'origin'))
            self.assertEqual(len(origin),3)
            self.assertEqual(proxy,[])


if __name__=='__main__':
    unittest.main()
