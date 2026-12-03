import importlib.util, pathlib, unittest, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
P=pathlib.Path(__file__).parents[1]/'awdra.py'
spec=importlib.util.spec_from_file_location('awdra',P); a=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
class TargetValidationTests(unittest.TestCase):
 def test_accepts_origin(self): self.assertEqual(a.validate_origin('https://example.org/'),'https://example.org')
 def test_rejects_path(self):
  with self.assertRaises(ValueError): a.validate_origin('https://example.org/admin')
 def test_rejects_embedded_credentials(self):
  with self.assertRaises(ValueError): a.validate_origin('https://user:pass@example.org')
 def test_rejects_non_http_scheme(self):
  with self.assertRaises(ValueError): a.validate_origin('file:///etc/passwd')
 def test_redirect_is_not_followed(self):
  hits={'target':0}
  class TargetHandler(BaseHTTPRequestHandler):
   def do_GET(self): hits['target']+=1; self.send_response(200); self.end_headers()
   def log_message(self,*args): pass
  target=HTTPServer(('127.0.0.1',0),TargetHandler)
  class OriginHandler(BaseHTTPRequestHandler):
   def do_GET(self):
    self.send_response(302); self.send_header('Location',f'http://127.0.0.1:{target.server_port}/secret'); self.end_headers()
   def log_message(self,*args): pass
  origin=HTTPServer(('127.0.0.1',0),OriginHandler)
  th=threading.Thread(target=target.serve_forever,daemon=True); th.start()
  oh=threading.Thread(target=origin.serve_forever,daemon=True); oh.start()
  try:
   url=f'http://127.0.0.1:{origin.server_port}'
   status,headers,body=a.fetch(url+'/',url)
   self.assertEqual(status,302); self.assertEqual(hits['target'],0)
  finally:
   origin.shutdown(); target.shutdown(); origin.server_close(); target.server_close()
if __name__=='__main__': unittest.main()
