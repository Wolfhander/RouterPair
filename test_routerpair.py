import os
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
import routerpair as rp

class Checks(unittest.TestCase):
    def test_torrent(self):
        src = b'  - AND,((SRC-IP-CIDR,192.0.2.1/32),(SRC-PORT,1234)),DIRECT\n'*2
        tail = b'  - DOMAIN,example.org,DIRECT\n  - MATCH,PROXY\n'
        self.assertEqual(rp.rewrite(src+tail,'192.0.2.1','192.0.2.2'),src.replace(b'.1/',b'.2/')+tail)
        with self.assertRaises(rp.Stop):
            rp.rewrite(tail,'192.0.2.1','192.0.2.2')

    def test_update(self):
        with patch.object(rp,'github',return_value={'tag_name':'v999.0.0','assets':[]}):
            with self.assertRaises(rp.Stop):rp.update_info()
        with patch.object(rp,'github',return_value={'tag_name':'v1.0.0'}):
            self.assertIn(rp.VERSION,rp.update_info())

    def test_source(self):
        with patch.object(rp,'ssh',return_value=b'1 2 bad'):
            with self.assertRaises(rp.Stop):rp.source_file(None,'update.sh')
            with self.assertRaises(rp.Stop):rp.source_file(None,'../private')

    def test_archive(self):
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)):
            rp.save('sample',(b'config',b'local'),{})
            rp.save('sample',(b'config',b'local'),{})
            self.assertEqual(len(list(Path(d).rglob('*.tar'))),1)

