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


    def test_chain(self):
        self.assertEqual(rp.route_chain({'PROXY':{'now':'Auto'},'Auto':{'now':'A'},'A':{}}),'PROXY → Auto → A')
        self.assertEqual(rp.route_chain({'PROXY':{'now':'PROXY'}}),'PROXY')

    def test_recovery(self):
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)):
            rp.save('NC',(b'yaml',b'provider'),{'PROXY':'Auto'})
            f=rp.history_files(True)[0]
            self.assertEqual(rp.unpack(f),((b'yaml',b'provider'),{'PROXY':'Auto'}))
            f.write_bytes(f.read_bytes().replace(b'provider\0',b'changed!\0'))
            with self.assertRaises(rp.Stop):rp.unpack(f)

    def test_offline(self):
        with patch.object(rp,'module',side_effect=TimeoutError()):
            rows,alarms,chain=rp.report(0)
            self.assertTrue(alarms)
            self.assertFalse(chain)

    def test_cron(self):
        api=lambda path:{'/version':{'version':'1'},'/proxies':{'proxies':{'PROXY':{'now':'X'}}}}.get(path,{'delay':44})
        with patch.object(rp,'module',return_value={'api':api}),patch.object(rp,'ssh',return_value=b'200000\non\non\n0\n1700000100\n1700000000\n1700000000 END 0\n'):
            rows,alarms,chain=rp.report(0)
            self.assertFalse(alarms)
            self.assertTrue(any(x[-1]=='Код 0' for x in rows))
            self.assertEqual(chain,'PROXY → X')
