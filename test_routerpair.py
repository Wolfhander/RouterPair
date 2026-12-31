import os
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
import routerpair as rp

class Checks(unittest.TestCase):
    def test_recent_checks(self):
        self.assertEqual(rp.recent_checks({}),'—')
        self.assertEqual(rp.recent_checks({'history':[{'delay':n} for n in [0,0,45,0,21]]}),'2/5')
        self.assertEqual(rp.recent_checks({'history':[{'delay':0}]+[{'delay':12}]*10}),'10/10')
    def test_xkeen(self):
        tags=[{'tag_name':t} for t in ('Configs','2.2','2.10','2x99','3.0-beta')]
        with patch.object(rp,'github',return_value=tags+[{'tag_name':'4.0','prerelease':True}]):
            self.assertEqual(rp.xkeen_release(),'2.10')
        self.assertIn('→  2.2',rp.xkeen_label('xkeen - 2.0','2.2'))
        self.assertIn('актуально',rp.xkeen_label('xkeen - 2.2-1','2.2'))
        self.assertEqual(rp.xkeen_label('xkeen-ui - 2.2','2.2'),'не определена')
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
            self.assertTrue(any(x[1]=='Запуск ABVPN №1' and x[-1]=='Успешно' for x in rows))
            self.assertEqual(chain,'PROXY → X')

class PanelTests(__import__('unittest').TestCase):
    def test_icon_sizes(self):
        import struct, pathlib
        raw=pathlib.Path(__file__).with_name('RouterPair.ico').read_bytes()
        self.assertEqual(struct.unpack_from('<HHH',raw),(0,1,10))
        for i,size in enumerate((16,20,24,32,40,48,64,96,128,256)):
            length,start=struct.unpack_from('<II',raw,14+i*16)
            self.assertEqual(struct.unpack_from('>II',raw,start+16),(size,size))
            self.assertLessEqual(start+length,len(raw))

    def test_panel(self):
        import socket, routerpair as rp
        server=rp.panel_server('test.netcraze.pro','127.0.0.1')
        try:
            with socket.socket() as dest:
                dest.bind(('127.0.0.1',0))
                dest.listen()
                dest.settimeout(3)
                server.target=dest.getsockname()
                for host in ('other.netcraze.pro:443','test.netcraze.pro:80','test.netcraze.pro:443'):
                    with socket.create_connection(server.server_address,3) as c:
                        c.sendall(('CONNECT '+host+' HTTP/1.1\r\n\r\n').encode())
                        if host!='test.netcraze.pro:443':
                            self.assertIn(b'403',c.recv(512))
                            continue
                        self.assertIn(b'200',c.recv(512))
                        with dest.accept()[0] as upstream:
                            upstream.settimeout(3)
                            c.sendall(b'hello')
                            self.assertEqual(upstream.recv(5),b'hello')
                            upstream.sendall(b'world')
                            self.assertEqual(c.recv(5),b'world')
        finally:
            server.shutdown()
            server.server_close()
