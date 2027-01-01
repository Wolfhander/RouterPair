import os
import unittest
from unittest.mock import patch
import tempfile
from pathlib import Path
import routerpair as rp

class Checks(unittest.TestCase):
    def test_incidents(self):
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)),patch.object(rp,'cfg',[dict(model='X',host='a'),dict(model='Y',host='b')]):
            first={'WAN IPv4':'192.0.2.1','WireGuard':'В сети','ABVPN':['A','B'],'Запасные':2}
            self.assertFalse(rp.incident_update(0,first))
            self.assertFalse(rp.incident_update(0,{'WAN IPv4':'0.0.0.0','WireGuard':'Нет данных','ABVPN':['B','A']}))
            changed={'WAN IPv4':'192.0.2.2','WireGuard':'Нет связи','ABVPN':['A','C'],'Запасные':1}
            self.assertEqual(len(rp.incident_update(0,changed)),5)
            self.assertFalse(rp.incident_update(0,changed))
            rp.incident_poll({},['Y • test'])
            rows=rp.incident_rows()
            self.assertEqual(len(rows),6)
            self.assertEqual(rows[0][2:4],('Y','Новый MAC'))
            self.assertEqual(sum(r[-1] for r in rp.incident_rows([rows[0][0]])),1)
            self.assertEqual(len(rp.incident_update(0,{'WireGuard':'В сети'})),1)
            with patch.object(rp.time,'time',return_value=rp.time.time()+91*86400):
                self.assertEqual(rp.incident_rows(),[])

    def test_reserve_transitions(self):
        name='ABVPN PRO Резервирование'
        ps={'PROXY':{'now':name},name:{'type':'Fallback','now':'A','all':['A','B']}}
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)),patch.object(rp,'cfg',[dict(model='X',host='a'),dict(model='X',host='b')]):
            rp.reserve_log(0,ps)
            self.assertEqual(len(rp.reserve_log(0,ps)),1)
            ps[name]['now']='B'
            self.assertEqual(rp.reserve_log(0,ps)[0][1],'B')
            ps['PROXY']['now']='DIRECT'
            self.assertEqual(len(rp.reserve_log(0,ps)),3)
            self.assertEqual(rp.reserve_log(1),[])

    def test_archive_preview_stale(self):
        f=Path('demo.tar')
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)),patch.object(rp,'cfg',[{}]),patch.object(rp,'history_files',return_value=[f]),patch.object(rp,'unpack',return_value=((b'mode: rule',b''),{})),patch.object(rp,'module'),patch.object(rp,'proxies',return_value={}),patch.object(rp,'read',side_effect=[(b'mode: global',b''),(b'mode: direct',b'')]),patch.object(rp,'stage') as stage:
            result=rp.restore(0,f,False)
            self.assertEqual(result['rows'][0][0],'mode')
            with self.assertRaisesRegex(rp.Stop,'изменилось'):rp.restore(0,f,True,result['revision'])
            stage.assert_not_called()

    def test_domain_priority(self):
        y=b'rules:\n'+b'  - AND,((SRC-IP-CIDR,192.0.2.1/32),(SRC-PORT,1234)),DIRECT\n'*2
        y+=b'  - DOMAIN-SUFFIX,example.org,DIRECT\n  - DOMAIN,a.example.org,PROXY\n  - MATCH,PROXY\n'
        self.assertIn('Конфликт',rp.domain_rows(y)[1][4])
        z=rp.domain_rule(y,'a.example.org','PROXY')
        self.assertTrue(z.startswith(y.split(b'  - DOMAIN')[0]))
        self.assertEqual(rp.domain_summary(rp.domain_rows(z),'a.example.org'),'№ 3 DOMAIN PROXY')
        self.assertIn('DIRECT',rp.domain_summary(rp.domain_rows(z),'b.example.org'))
        self.assertEqual(z,rp.domain_rule(z,'a.example.org','PROXY'))
        self.assertIn('Повтор',rp.domain_rows(y.replace(b'org,PROXY',b'org,DIRECT'))[1][4])
        self.assertEqual(rp.domain_summary(rp.domain_rows(z),'badexample.org'),'Нет простого совпадения')

    def test_pair_preview(self):
        old=b'rules:\n  - DOMAIN,example.org,DIRECT\n'
        new=old.replace(b'DIRECT',b'PROXY')
        self.assertEqual(rp.pair_details(old,old,{},{}),[])
        rows=rp.pair_details(new,old,{'PROXY':'B'},{'PROXY':'A'})
        self.assertEqual(rows[0][1:],('DOMAIN,example.org,DIRECT','DOMAIN,example.org,PROXY'))
        self.assertEqual(rows[1][1:],('A','B'))

    def test_pair_hidden(self):
        rows=rp.pair_details(b'proxies:\n  password: confidential\nrules:\n  - confidential\n',b'',{}, {})
        self.assertEqual(len(rows),2)
        self.assertNotIn('confidential',str(rows))

    def test_subscription_audit(self):
        raw=['']*4+['1798809701','1798809300','1798809301 END 0']
        audit=rp.subscription_audit
        self.assertEqual(audit(raw,'2027-01-01T13:15:00.717505442Z')[::2],('END 0','Время согласуется'))
        self.assertEqual(audit(raw,'2027-01-01T01:15:00Z')[2],'Чтение до обновления')
        self.assertEqual(audit(raw[:6],None)[0],'Нет записи END')
        self.assertEqual(audit(raw+['1798809400 END 5'],None)[0],'Ошибка 5')
    def test_paired_signal(self):
        db={'signals':{'a':[[1,-41],[4200,-72],[4400,-69],[4500,-65]],
                       'b':[[1,-42],[4210,-51],[4400,-60],[4500,0]]}}
        self.assertEqual(rp.pm.paired_signal(db,'a','b',1,5000),[(4400,-69,-60)])
        self.assertFalse(rp.pm.paired_signal(db,'a','c',1,5000))
    def test_map_labels(self):
        for n,word in [(1,'клиент'),(2,'клиента'),(11,'клиентов'),(21,'клиент'),(112,'клиентов')]:
            self.assertEqual(rp.pm.client_count(n),f'{n} {word} в сети')
        self.assertLess(rp.pm.sort_key(('',dict(ip='192.0.2.2')),'IP'),rp.pm.sort_key(('',dict(ip='192.0.2.10')),'IP'))

    def test_last_address(self):
        mac='02:00:00:00:00:11'
        db={}
        for active,ip in [(True,'192.0.2.1'),(False,'0.0.0.0'),(False,None)]:
            rp.pm.clients(db,dict(total=1,active=int(active),hosts=[dict(mac=mac,active=active,ip=ip)]),{},100)
        self.assertEqual(db['clients'][mac]['last_ip'],'192.0.2.1')
    def test_map(self):
        mac='02:00:00:00:00:AA'
        buddy='02:00:00:00:00:BB'
        db=dict(clients={mac:dict(on=True),buddy:dict(on=True)})
        def fake(name,args,i):
            if name=='get_router_state':
                return {'sections':{'clients':{'raw':{'show':{'device-list':{'host':[]}}}}}}
            station=dict(mac=mac,ap='WifiMaster1/AccessPoint0',rssi=-58,txrate=300)
            return {'router_response':{'parse':{'station':[station] if args['cid']=='b' else []}}}
        mesh=dict(members=[dict(id='b',state='online',mac=buddy.lower())])
        self.assertFalse(rp.pm.topology(db,fake,dict(cid='a'),mesh,100))
        self.assertEqual(db['mesh_macs'],[buddy])
        self.assertEqual(db['clients'][mac]['parent'],1)
        for val in ('5 ГГц','-58','300'):self.assertIn(val,db['clients'][mac]['link'])
        self.assertIn('1000',rp.pm.link_details(dict(port=2,speed=1000)))
        for q in ('demo','192.0','00-aa','0000aa'):
            self.assertTrue(rp.pm.matches(q,'Demo','192.0.2.1',mac))
        self.assertFalse(rp.pm.matches('zzz','Demo','192.0.2.1',mac))

    def test_roaming(self):
        mac='02:00:00:00:00:AA'
        db=dict(clients={mac:dict(on=True)})
        def fake(name,args,i):
            if name=='get_router_state':raise TimeoutError
            return {'router_response':{'parse':{'station':[dict(mac=mac)]}}}
        self.assertEqual(rp.pm.topology(db,fake,dict(cid='a'),dict(members=[dict(id='b',state='online')]),80),['порты'])
        self.assertNotIn('parent',db['clients'][mac])
    def test_mesh_versions(self):
        def fake(method,args,i):
            if args['cid']=='first':return {'body':{'version':'5.1'}}
            if method=='get_device':return {'release':'4.2'}
            raise TimeoutError
        mesh=dict(members=[dict(id='first'),dict(id='second'),{}])
        self.assertEqual(rp.pm.mesh_versions(fake,mesh,100),
                         [('5.1','С устройства'),('4.2','Из облака'),('Нет данных','')])

    def test_duplicate_client(self):
        v=dict(mac='02:00:00:00:00:01',active=True)
        db={}
        for hosts in ([v,dict(v,active=False)], [dict(v,active=False),v]):
            rp.pm.clients(db,dict(hosts=hosts,total=2,active=1),{},10)
            self.assertTrue(db['clients'][v['mac']]['on'])
            self.assertEqual(db['events'],[])
    def test_portable(self):
        x=dict(model='Demo',host='192.0.2.1',port='22',torrent='192.0.2.2',
               key='dummy.pub',hosts='dummy',panel='https://dummy@example.org/path?dummy',ui='http://example.org:1000/dummy',token='dummy')
        data=rp.pm.portable([x,x])
        self.assertNotIn('dummy',str(data))
        self.assertEqual(data[0]['ui'],'http://example.org:1000')
        self.assertEqual(data[1]['hosts'],'')
    def test_vault(self):
        secret=b'unit-test'
        encrypted=rp.pm.protect(secret)
        self.assertNotEqual(secret,encrypted)
        self.assertEqual(rp.pm.protect(encrypted,True),secret)
    def test_clients(self):
        db={}
        x=dict(mac='02:00:00:00:00:01',name='demo',ip='192.0.2.1',active=True)
        data=dict(hosts=[x],total=1,active=1)
        def observe():return rp.pm.clients(db,data,{},1000)
        self.assertFalse(observe())
        self.assertFalse(db['events'])
        data['total']=2
        with self.assertRaises(ValueError):observe()
        self.assertFalse(db['events'])
        data['hosts'].append(dict(x,mac='02:00:00:00:00:02'))
        data['active']=2
        self.assertEqual(len(observe()),1)
        self.assertFalse(observe())
        x['active']=False;data['active']=1
        observe()
        self.assertEqual(db['events'][0][1],'Отключён')
    def test_speed(self):
        db={}
        def sample(t,n):
            rp.pm.sample(db,t,dict(memory='1/2',cpuload=15),dict(timestamp=t,rxbytes=n,txbytes=n*2,wan='test'),45)
            return db['samples'][-1][3:5]
        self.assertEqual(sample(10,0),[None,None])
        self.assertEqual(sample(20,1250000),[1,2])
        self.assertEqual(sample(30,0),[None,None])
        self.assertEqual(sample(5000,10000000),[None,None])
    def test_security_history(self):
        body='service http\nip http security-level public ssl\nip http webdav\n    security-level private\nip telnet\n    security-level private\nsecret dummy_secret\n'
        cfg=[dict(host='host',model='A'),dict(host='other',model='B')]
        mapping=dict(protocol='tcp',port=2345,**{'to-port':'5678','to-address':'192.0.2.2'})
        state={'prompt':'ok'}
        def call(name,args,index):
            if name=='get_device_config':return dict(body=body)
            if args['command'].endswith('pinhole'):return dict(router_response=dict(parse={'prompt':'ok'}))
            return dict(router_response=dict(parse=state))
        with tempfile.TemporaryDirectory() as folder,patch.object(rp,'ROOT',Path(folder)),patch.object(rp,'cfg',cfg):
            scan=lambda:rp.security_scan(call,dict(cid='dummy_device'),0)
            rows,changes,errors,_=scan()
            self.assertFalse(errors or changes)
            self.assertIn(('A','WebDAV','Частная сеть',''),rows)
            self.assertIn(('A','Веб-панель','Публичный HTTPS',''),rows)
            state['entry']=[mapping]
            self.assertEqual(len(scan()[1]),1)
            mapping['packets']=7
            self.assertFalse(scan()[1])
            state.clear()
            self.assertEqual(scan()[2],['UPnP IPv4'])
            state['prompt']='ok'
            self.assertEqual(scan()[1][0][2],'—')
            self.assertEqual(len(rp.local_access_history()['rows']),2)
            for f in Path(folder).iterdir():
                self.assertNotIn('dummy_',f.read_text(encoding='utf-8'))
    def test_access_change(self):
        old={'WebDAV':'private','IPv4':['port1']}
        self.assertEqual(rp.security_delta(old,{'WebDAV':'public'}),[('WebDAV','private','public')])
        self.assertEqual(rp.security_delta(old,{'IPv4':['port2']}),[('IPv4','—','port2'),('IPv4','port1','—')])
    def test_tunnel(self):
        peer=dict(enabled=True,online=True)
        data=dict(wireguard=dict(status='up',peer=[peer]))
        peer['last-handshake']=91
        self.assertFalse(rp.tunnel_state(data)[2])
        peer['last-handshake']=400
        self.assertTrue(rp.tunnel_state(data)[2])
        peer.update(online=False)
        self.assertEqual(rp.tunnel_state(data)[0],'Нет связи')
        data['wireguard']['peer']=[peer,peer]
        with self.assertRaises(rp.Stop):rp.tunnel_state(data)
    def test_autocopy(self):
        pair=(b'external-controller: 127.0.0.1:9090',b'provider')
        state={'PROXY':dict(type='Selector',now='A')}
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)),patch.object(rp,'read',return_value=pair) as reader,patch.object(rp,'proxies',return_value=state):
            self.assertTrue(rp.autosave(0,{}))
            self.assertFalse(rp.autosave(0,{}))
            state['PROXY']['now']='B'
            self.assertTrue(rp.autosave(0,{}))
            self.assertEqual(len(rp.history_files(0)),2)
            self.assertEqual(rp.history_files(1),[])
            reader.side_effect=[pair,(pair[0],b'changed')]
            with self.assertRaises(rp.Stop):rp.autosave(1,{})
            self.assertEqual(rp.history_files(1),[])
    def test_roster(self):
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)),patch.object(rp,'cfg',[dict(model='X',host='a'),dict(model='X',host='b')]):
            self.assertEqual(len(rp.roster(0,[dict(name='A')])),1)
            self.assertEqual(len(rp.roster(0,[dict(name='A',alive=False)])),1)
            self.assertEqual(len(rp.roster(0,[dict(name='B')])),3)
            self.assertEqual(rp.roster(1),[])
            for value in [[],[dict(name='https://invalid')]]:
                with self.assertRaises(rp.Stop):rp.roster(0,value)
            self.assertEqual(len(rp.roster(0)),3)
    def test_reserve(self):
        ps={'ABVPN PRO Резервирование':dict(type='Fallback',all=list('abc'))}
        for n in range(4):
            items=[dict(name=k,alive=i<n) for i,k in enumerate('abc')]
            self.assertEqual(bool(rp.reserve_info(ps,items)[2]),n<3)
        self.assertTrue(rp.reserve_info(ps,[])[2])
    def test_domain_rules(self):
        source=b'rules:\r\n'+b'  - AND,((SRC-IP-CIDR,192.0.2.1/32),(SRC-PORT,1234)),DIRECT\r\n'*2+b'  - MATCH,PROXY\r\n'
        y=rp.domain_rule(source,'Example.org','DIRECT')
        self.assertIn(b'  - DOMAIN,example.org,DIRECT\r\n  - MATCH',y)
        self.assertEqual(y,rp.domain_rule(y,'example.org','DIRECT'))
        z=rp.domain_rule(y,'example.org','PROXY')
        self.assertIn(b'DOMAIN,example.org,PROXY',z)
        self.assertEqual(source,rp.domain_rule(z,'example.org','Удалить'))
        for bad in ['https://example.org','example.org,REJECT','localhost','192.0.2.1','*.example.org']:
            with self.assertRaises((ValueError,rp.Stop)):rp.domain_rule(source,bad,'PROXY')

    def test_sampling(self):
        with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)),patch.object(rp,'cfg',[dict(model='X',host='a'),dict(model='X',host='b')]):
            def sample(days,ms):
                return dict(time=rp.datetime.datetime.fromtimestamp(rp.time.time()-days*86400,rp.datetime.timezone.utc).isoformat(),delay=ms)
            items=[dict(name='Demo',history=[sample(0,20),sample(2,0),sample(12,40),sample(31,13)])]
            self.assertEqual(rp.observations(0,items)[0][1],'1')
            self.assertEqual(rp.observations(0,items,7)[0][1:3],('2','50.0%'))
            self.assertEqual(rp.observations(0,days=30)[0][1:4],('3','66.7%','30 мс'))
            self.assertEqual(rp.observations(1),[])

    def test_unsafe_archive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'20000101-000000.tar'
            with rp.tarfile.open(p,'w') as t:t.addfile(rp.tarfile.TarInfo('../outside'))
            p.with_suffix('.sha256').write_text(rp.h(p.read_bytes())+'  '+p.name)
            with self.assertRaisesRegex(rp.Stop,'путь'):rp.recovery_script(p)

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
        api=lambda path:{'/version':{'version':'1'},'/proxies':{'proxies':{'PROXY':{'now':'X'}}},'/providers/proxies/ABVPN-source':{'updatedAt':'2023-11-14T22:13:20Z','proxies':[{'name':'Demo'}]}}.get(path,{'delay':44})
        with patch.object(rp,'module',return_value={'api':api}),patch.object(rp,'ssh',return_value=b'200000\non\non\n0\n1700000100\n1700000000\n1700000000 END 0\n'):
            with tempfile.TemporaryDirectory() as d,patch.object(rp,'ROOT',Path(d)):
                rows,alarms,chain=rp.report(0)
            self.assertFalse(alarms)
            self.assertTrue(any(x[1]=='Запуск ABVPN №1' and x[-1]=='Успешно' for x in rows))
            self.assertTrue(any(x[1]=='Чтение Mihomo' and x[-1]=='Время согласуется' for x in rows))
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
