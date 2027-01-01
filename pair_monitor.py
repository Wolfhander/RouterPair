"""Local observations for RouterPair. No credentials in transferable profiles."""
import ctypes as ct
import hashlib,ipaddress,json,re,time,urllib.parse
from pathlib import Path

def portable(records):
    if len(records)!=2:raise ValueError()
    result=[]
    for r in records:
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,48}',r['model']):raise ValueError()
        if not 1<=int(r['port'])<=65535:raise ValueError()
        item=dict(model=r['model'],port=str(int(r['port'])),key='',hosts='')
        for k in ('host','torrent'):item[k]=str(ipaddress.IPv4Address(r[k]))
        for k in ('panel','ui'):
            u=urllib.parse.urlsplit(r[k])
            if u.scheme not in ('http','https') or not u.hostname or not re.fullmatch('[a-z0-9.-]+',u.hostname):raise ValueError()
            item[k]=u.scheme+'://'+u.hostname+(':'+str(u.port) if u.port else '')
        result.append(item)
    return result

class Blob(ct.Structure):
    _fields_=[('size',ct.c_uint32),('data',ct.c_void_p)]

def protect(data,decode=False):
    buf=ct.create_string_buffer(data)
    src=Blob(len(data),ct.addressof(buf));dst=Blob()
    fn=ct.windll.crypt32.CryptUnprotectData if decode else ct.windll.crypt32.CryptProtectData
    if not fn(ct.byref(src),None,None,None,None,1,ct.byref(dst)):raise ct.WinError()
    try:return ct.string_at(dst.data,dst.size)
    finally:ct.windll.kernel32.LocalFree(ct.c_void_p(dst.data))

def file(root,c):
    return root/('network-'+hashlib.sha256((c['model']+'|'+c['host']).encode()).hexdigest()+'.json')

def read(root,c):
    f=file(root,c)
    return json.loads(f.read_text('utf8')) if f.exists() else {}

def mesh_versions(call,mesh,base):
    results=[]
    for j,m in enumerate(mesh.get('members',[])):
        cid=m.get('id')
        version,note='Нет данных',''
        if cid:
            for k,method in enumerate(('get_device_info','get_device')):
                try:
                    data=call(method,dict(cid=cid),base+2*j+k)
                    v=data['release'] if k else data['body']['version']
                    if re.fullmatch('[a-zA-Z0-9._+-]{1,48}',v):
                        version,note=v,'Из облака' if k else 'С устройства'
                        break
                except Exception:continue
        results.append((version,note))
    return results

def clients(db,section,mesh,stamp):
    hosts=section['hosts']
    if not isinstance(hosts,list) or not hosts or len(hosts)!=section['total']:raise ValueError()
    old=db.get('clients',{})
    current={};events=[];alerts=[]
    unique={}
    for v in hosts:
        mac=v.get('mac','').upper().replace('-',':')
        if not re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}',mac) or type(v.get('active'))!=bool:raise ValueError()
        if mac not in unique or v['active']:unique[mac]=v
    if sum(v['active'] for v in hosts)!=section['active']:raise ValueError()
    for mac,v in unique.items():
        name=re.sub(r'[\x00-\x1f]',' ',str(v.get('name') or v.get('hostname') or 'Без имени'))[:64]
        ip=str(ipaddress.ip_address(v['ip'])) if v.get('ip') else '—'
        active=v['active']
        prev=old.get(mac)
        last=(prev or {}).get('last_ip') or (prev or {}).get('ip')
        if ip in ('0.0.0.0','—','::'):ip='—'
        current[mac]=dict(name=name,ip=ip,on=active,seen=stamp if active else (prev or {}).get('seen',0),
                          last_ip=ip if ip!='—' else last)
        if old and active and (not prev or not prev.get('seen')):
            events.append([stamp,'Новый MAC',name,ip,mac]);alerts.append(name+' • '+mac)
        elif prev and prev['on']!=active:
            events.append([stamp,'Подключён' if active else 'Отключён',name,ip,mac])
        elif old and not prev:
            events.append([stamp,'Новая запись',name,ip,mac])
    for mac,v in old.items():
        if mac not in current and v['on']:
            events.append([stamp,'Нет в списке',v['name'],v['ip'],mac])
    db.update(clients=current,events=(events+db.get('events',[]))[:1000],stamp=stamp,
              mesh=[(str(m.get('model','Mesh'))[:48],str(m.get('ip') or '—'),m.get('state')=='online',m.get('associations')) for m in mesh.get('members',[])])
    return alerts

def sample(db,stamp,system,stat,delay):
    used,total=map(int,system['memory'].split('/'))
    cpu=float(system['cpuload']);ram=100*used/total
    if not (0<=cpu<=100 and 0<=ram<=100):raise ValueError()
    rx=tx=None
    if stat:
        now=[float(stat['timestamp']),int(stat['rxbytes']),int(stat['txbytes']),stat['wan']]
        prev=db.get('counter')
        if prev and prev[3]==now[3] and 0<now[0]-prev[0]<=1800 and now[1]>=prev[1] and now[2]>=prev[2]:
            rx,tx=[round((now[i]-prev[i])*8/(now[0]-prev[0])/1e6,3) for i in [1,2]]
        db['counter']=now
    rows=db.get('samples',[])
    if rows and stamp-rows[-1][0]<5:return
    db['samples']=[s for s in rows if s[0]>=stamp-30*86400][-7999:]+[[stamp,cpu,round(ram,1),rx,tx,delay]]

def norm(mac):
    return str(mac or '').upper().replace('-',':')

def link_details(h):
    def num(key):
        x=h.get(key)
        return x if type(x) in (float,int) and 0<x<1000000 else None
    if h.get('ap'):
        radio=str(h['ap']).split('/')[0]
        band={'WifiMaster0':'2,4 ГГц','WifiMaster1':'5 ГГц'}.get(radio,'')
        items=['Wi-Fi '+band]
        if type(h.get('rssi')) in (int,float) and -130<h['rssi']<0:
            items.append(str(h['rssi'])+' дБм')
        if num('txrate'):items.append(f"TX {h['txrate']} Мбит/с")
        return '  ·  '.join(items)
    if h.get('port') is not None:
        return 'Ethernet  ·  порт '+str(h['port'])[:8]+(f"  ·  {h['speed']} Мбит/с" if num('speed') else '')
    return 'Подключение не определено'

def topology(db,call,d,mesh,base):
    members=mesh.get('members',[])
    db['mesh_macs']=[norm(m.get('mac')) for m in members]
    errors=[]
    try:
        data=call('get_router_state',dict(cid=d['cid'],raw=True,sections=['clients']),base)
        for h in data['sections']['clients']['raw']['show']['device-list']['host']:
            v=db['clients'].get(norm(h.get('mac')))
            if v and h.get('active') and v['on']:
                v['link']=link_details(h)
                for key in ('rxbytes','txbytes','rssi'):
                    if type(h.get(key)) in (int,float):v[key]=h[key]
    except Exception:errors.append('порты')
    seen={}
    for j,node in enumerate([d]+members):
        if j and node.get('state')!='online':continue
        try:
            resp=call('cli_show',dict(cid=node['id'] if j else d['cid'],command='show associations'),base+1+j)
            for h in resp['router_response']['parse'].get('station',[]):
                mac=norm(h.get('mac'))
                if mac in db['clients'] and db['clients'][mac]['on']:
                    seen.setdefault(mac,{})[j]=link_details(h)
        except Exception:errors.append('Wi-Fi '+str(j+1))
    for mac,hits in seen.items():
        if len(hits)==1:
            j,link=next(iter(hits.items()))
            db['clients'][mac].update(parent=j,link=link)
    history=db.setdefault('signals',{})
    stamp=db.get('stamp',0)
    for mac,v in db['clients'].items():
        if v['on'] and -130<v.get('rssi',0)<0:
            samples=history.setdefault(mac,[])
            if not samples or stamp-samples[-1][0]>=10:samples.append([stamp,v['rssi']])
    db['signals']={k:[x for x in a if x[0]>=stamp-30*86400][-3000:] for k,a in history.items() if a and a[-1][0]>=stamp-30*86400}
    return errors

def paired_signal(db,left,right,hours,now):
    history=db.get('signals',{})
    a,b=(dict(history.get(mac,[])) for mac in (left,right))
    return [(t,a[t],b[t]) for t in sorted(a.keys() & b.keys())
            if now-hours*3600<=t<=now and -130<a[t]<0 and -130<b[t]<0]

def client_count(n):
    word='клиентов' if 11<=n%100<=14 else {1:'клиент',2:'клиента',3:'клиента',4:'клиента'}.get(n%10,'клиентов')
    return f'{n} {word} в сети'

def sort_key(item,mode):
    mac,v=item
    if mode=='IP':
        try:return int(ipaddress.ip_address(v['ip'] if v['ip']!='—' else v.get('last_ip')))
        except ValueError:return 2**129
    if mode=='Сигнал':return v.get('rssi',1)
    return v['name'].casefold()

def matches(query,name,ip,mac):
    q=query.strip().casefold()
    compact=re.sub('[:-]','',q)
    return q in (name+' '+ip+' '+mac).casefold() or bool(compact and compact in norm(mac).replace(':','').lower())

def collect(root,cfg,atomic,call,devices,checks=None,addresses=None):
    alerts=[];errors=[]
    for i,c in enumerate(cfg):
        try:
            d,=[x for x in devices if x['hw_id']==c['model']]
            db=read(root,c)
            response=call('get_router_state',dict(cid=d['cid'],sections=['mesh','clients','internet']),110+i*10)['sections']
            if addresses is not None:
                try:
                    line,=[w for w in response['internet']['summary']['wan'] if w['link']=='up']
                    addresses[i]=line['address']
                except (KeyError,ValueError,TypeError):pass
            stamp=int(time.time())
            try:
                mesh=response.get('mesh',{}).get('summary') or {}
                new=clients(db,response['clients']['summary'],mesh,stamp)
                db['mesh_versions']=mesh_versions(call,mesh,2000+i*1000)
                alerts.extend(c['model']+' • '+x for x in new)
                errors.extend(c['model']+' • '+e for e in topology(db,call,d,mesh,5000+i*1000))
            except Exception:errors.append(c['model']+' • клиенты')
            try:
                def show(cmd,j):
                    return call('cli_show',dict(cid=d['cid'],command='show '+cmd),110+i*10+j)['router_response']['parse']
                system=show('system',1)
                stat=None
                try:
                    wan,=[x['id'] for x in response['internet']['summary']['wan'] if x['link']=='up']
                    if re.fullmatch(r'[A-Za-z]+[0-9]+',wan):
                        stat=show('interface '+wan+' stat',2)
                        stat['wan']=wan
                except Exception:pass
                delay=None
                if checks:
                    for _,key,val,_ in checks[i][0]:
                        if key=='Тест PROXY' and val.split()[0].isdigit():delay=int(val.split()[0])
                sample(db,stamp,system,stat,delay)
            except Exception:errors.append(c['model']+' • графики')
            atomic(file(root,c),json.dumps(db,ensure_ascii=False).encode())
        except Exception:errors.append(c['model'])
    return alerts,errors

def clock(t):return time.strftime('%d.%m %H:%M',time.localtime(t)) if t else '—'

def graph(canvas,series,index,days,colors):
    canvas.delete('all')
    w=max(360,canvas.winfo_width());height=max(190,canvas.winfo_height())
    end=int(time.time());start=end-days*86400
    sets=[[(v[0],v[index]) for v in records if start<=v[0]<=end and v[index] is not None] for records in series]
    if not any(sets):
        canvas.create_text(w/2,height/2,text='Ожидаются замеры. Для скорости нужны два опроса WAN.',fill='#395467')
        return
    first=max(start,min(s[0][0] for s in sets if s)-30)
    end=max(first+60,end)
    peak=100 if index<=2 else max(0.01,max(y for s in sets for _,y in s)*1.12)
    left,right,top,bottom=70,w-45,24,height-48
    for j in range(5):
        y=top+(bottom-top)*j/4
        canvas.create_line(left,y,right,y,fill='#deeaef')
        canvas.create_text(left-9,y,text=f'{peak*(1-j/4):.3g}',anchor='e',fill='#475c70')
        x=left+(right-left)*j/4
        canvas.create_text(x,bottom+20,text=clock(first+(end-first)*j/4),fill='#475c70')
    for s,color in zip(sets,colors):
        prev=None
        for stamp,val in s:
            x=left+(right-left)*(stamp-first)/(end-first);y=bottom-(bottom-top)*val/peak
            if prev and stamp-prev[2]<=1800:canvas.create_line(*prev[:2],x,y,width=2,fill=color)
            if len(s)<100 or not prev or stamp-prev[2]>1800:canvas.create_oval(x-3,y-3,x+3,y+3,fill=color,outline='')
            prev=x,y,stamp
