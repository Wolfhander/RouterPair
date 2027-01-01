"""Mihomo pair. Windows OpenSSH, pinned hosts. No credentials in this file."""
from pathlib import Path
import base64, hashlib, subprocess as sp, sys, os, re, json, time, datetime, tempfile, shutil, runpy, io, tarfile, msvcrt
from urllib.parse import quote
from shlex import quote as sq

import ipaddress, urllib.parse
import pair_monitor as pm
VERSION="3.16.0"
REPO="Wolfhander/RouterPair"
ROOT=Path(os.environ["LOCALAPPDATA"])/"RouterPair"
ROOT.mkdir(exist_ok=True)
D=Path.home()/".ssh"
PROFILE=ROOT/"devices.json"
BASE='/opt/etc/mihomo'
Y='config.yaml'
P='providers/abvpn.yaml'
URL='http://127.0.0.1:9090'
class Stop(Exception):pass
def check(b,s):
    if not b: raise Stop(s)
def h(b):return hashlib.sha256(b).hexdigest()
def atomic(f,b):
    f.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=f.parent,delete=False) as t:t.write(b)
    os.replace(t.name,f)

def validate(r):
    for k in ('host','torrent'):
        check(str(ipaddress.IPv4Address(r[k]))==r[k],'Укажи IPv4 для SSH и торрента')
    check(r['port'].isdigit() and 0<int(r['port'])<=65535,'Недопустимый порт')
    for k in ('panel','ui'):
        u=urllib.parse.urlsplit(r[k])
        check(u.scheme in ('http','https') and u.hostname and not u.username and not u.password and not u.query and not u.fragment,'Нужен адрес HTTP или HTTPS без паролей и параметров')
    check(re.fullmatch(r'[A-Za-z0-9._-]{1,48}',r['model']),'Укажи модель')
    for k in ('key','hosts'):
        f=Path(r[k])
        check(f.is_absolute() and not r[k].startswith(('\\','/')) and not any(c in r[k] for c in '"%\r\n') and f.is_file(),'Выбери локальные файлы SSH')
    check(r['key'].endswith('.pub'),'Выбери открытый ключ .pub')
    check(Path(r['key']).read_bytes().startswith(b'ssh-ed25519 '),'Нужен открытый ключ Ed25519')
def rewrite(data,src,dst):
    ipaddress.IPv4Address(src);ipaddress.IPv4Address(dst)
    count=0;out=[]
    for line in data.splitlines(keepends=True):
        if line.strip().startswith(b'- AND,((') and b'SRC-PORT,' in line and line.strip().endswith(b',DIRECT'):
            line,n=re.subn(rb'SRC-IP-CIDR,'+re.escape(src.encode())+rb'/32(?=\))',b'SRC-IP-CIDR,'+dst.encode()+b'/32',line)
            count+=n
        out.append(line)
    check(count==2,'Ожидаются два правила AND с SRC-IP-CIDR /32 и SRC-PORT для торрента')
    return b''.join(out)
def module(remote):
    r=cfg[int(remote)]
    validate(r)
    m=dict(HOST=r['host'],port=r['port'],KEY=Path(r['key']),HOSTS=Path(r['hosts']),BIN=Path(os.environ['SystemRoot'])/'System32/OpenSSH',verify=lambda:validate(r))
    def api(path,method='GET',body=None):
        cmd="curl -q --noproxy '*' -fsS --max-time 20 -X "+method
        if body is not None:cmd+=" -H 'Content-Type: application/json' --data-binary "+sq(json.dumps(body,ensure_ascii=False))
        raw=ssh(m,cmd+' '+sq(URL+path))
        return json.loads(raw) if raw.strip() else {}
    m['api']=api
    return m

def ssh(m,cmd,data=b'',timeout=100):
    m['verify']()
    opts=['BatchMode=yes','HostKeyAlgorithms=ssh-ed25519','GlobalKnownHostsFile=none','UserKnownHostsFile="'+m['HOSTS'].as_posix()+'"','StrictHostKeyChecking=yes','PreferredAuthentications=publickey','IdentitiesOnly=yes','ClearAllForwardings=yes','ForwardAgent=no','ConnectTimeout=8','ServerAliveInterval=8','ServerAliveCountMax=2']
    args=[m['BIN']/'ssh.exe','-F','none','-T','-p',m['port'],*sum((['-o',v] for v in opts),[]),'-i',m['KEY'],'root@'+m['HOST'].split()[0], 'export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin\nset -eu\numask 077\ncd '+BASE+'\n'+cmd]
    if 'compare_until' in m:
        step='YAML' if 'cat config.yaml' in cmd else 'Подписка' if 'providers/abvpn.yaml' in cmd else 'Mihomo API'
        label=m['HOST']+' • '+step
        timeout=min(timeout,18,m['compare_until']-time.monotonic())
        check(timeout>0,label+' • истекли 45 с сравнения')
    try:p=sp.run(args,input=data,capture_output=True,timeout=timeout,creationflags=sp.CREATE_NO_WINDOW)
    except sp.TimeoutExpired:
        if 'compare_until' in m:raise Stop(label+' • превышено время ожидания SSH') from None
        raise Stop(m['HOST']+' • тайм-аут SSH. Проверь состояние перед повтором.') from None
    markers=re.findall(r'(?m)^PAIR_[A-Z_]+$',p.stdout.decode(errors='ignore'))
    errors={51:'Нет необходимой команды Entware',52:'Не запущен crond',53:'Каталог ABVPN является ссылкой',54:'Не совпадает контрольная сумма',55:'Проверь каталог ABVPN',56:'На NC уже есть другие файлы ABVPN',57:'Занят путь abvpn-update',58:'Изменился скрипт NC',59:'Не удалось прочитать crontab',60:'Уже есть другое расписание ABVPN',61:'Проверь файл поставщика',62:'Пробное обновление или проверка прокси не прошли. Запрошен откат списка.',63:'Расписание изменилось',64:'Не удалось записать расписание',65:'Расписание не подтверждено',66:'Проверь запуск crond'}
    check(not p.returncode,'SSH '+m['HOST'].split()[0]+' код '+str(p.returncode)+' '+errors.get(p.returncode,'')+' '+','.join(markers))
    return p.stdout
def read(m):
    y=ssh(m,'test ! -L config.yaml && test -s config.yaml || exit 11\ncat config.yaml')
    p=ssh(m,'test ! -L providers && test ! -L providers/abvpn.yaml || exit 12\nif test -f providers/abvpn.yaml; then cat providers/abvpn.yaml; fi')
    check(b'proxy-groups:' in y and len(y)<2**20 and len(p)<4*2**20,'Проверь файлы')
    return y,p
def save(label,pair,sel):
    folder=ROOT/label
    folder.mkdir(exist_ok=True)
    blobs=[*pair,json.dumps(sel,sort_keys=True).encode()]
    sig=h(b'\0'.join(blobs))
    now=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    files=sorted(folder.glob('20*.tar'))
    if files and files[-1].name.startswith(now[:8]) and files[-1].stem.endswith(sig):
        try:
            if unpack(files[-1])==(pair,sel):return
        except (Stop,ValueError,OSError,tarfile.TarError):pass
    f=folder/(now+'-'+sig+'.tar')
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w') as t:
        for name,b in zip([Y,P,'selectors.json'],blobs):
            if b:
                a=tarfile.TarInfo(name);a.size=len(b);a.mode=0o600;t.addfile(a,io.BytesIO(b))
    atomic(f,buf.getvalue())
    check(f.read_bytes()==buf.getvalue(),'Копия не проверена')
    print(label,'backup',now)
def proxies(m):return m['api']('/proxies')['proxies']
def selectors(ps):
    return {k:v['now'] for k,v in ps.items() if v.get('type')=='Selector' and k!='GLOBAL' and v.get('now')}
def choose(m,sel):
    ps=proxies(m)
    for k,v in sel.items():
        check(v in ps.get(k,{}).get('all',[]),'Нет выбранного узла в группе')
        if ps[k]['now']!=v:m['api']('/proxies/'+quote(k,safe=''),'PUT',{'name':v})
def verify(m,sel):
    ps=proxies(m)
    check(selectors(ps)==sel,'Селекторы не совпали')
    g=ps.get('PROXY',{})
    check(bool(g.get('all')),'Нет узлов PROXY')
    delay=m['api']('/proxies/PROXY/delay?timeout=8000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204')['delay']
    check(delay>0,'Проверка PROXY')


RELOAD="""curl -q --noproxy '*' -fsS --max-time 25 -X PUT -H 'Content-Type: application/json' --data '{"path":"/opt/etc/mihomo/config.yaml"}' http://127.0.0.1:9090/configs?force=true"""
def stage(m,old,new,sel,previous):
    d='.pair-'+os.urandom(8).hex()
    print('Проверка',m['HOST'].split()[0],flush=True)
    ssh(m,'mkdir '+d+'\ncat > '+d+'/new',new[0])
    script=r"""
d=DIRNAME
echo PAIR_CHECK
test "$(sha256sum "$d/new" | cut -d ' ' -f1)" = YNEW || exit 31
test ! -L providers && test ! -L providers/abvpn.yaml && test ! -L config.yaml || exit 33
mkdir -p providers
test "$(sha256sum config.yaml | cut -d ' ' -f1)" = YOLD || exit 34
cp config.yaml "$d/old"
cat > "$d/undo" <<'EOF'
set -eu
export PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin
cd /opt/etc/mihomo
d=DIRNAME
sleep 150
if test ! -e "$d/commit"; then
 if test -e "$d/changed"; then
  mv "$d/old" config.yaml

  RELOAD_CMD >/dev/null
 fi
fi
rm -f "$d/old" "$d/oldp" "$d/changed" "$d/commit" "$d/new" "$d/provider" "$d/undo"
rmdir "$d"
rmdir .pair-active
EOF
mkdir .pair-active || exit 37
nohup sh "$d/undo" </dev/null >/dev/null 2>&1 &
guard=$!
sleep 1
kill -0 "$guard" || exit 38
echo PAIR_ARMED
touch "$d/changed"

mihomo -t -d /opt/etc/mihomo -f "/opt/etc/mihomo/$d/new" >/dev/null 2>&1 || exit 39
echo PAIR_VALID
test "$(sha256sum config.yaml | cut -d ' ' -f1)" = YOLD || exit 40
mv "$d/new" config.yaml
RELOAD_CMD >/dev/null || exit 41
echo PAIR_LOADED
"""
    restore=[]
    for k,v in previous.items():
        body=sq(json.dumps({'name':v},ensure_ascii=False))
        restore.append("curl -q --noproxy '*' -fsS --max-time 3 -X PUT -H 'Content-Type: application/json' --data "+body+" "+sq(URL+'/proxies/'+quote(k,safe=''))+" >/dev/null || true")
    for a,b in [('DIRNAME',d),('YOLD',h(old[0])),('YNEW',h(new[0])),('POLD',h(old[1])),('PNEW',h(new[1])),('EMPTYHASH',h(b'')),('RELOAD_CMD',RELOAD)]:script=script.replace(a,b)
    script=script.replace('  '+RELOAD+' >/dev/null\n','  '+RELOAD+' >/dev/null\n'+'\n'.join(restore)+'\n',1)
    check(len(script)<24000,'Слишком много групп для отката')
    started=time.monotonic()
    ssh(m,script)
    time.sleep(3)
    choose(m,sel)
    verify(m,sel)
    check(read(m)==new and time.monotonic()-started<120,'Время или содержимое не совпали')
    ssh(m,'test -f '+d+'/undo && touch '+d+'/commit')
    record('Конфигурация проверена и применена')
import tkinter as tk
from tkinter import ttk,messagebox
import queue,threading,webbrowser,urllib.request,xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
WIN=Path(os.environ['SystemRoot'])/'System32'
def diff_sections(data):
    sections={'@':[]}
    key='@'
    for line in data.decode('utf-8-sig').splitlines(keepends=True):
        match=re.match(r'^([a-zA-Z0-9_-]+):',line)
        if match:key=match[1]
        sections.setdefault(key,[]).append(line)
    return sections

def diff_label(s):
    if not isinstance(s,str) or not re.fullmatch(r'[\w .#()|+–—❯🇦-🇿-]{1,90}',s) or re.search(r'[a-zA-Z0-9_-]{24,}',s):
        return 'Скрыто'
    return s

def pair_details(target,current,x,y):
    import difflib
    a,b=map(diff_sections,(target,current))
    rows=[]
    def rule(line):
        value=line.strip().removeprefix('- ').strip()
        if re.fullmatch(r'DOMAIN(?:-SUFFIX)?,[a-zA-Z0-9.-]+,(?:DIRECT|PROXY)|MATCH,(?:DIRECT|PROXY)',value):
            return value
        return 'Скрытая строка • '+h(line.encode())[:8]
    for key in sorted(set(a)|set(b)):
        left,right=a.get(key,[]),b.get(key,[])
        if left==right:continue
        if key!='rules':
            label=key if key in ('dns','proxies','proxy-groups','proxy-providers','rule-providers','tun','sniffer','hosts','listeners','profile','mode','log-level') else 'Прочее'
            rows.append((label,'Раздел • '+h(''.join(right).encode())[:8] if right else '—','Раздел • '+h(''.join(left).encode())[:8] if left else '—'))
            continue
        for op,i,j,k,l in difflib.SequenceMatcher(None,right,left,autojunk=False).get_opcodes():
            if op=='equal':continue
            for n in range(max(j-i,l-k)):
                if (right[i+n].strip() if i+n<j else '') in ('','rules:') and (left[k+n].strip() if k+n<l else '') in ('','rules:'):continue
                old=rule(right[i+n]) if i+n<j else '—'
                new=rule(left[k+n]) if k+n<l else '—'
                rows.append(('Правила • строка '+str((i if new=='—' else k)+n+1),old,new))
    if target!=current and not rows:rows.append(('Порядок разделов / кодировка','Текущий YAML','YAML основного'))
    for key in sorted(set(x)|set(y)):
        if x.get(key)!=y.get(key):rows.append(('Группа • '+diff_label(key),diff_label(y.get(key,'—')),diff_label(x.get(key,'—'))))
    return rows

def mirror(preview,revision=None):
    check(cfg[0]['host']!=cfg[1]['host'],'Укажи разные IP для SSH')
    with (ROOT/'lock').open('a+b') as f:
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        check(not (ROOT/'pending').exists(),'Проверь предыдущую незавершённую операцию')
        k,n=module(False),module(True)
        if preview:k['compare_until']=n['compare_until']=time.monotonic()+45
        a,b=read(k),read(n)
        check(a[0].count(b'external-controller: 127.0.0.1:9090')==1,'Требуется локальный контроллер 127.0.0.1:9090')
        x,y=selectors(proxies(k)),selectors(proxies(n))
        check(x.get('PROXY'),'Нет активной группы')

        target=(rewrite(a[0],cfg[0]['torrent'],cfg[1]['torrent']),b[1])
        diff=[name for name,u,v in zip(['YAML','поставщик','выбор групп'],[*target,x],[*b,y]) if u!=v]
        if not diff:return 'Правила и выбор совпадают. Файлы подписок обновляются отдельно.'
        sig=h(b'\0'.join([a[0],b[0],json.dumps([x,y,cfg],sort_keys=True).encode()]))
        if preview:return dict(rows=pair_details(target[0],b[0],x,y),revision=sig)
        check(sig==revision,'Снимок устарел. Повтори сравнение.')
        save('KN',a,x);save('NC',b,y)
        check(read(k)==a and read(n)==b and selectors(proxies(k))==x and selectors(proxies(n))==y,'Настройки изменились. Сравни ещё раз.')
        if target!=b:stage(n,b,target,x,y)
        else:
            try:choose(n,x);verify(n,x)
            except Exception:
                choose(n,y)
                raise
        check(read(n)==target and selectors(proxies(n))==x,'Не удалось подтвердить перенос')
        save('NC',target,x)
        return 'Готово. Ведомый проверен. Копии сохранены.'
def github(repo,path):
    req=urllib.request.Request('https://api.github.com/repos/'+repo+'/releases'+path,headers={'User-Agent':'RouterPair-Windows'})
    with urllib.request.urlopen(req,timeout=10) as f:return json.loads(f.read(6000000))
def release(repo):
    try:return github(repo,'/latest')['tag_name']
    except Exception:return '?'
def digests():
    try:return {a.get('digest'):r['tag_name'] for r in github('zxc-rv/XKeen-UI','?per_page=30') for a in r['assets'] if a.get('digest')}
    except Exception:return {}
def xkeen_release():
    try:
        tags=[r.get('tag_name','').lstrip('v') for r in github('jameszeroX/XKeen','?per_page=30')
              if not r.get('draft') and not r.get('prerelease')]
        return max((t for t in tags if re.fullmatch(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?',t)),
                   key=lambda t:tuple(map(int,t.split('.'))),default='?')
    except Exception:return '?'
def xkeen_label(raw,latest):
    m=re.search(r'(?m)^xkeen\s+-\s+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:-\d+)?\s*$',raw)
    if not m:return 'не определена'
    a=m[1]
    if latest=='?':return a+'  ·  релиз неизвестен'
    def parts(t):return (tuple(map(int,t.split('.')))+(0,))[:3]
    if parts(a)==parts(latest):return a+'  •  актуально'
    return a+('  →  ' if parts(a)<parts(latest) else '  ·  релиз ')+latest
def actual(remote):
    try:
        m=module(remote)
        raw=ssh(m,"p=$(pidof xkeen-ui | awk '{print $1}'); if test -n \"$p\"; then sha256sum /proc/$p/exe | cut -d ' ' -f1; else echo off; fi; opkg list-installed xkeen 2>/dev/null || true",timeout=18).strip().decode()
    except Exception:return ('offline','?','')
    try:v=m['api']('/version')['version']
    except Exception:v='?'
    sha,_,pkg=raw.partition('\n')
    return sha,v,pkg
def label(a,b):
    if a=='?' or b=='?':return a+'  ·  релиз '+b
    def ver(t):
        v=re.search(r'(\d+)\.(\d+)\.(\d+)',t)
        return tuple(map(int,v.groups())) if v else None
    if a==b or (ver(a) and ver(a)==ver(b)):return a+'  •  актуально'
    if ver(a) and ver(b) and ver(a)<ver(b):return a+'  →  '+b
    return a+'  ·  релиз '+b
def check_versions():
    with ThreadPoolExecutor(8) as pool:
        fw=pool.submit(firmware)
        stats=[pool.submit(device,i) for i in [False,True]]
        u=pool.submit(release,'zxc-rv/XKeen-UI')
        v=pool.submit(release,'MetaCubeX/mihomo')
        xk=pool.submit(xkeen_release)
        table=pool.submit(digests)
        data=[pool.submit(actual,r) for r in (False,True)]
        rows=[]
        for i,item in enumerate(data):
            system=fw.result()[i]
            extra=stats[i].result()
            sha,core,pkg=item.result()
            if sha=='offline':rows.append((system,'Нет ответа SSH','Не проверено',extra,'Не проверено'));continue
            ui=table.result().get('sha256:'+sha,'не определена' if sha!='off' else 'остановлена')
            rows.append((system,label(ui,u.result()),label(core,v.result()),extra,xkeen_label(pkg,xk.result())))
        return rows
import winreg
class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):return None
def firmware(session=False):
    out=['нет данных']*2
    try:
        vault=ROOT/'cloud.dpapi'
        if vault.exists():token=pm.protect(vault.read_bytes(),True).decode()
        else:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,'Environment') as k:
                token=winreg.QueryValueEx(k,'NETCRAZE_ROUTER_MCP_TOKEN')[0]
        headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','Content-Type':'application/json'}
        def rpc(method,args,i):
            q=dict(jsonrpc='2.0',method=method,params=args)
            if i:q['id']=i
            req=urllib.request.Request('https://mcp.netcraze.cloud/mcp',json.dumps(q).encode(),headers)
            with urllib.request.build_opener(Direct).open(req,timeout=8) as r:
                if i==1 and r.headers.get('Mcp-Session-Id'):headers['Mcp-Session-Id']=r.headers['Mcp-Session-Id']
                if not i:return
                if r.headers.get_content_type()=='text/event-stream':
                    data=next(l[5:] for l in r if l.startswith(b'data:') and b'"result"' in l)
                else:data=r.read(1500000)
            return json.loads(data)['result']
        info=rpc('initialize',dict(protocolVersion='2025-06-18',capabilities={},clientInfo=dict(name='RouterPair',version='2.0')),1)
        headers['MCP-Protocol-Version']=info['protocolVersion']
        rpc('notifications/initialized',{},0)
        def call(name,args,i):
            data=rpc('tools/call',dict(name=name,arguments=args),i)
            return data.get('structuredContent') or json.loads(data['content'][0]['text'])
        devices=call('list_devices',{'short':True},2)['devices']
        if session:return call,devices
        for j,model in enumerate([r['model'] for r in cfg]):
            matches=[d for d in devices if d['hw_id']==model]
            if len(matches)==1:
                v=call('get_device_info',{'cid':matches[0]['cid']},3+j)['body']['version']
                if re.fullmatch('[a-zA-Z0-9._+-]{1,48}',v):out[j]=v
    except Exception:
        if session:raise Stop('Облако недоступно. Проверь токен Netcraze в разделе Подключения.')
    return out

UPHASH='25032cf46f13ea96e5fc3b3c06eeb79970049dc35fe624b3bcea6304bb57ab11'
def device(remote):
    try:
        m=module(remote)
        raw=ssh(m,r"""
df -k /opt | tail -1 | awk '{print $4}'
if pidof crond >/dev/null && crontab -l 2>/dev/null | grep -Eq '^15 4,16 \* \* \* /opt/(bin/abvpn-update|etc/abvpn/run-logged.sh)([[:space:]]|$)'; then echo on; else echo unknown; fi
if test -s providers/abvpn.yaml; then date -r providers/abvpn.yaml '+%d.%m %H:%M' 2>/dev/null || echo '-'; else echo '-'; fi
""",timeout=15).decode().splitlines()
        return 'Свободно  %.0f МБ   •   ABVPN  %s\nРасписание  %s'%(int(raw[0])/1024,raw[2],'04:15 и 16:15' if raw[1]=='on' else 'не подтверждено')
    except Exception:return 'Нет данных Entware'
def backup_pair():
    for remote in (False,True):
        m=module(remote)
        save('NC' if remote else 'KN',read(m),selectors(proxies(m)))
    os.startfile(str(ROOT))
    return 'Копии YAML, поставщика и выбора групп проверены.'
def source_file(m,name):
    check(re.fullmatch(r'[.a-zA-Z0-9_-]{1,75}',name) and name not in ('.','..'),'Имя файла ABVPN')
    path='/opt/etc/abvpn/'+name
    head='f='+sq(path)+'\ntest -f "$f" && test ! -L "$f" && test ! -L /opt/etc/abvpn || exit 47\n'
    meta=ssh(m,head+"""LC_ALL=C ls -ldn "$f" | awk '{print $3}'
wc -c < "$f"
sha256sum "$f" | awk '{print $1}'""").split()
    label='KN • '+name+' • '
    check(len(meta)==3 and meta[1].isdigit(),label+'нет данных о файле')
    check(meta[0]==b'0',label+'владелец не root')
    check(int(meta[1])<262144,label+'размер '+str(int(meta[1]))+' байт, лимит 262143')
    raw=ssh(m,head+'cat "$f"')
    check(len(raw)==int(meta[1]) and h(raw).encode()==meta[2],label+'файл изменился при чтении')
    return raw
def deploy():
    k=module(False);n=module(True)
    with (ROOT/'lock').open('a+b') as f:
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        check(h(source_file(k,'update.sh'))==UPHASH,'На KN изменилась версия обновляющего скрипта.')
        save('NC',read(n),selectors(proxies(n)))
        folder='/opt/etc/abvpn'
        files=ssh(k,'cd '+folder+'; for i in * .[!.]*; do if test -f "$i" && test ! -L "$i"; then printf "%s\\n" "$i"; fi; done').decode().splitlines()
        check('update.sh' in files and 'convert.jq' in files,'Нужна проверка структуры каталога ABVPN на KN.')
        files=[s for s in files if re.fullmatch(r'[.a-zA-Z0-9_-]{1,75}',s) and not re.search(r'\.(bak|log|old|tmp|gz|tar|yaml)$',s)]
        check(len(files)<=20,'Проверь каталог ABVPN')
        content={}
        for name in ['update.sh','convert.jq']+[v for v in files if v not in ('update.sh','convert.jq')]:
            content[name]=source_file(k,name)
        check(h(content['update.sh'])==UPHASH,'Обновляющий скрипт изменился')
        script=content['update.sh'].decode()
        check(not re.search(r'(?m)\b(reboot|poweroff|iptables|opkg|shutdown)\b',script),'Нужна проверка действий скрипта')
        d='/opt/etc/.rp-'+os.urandom(6).hex()
        ssh(n,r"""
for i in curl jq crontab sha256sum; do command -v "$i" >/dev/null || { echo "PAIR_MISSING_$(echo "$i" | tr 'a-z' 'A-Z')"; exit 51; }; done
pidof crond >/dev/null || { test -x /opt/etc/init.d/S05crond && /opt/etc/init.d/S05crond start >/dev/null && sleep 1 && pidof crond >/dev/null || exit 52; }
test ! -L /opt/etc/abvpn || exit 53
mkdir """+d)
        try:
            for name,b in content.items():
                dest=d+'/'+name
                ssh(n,'cat > '+dest+'\ntest "$(sha256sum '+dest+' | cut -d " " -f1)" = '+h(b)+' || exit 54',b)
            result=ssh(n,DEPLOY.replace('STAGED',d).replace('HASHCODE',UPHASH),timeout=130)
            check(b'CRON_OK' in result,'Нет подтверждения расписания')
        finally:
            try:ssh(n,'rm -f '+' '.join(d+'/'+name for name in content)+'; rmdir '+d+' 2>/dev/null || true')
            except Exception:pass
        return 'Ведомый • Обновление проверено. Расписание 04:15 и 16:15 по времени роутера. ПК не нужен.'
DEPLOY=r"""
d=STAGED
a=/opt/etc/abvpn
link=/opt/bin/abvpn-update
chmod 700 "$d/update.sh"
if test -e "$a"; then
 test -d "$a" && test ! -L "$a" || exit 55
 for file in "$d"/* "$d"/.[!.]*; do
  test -f "$file" || continue
  test "$(sha256sum "$file" | cut -d " " -f1)" = "$(sha256sum "$a/$(basename "$file")" | cut -d " " -f1)" || exit 56
 done
else
 mv "$d" "$a"
fi
if test -e "$link" || test -L "$link"; then
 test "$(readlink "$link")" = "$a/update.sh" || exit 57
else
 ln -s "$a/update.sh" "$link"
fi
test "$(sha256sum "$link" | cut -d ' ' -f1)" = HASHCODE || exit 58
b=$(mktemp -d /opt/etc/.rp-backup.XXXXXX)
crontab -l > "$b/before" 2>"$b/error" || { grep -Eiq 'no crontab|no such file' "$b/error" || exit 59; }
job='15 4,16 * * * /opt/bin/abvpn-update'
if grep -Fq '/opt/etc/abvpn/run-logged.sh' "$b/before"; then job='15 4,16 * * * /opt/etc/abvpn/run-logged.sh'; fi
if grep -qE 'abvpn-update|abvpn/update.sh|abvpn/run-logged.sh'  "$b/before"; then
 grep -Fxq "$job" "$b/before" || exit 60
else
 cat "$b/before" > "$b/after"
 printf '\n%s\n' "$job" >> "$b/after"
fi
test ! -L providers/abvpn.yaml && test -s providers/abvpn.yaml || exit 61
cp providers/abvpn.yaml "$b/previous"
api=http://127.0.0.1:9090/providers/proxies/ABVPN-source
reload_provider() { curl -q --noproxy '*' -fsS --max-time 12 -X PUT "$api" >/dev/null; }
probe() {
 curl -q --noproxy '*' -fsS --max-time 10 "$api" | jq -e '[.proxies[] | select(.name | contains("PRO ❯"))] | length > 0' >/dev/null &&
 curl -q --noproxy '*' -fsS --max-time 12 'http://127.0.0.1:9090/proxies/PROXY/delay?timeout=8000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204' | jq -e '.delay>0' >/dev/null
}
if ! "$link" </dev/null >/dev/null 2>&1 || ! test -s providers/abvpn.yaml || ! reload_provider || ! probe; then
 cp "$b/previous" providers/abvpn.yaml
 reload_provider || true
 exit 62
fi
if test -f "$b/after"; then
 crontab -l > "$b/check" 2>/dev/null || true
 test "$(sha256sum "$b/check" | cut -d ' ' -f1)" = "$(sha256sum "$b/before" | cut -d ' ' -f1)" || exit 63
 crontab "$b/after" || exit 64
fi
crontab -l | grep -Fxq "$job" || exit 65
pidof crond >/dev/null || exit 66
echo CRON_OK
"""



from tkinter import filedialog
import ctypes
from urllib.error import HTTPError
NAV='#102436'; INK='#142f42'; MUTE='#536e80'; BG='#f1f5f8'; TEAL='#007969'; PALE='#e2f5ee'; WHITE='#ffffff'
FIELDS=[
('model','Модель','Код устройства из раздела «Системный монитор». Укажи только модель, без серийного номера. Для облачной проверки у каждой модели должно быть одно устройство.'),
('host','IPv4 для SSH','Локальный IP первого роутера или адрес второго в VPN. Сначала проверь связь в PowerShell командой Test-NetConnection АДРЕС -Port 22. Не открывай SSH в интернет.'),
('port','Порт SSH','Порт Dropbear в Entware. Обычно 22. Проверь в настройках своего SSH-клиента.'),
('key','Ключ .pub','Выбери открытый файл Ed25519 с расширением .pub. Закрытый ключ загрузи в Windows ssh-agent командой ssh-add с путём к закрытому файлу. Проверь ssh-add -l. Программа не запрашивает пароль.'),
('hosts','Known hosts','Укажи файл known_hosts с ключом сервера Ed25519. При первом подключении через ssh проверь отпечаток по независимому каналу. После подтверждения OpenSSH запишет его в %USERPROFILE%\\.ssh\\known_hosts.'),
('panel','Адрес роутера','Базовая ссылка на веб-интерфейс роутера с http:// или https://. Для удалённого доступа используй VPN или свой адрес HTTPS. Не добавляй логин и пароль.'),
('ui','XKeen UI','Базовый адрес панели с протоколом и портом, обычно 1000. Для второго устройства укажи адрес в защищённом туннеле.'),
('torrent','IPv4 торрента','Введи адрес компьютера с qBittorrent в локальной сети этого роутера. При переносе меняются только две строки AND с SRC-IP-CIDR /32, SRC-PORT и DIRECT.')]
def load():
    if PROFILE.exists():
        try:return json.loads(PROFILE.read_text('utf8'))
        except Exception:pass
    return [dict.fromkeys([k for k,_,_ in FIELDS],'')|{'port':'22'} for _ in range(2)]
cfg=load()
def update_info():
    try:release_data=github(REPO,'/latest')
    except HTTPError as e:
        if e.code==404:return 'В GitHub пока нет доступного стабильного выпуска.'
        raise
    tag=release_data['tag_name']
    check(re.fullmatch(r'v\d+\.\d+\.\d+',tag),'Неизвестный формат версии')
    if tuple(map(int,tag[1:].split('.')))<=tuple(map(int,VERSION.split('.'))):return 'Установлена актуальная версия '+VERSION
    asset=next((x for x in release_data['assets'] if x['name']=='RouterPair.exe'),None)
    check(asset and re.fullmatch('sha256:[a-f0-9]{64}',asset.get('digest') or ''),'Нет проверяемого EXE в выпуске')
    check(asset['browser_download_url']=='https://github.com/'+REPO+'/releases/download/'+tag+'/RouterPair.exe','Неожиданный источник')
    return asset
def download(a):
    f=ROOT/'updates'/a['digest'][7:]/'RouterPair.exe'
    with urllib.request.urlopen(a['browser_download_url'],timeout=60) as r:
        check(r.url.startswith('https://'),'Требуется HTTPS')
        b=r.read(100_000_001)
    check(len(b)==a['size']<=100_000_000 and b[:2]==b'MZ' and 'sha256:'+h(b)==a['digest'],'Не совпадает SHA-256 или размер обновления')
    atomic(f,b)
    return f
DARK=False
def theme(w,dark):
    global DARK,INK,MUTE,BG,TEAL,PALE,WHITE
    DARK=dark
    INK,MUTE,BG,TEAL,PALE,WHITE=(
        ('#edf6ff','#b4c7d9','#101923','#61dfc7','#173c42','#1b2938') if dark else
        ('#142f42','#536e80','#f1f5f8','#007969','#e2f5ee','#ffffff'))
    st=ttk.Style(w)
    st.theme_use('clam')
    st.configure('.',foreground=INK,background=WHITE,fieldbackground=BG,arrowcolor=INK,
                 insertcolor=INK,bordercolor=MUTE,lightcolor=WHITE,darkcolor=BG)
    st.map('TCombobox',fieldbackground=[('readonly',BG)],foreground=[('readonly',INK)])
    st.map('Treeview.Heading',background=[('active',PALE)])
    w.option_add('*TCombobox*Listbox.background',WHITE)
    w.option_add('*TCombobox*Listbox.foreground',INK)
    w.configure(bg=BG)

def text(p,s,size=10,color=None,bold=False,**kw):
    color=color or INK
    return tk.Label(p,text=s,bg=p['bg'],fg=color,font=('Segoe UI',size,'bold' if bold else 'normal'),anchor='w',**kw)
def button(p,s,fn,primary=False,mini=False):
    bg='#007969' if primary else ('#2a4156' if DARK else '#eaf0f5');hover='#006259' if primary else ('#38566e' if DARK else '#dae6ef')
    b=tk.Button(p,text=s,command=fn,bg=bg,fg='#ffffff' if primary else INK,activebackground=hover,activeforeground='#ffffff' if primary else INK,relief='flat',bd=0,padx=7 if mini else 14,pady=4 if mini else 8,cursor='hand2',font=('Segoe UI',9,'bold'))
    b.bind('<Enter>',lambda e:b.config(bg=hover));b.bind('<Leave>',lambda e:b.config(bg=bg))
    return b
def frame(p,bg=None,**kw):return tk.Frame(p,bg=bg or WHITE,**kw)
def row(p):
    r=frame(p,p['bg']);r.pack(fill='x');return r
def logo(p):
    c=tk.Canvas(p,width=44,height=42,bg=NAV,highlightthickness=0)
    for x,y in [(15,25),(29,13)]:
        c.create_oval(x-10,y-10,x+10,y+10,outline='#54e2bd' if x==15 else '#ffffff',width=3)
    c.create_line(12,28,32,10,fill='#54e2bd',width=3)
    return c

EVENTS=ROOT/'events.log'
def record(msg):
    try:
        lines=EVENTS.read_text('utf8').splitlines()[-399:] if EVENTS.exists() else []
        msg=re.sub(r'\S*(?:@|://|[A-Za-z0-9_=-]{32,})\S*','[скрыто]',msg)
        lines.append(time.strftime('%Y-%m-%d %H:%M:%S')+'  '+msg.replace('\n',' ')[:200])
        atomic(EVENTS,('\n'.join(lines)+'\n').encode())
    except OSError:pass

def cloud_view(page):
    call,devices=firmware(True)
    rows=[]
    for j,c in enumerate(cfg):
        matches=[d for d in devices if d.get('hw_id')==c['model']]
        if len(matches)!=1:
            rows.append((c['model'],'Нет однозначного совпадения','—','—'));continue
        d=matches[0]
        if page==6:
            clients=call('list_connected_devices',dict(network_uid=d['network_uid'],short=True,refresh=True),10+j)['connected_devices']
            for v in sorted(clients,key=lambda v:not v.get('is_online')):
                rows.append((c['model'],v.get('name') or v.get('hostname') or 'Без имени',v.get('mac','—'),'В сети' if v.get('is_online') else 'Нет связи'))
        else:
            def show(cmd,i):
                return call('cli_show',dict(cid=d['cid'],command='show '+cmd),20+10*j+i)['router_response']['parse']
            s=show('system',0)
            a=show('interface WifiMaster0',1);b=show('interface WifiMaster1',2)
            wan=call('get_router_state',dict(cid=d['cid'],sections=['internet']),25+j*10)['sections']['internet']['summary']['wan']
            disks=show('media',3)['media']
            parts=[q for dev in disks.values() if dev.get('bus')=='usb' for q in dev.get('partition',{}).values() if q.get('fstype')=='ext4']
            try:
                stations=show('associations',4).get('station',{})
                stations=list(stations.values()) if isinstance(stations,dict) else stations
                for band,prefix in [('2,4 ГГц','WifiMaster0/'),('5 ГГц','WifiMaster1/')]:
                    signals=[int(x['rssi']) for x in stations if x.get('ap','').startswith(prefix) and x.get('rssi') is not None]
                    rows.append((c['model'],'Клиенты '+band,str(len(signals))+' с замером RSSI',('Мин. '+str(min(signals))+' дБм') if signals else 'Нет замеров'))
            except Exception:rows.append((c['model'],'Клиенты Wi-Fi','Нет данных',''))
            mins=int(s['uptime'])//60
            for key,val,unit in [('Процессор',str(s['cpuload'])+'%','Загрузка'),('Оперативная память',' / '.join(str(round(int(x)/1024)) for x in s['memory'].split('/')),'МБ, занято / всего'),('Непрерывная работа',f'{mins//1440} д. {mins//60%24} ч. {mins%60} мин.',''),('WAN',', '.join(w['link'] for w in wan),'Статус линии'),('USB • ext4',', '.join(q['state'] for q in parts) or 'Нет раздела','Накопитель')]:
                rows.append((c['model'],key,val,unit))
            for band,r in [('2,4 ГГц',a),('5 ГГц',b)]:
                rows.append((c['model'],'Радио '+band,'Канал '+str(r.get('channel','—'))+' / '+str(r.get('bandwidth','—'))+' МГц',str(r.get('temperature','—'))+' °C'))
    return rows

def route_chain(ps):
    name='PROXY';seen=[]
    while name and name not in seen and len(seen)<12:
        seen.append(name)
        if not ps.get(name,{}).get('now'):break
        name=ps[name]['now']
    return ' → '.join(seen)
def recent_checks(v):
    results=[h['delay'] for h in (v.get('history') or [])[-10:]
             if isinstance(h,dict) and type(h.get('delay')) is int and h['delay']>=0]
    return (str(sum(ms>0 for ms in results))+'/'+str(len(results))) if results else '—'

def reserve_log(i,ps=None):
    import sqlite3
    from contextlib import closing
    key=h((cfg[i]['model']+'|'+cfg[i]['host']).encode())
    with closing(sqlite3.connect(ROOT/'availability.db',timeout=3)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS switches(router TEXT, stamp INTEGER, node TEXT, route INTEGER)')
        now=int(time.time())
        db.execute('DELETE FROM switches WHERE stamp<?',(now-30*86400,))
        name='ABVPN PRO Резервирование'
        g=(ps or {}).get(name,{})
        if g.get('type')=='Fallback' and g.get('now') and g['now'] in (g.get('all') or []):
            cursor='PROXY';seen=set()
            while cursor and cursor not in seen:
                seen.add(cursor);cursor=ps.get(cursor,{}).get('now')
            state=(diff_label(g['now']),int(name in seen))
            last=db.execute('SELECT node,route FROM switches WHERE router=? ORDER BY rowid DESC LIMIT 1',(key,)).fetchone()
            if state!=last:db.execute('INSERT INTO switches VALUES(?,?,?,?)',(key,now,*state))
        return [(datetime.datetime.fromtimestamp(t).strftime('%d.%m %H:%M:%S'),node,'Через резерв' if route else 'Другая группа') for t,node,route in db.execute('SELECT stamp,node,route FROM switches WHERE router=? ORDER BY rowid DESC LIMIT 500',(key,))]

def observe_reserve(i,ps):
    try:reserve_log(i,ps)
    except Exception:pass

def proxy_rows(i,group,probe=False):
    m=module(i)
    ps=proxies(m)
    if probe:
        m['api']('/providers/proxies/ABVPN-source/healthcheck')
        ps=proxies(m)
    observe_reserve(i,ps)
    audit={}
    try:collect(i,m,audit)
    except Exception:pass
    groups=sorted(k for k,v in ps.items() if v.get('all') and k!='GLOBAL')
    if group not in groups:group='PROXY'
    g=ps[group];items=[]
    for name in g['all']:
        v=ps.get(name,{})
        ms=(v.get('history') or [{}])[-1].get('delay')
        items.append(('●' if name==g.get('now') else '',name,'Нет связи' if v.get('alive') is False else 'Доступен' if v.get('alive') else '—',str(ms)+' мс' if ms else '—',recent_checks(v)))
    return dict(rows=items,groups=groups,group=group,manual=g.get('type')=='Selector',note=route_chain(ps),incidents=audit.get('events',[]))
def select_proxy(i,g,target):
    m=module(i);v=proxies(m)[g]
    check(v.get('type')=='Selector' and target in v['all'],'Доступен только ручной выбор')
    old=v['now']
    if old!=target:
        save(['KN','NC'][i],read(m),selectors(proxies(m)))
        try:
            choose(m,{g:target})
            check(proxies(m)[g]['now']==target,'Смена не подтверждена')
        except Exception:
            choose(m,{g:old});raise
        record(cfg[i]['model']+' • Изменён выбор в группе '+g)
    return proxy_rows(i,g)
def history_files(i):
    path=ROOT/['KN','NC'][i]
    return sorted([f for f in path.glob('*.tar') if re.fullmatch(r'\d{8}-\d{6}-\d{6}-[a-f0-9]{64}\.tar',f.name) and not f.is_symlink()],reverse=True)
def unpack(f):
    check(f.stat().st_size<=6*1024*1024,'Архив слишком большой')
    with tarfile.open(f,'r:') as t:
        check(all(a.isfile() and a.name in (Y,P,'selectors.json') and a.size<5*1024*1024 for a in t),'Проверь архив')
        blobs=[t.extractfile(n).read() if n in t.getnames() else b'' for n in (Y,P,'selectors.json')]
    check(h(b'\0'.join(blobs))==f.stem.split('-')[-1],'Не совпала контрольная сумма копии')
    return tuple(blobs[:2]),json.loads(blobs[2])
def restore(i,f,write,revision=None):
    check(f in history_files(i),'Выбери копию этого устройства')
    archived,sel=unpack(f)
    with (ROOT/'lock').open('a+b') as lock:
        msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
        m=module(i);current=read(m);before=selectors(proxies(m))
        sig=h(current[0]+json.dumps([before,cfg[i]],sort_keys=True).encode())
        if not write:
            rows=pair_details(archived[0],current[0],sel,before)
            if not rows:return 'YAML и группы совпадают. Файл подписки сохранится.'
            return dict(revision=sig,rows=rows,archive=(i,f))
        check(sig==revision,'Состояние изменилось. Повтори сравнение архива.')
        check(not (ROOT/'pending').exists(),'Проверь незавершённую операцию')
        check(b'external-controller: 127.0.0.1:9090' in archived[0],'Проверь API в архиве')
        if archived[0]==current[0] and sel==before:return 'YAML и выбор групп уже совпадают.'
        save(['KN','NC'][i],current,before)
        stage(m,current,(archived[0],current[1]),sel,before)
        record(cfg[i]['model']+' • Восстановлены YAML и выбор групп')
        return 'Восстановление проверено. Текущая подписка сохранена.'
def domain_rows(data):
    rows=[]
    pos=0
    for line in diff_sections(data).get('rules',[]):
        if not line.lstrip().startswith('- '):continue
        pos+=1
        m=re.fullmatch(r'- (DOMAIN|DOMAIN-SUFFIX),([a-zA-Z0-9.-]+),(DIRECT|PROXY)',line.strip())
        if not m:continue
        kind,name,target=m.groups();name=name.lower()
        first=next((r for r in rows if r[2]==name and (kind=='DOMAIN' or r[1]=='DOMAIN-SUFFIX') or r[1]=='DOMAIN-SUFFIX' and name.endswith('.'+r[2])),None)
        issue=('Конфликт' if first[3]!=target else 'Повтор')+' с № '+str(first[0]) if first else ''
        rows.append((pos,kind,name,target,issue))
    return rows

def domain_summary(rows,name):
    for pos,kind,domain,target,_ in rows:
        if name==domain or kind=='DOMAIN-SUFFIX' and name.endswith('.'+domain):
            return f'№ {pos} {kind} {target}'
    return 'Нет простого совпадения'

def normalize_domain(host):
    domain=host.strip().rstrip('.').lower().encode('idna').decode('ascii')
    check(len(domain)<=253 and not domain.endswith('-') and
          re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*',domain)
          and len(domain.split('.')[-1])<=63,'Укажи домен без пути, протокола и порта')
    return domain

def domain_rule(data,host,action):
    domain=normalize_domain(host)
    check(action in ('DIRECT','PROXY','Удалить'),'Выбери действие')
    lines=data.decode('utf-8').splitlines(keepends=True)
    roots=[i for i,l in enumerate(lines) if re.fullmatch(r'rules:\s*(?:#.*)?',l.rstrip())]
    check(len(roots)==1,'Ожидается один блок rules')
    start=roots[0]+1
    end=next((j for j in range(start,len(lines)) if re.match(r'^[^\s#-]',lines[j])),len(lines))
    rules=[j for j in range(start,end) if lines[j].lstrip().startswith('- ')]
    check(len(rules)>2 and all('SRC-PORT,' in lines[j] and lines[j].strip().endswith(',DIRECT') and lines[j].strip().startswith('- AND,((') for j in rules[:2]),'Не распознаны первые два правила торрента')
    target='DOMAIN,'+domain+','
    hits=[j for j in rules if re.search(r'(?i)\bDOMAIN\s*,\s*'+re.escape(domain)+r'\s*,',lines[j])]
    check(len(hits)<=1,'Найдено несколько правил для домена')
    if hits:
        j=hits[0]
        check(lines[j].strip().lower() in [('- '+target+k).lower() for k in ('DIRECT','PROXY')],'Сложное правило. Проверь в XKeen UI')
        if action=='Удалить':del lines[j]
        elif any(r[1]=='DOMAIN' and r[2]==domain and (r[3]!=action or r[4].startswith("Конфликт")) and r[4] for r in domain_rows(data)):
            del lines[j]
            return domain_rule(''.join(lines).encode(),domain,action)
        else:lines[j]=re.sub(r'(?i)(DIRECT|PROXY)(?=\s*$)',action,lines[j])
    else:
        check(action!='Удалить','Нет точного правила DOMAIN')
        ref=lines[rules[1]]
        lines.insert(rules[1]+1,re.match(r'[ \t]*',ref)[0]+'- '+target+action+('\r\n' if ref.endswith('\r\n') else '\n'))
    return ''.join(lines).encode()

def apply_domain(host,action,revision):
    with (ROOT/'lock').open('a+b') as f:
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        check(cfg[0]['host']!=cfg[1]['host'] and not (ROOT/'pending').exists(),'Проверь подключения и предыдущие операции')
        devices=[module(i) for i in range(2)]
        old=[read(m) for m in devices]
        choices=[selectors(proxies(m)) for m in devices]
        def nc(y):return rewrite(y,cfg[0]['torrent'],cfg[1]['torrent'])
        check(nc(old[0][0])==old[1][0] and choices[0]==choices[1],'Сначала сравни и синхронизируй настройки')
        check(choices[0].get('PROXY') and old[0][0].count(b'external-controller: 127.0.0.1:9090')==1,'Проверь PROXY и локальный API')
        check(h(old[0][0])==revision,'Правила изменились. Открой редактор заново.')
        y=domain_rule(old[0][0],host,action)
        if y==old[0][0]:return 'Правило уже действует на обоих устройствах'
        new=[(y,old[0][1]),(nc(y),old[1][1])]
        for i in range(2):save(('KN','NC')[i],old[i],choices[i])
        for i,m in enumerate(devices):
            try:
                check(read(m)==old[i] and selectors(proxies(m))==choices[i],'Изменения во время проверки')
                stage(m,old[i],new[i],choices[i],choices[i])
            except Exception:
                raise Stop(('Основной уже изменён. ' if i else '')+'Через 3 минуты сравни настройки. Копии сохранены.')
        check(all(read(m)==new[i] and selectors(proxies(m))==choices[i] for i,m in enumerate(devices)),'Проверь итоговое сравнение')
        return 'Правило проверено на обоих роутерах. Адреса торрента сохранены.'

def recovery_script(path):
    from pathlib import PurePosixPath as P
    with path.open('rb') as src:sha=hashlib.file_digest(src,'sha256').hexdigest()
    check(path.with_suffix('.sha256').read_text('ascii').split()==[sha,path.name],'Контрольная сумма не совпадает')
    check(re.fullmatch(r'\d{8}-\d{6}\.tar',path.name),'Ожидается архив Entware MCP')
    names={};size=0;manifest=[]
    required=set('etc/mihomo/config.yaml etc/mihomo/providers/abvpn.yaml etc/dropbear/dropbear_ed25519_host_key etc/dropbear/authorized_keys etc/abvpn/url etc/abvpn/convert.jq var/spool/cron/crontabs/root'.split())
    executables=set('bin/busybox sbin/dropbear sbin/mihomo sbin/xkeen sbin/xkeen-ui etc/init.d/rc.unslung etc/init.d/S05crond etc/init.d/S51dropbear etc/init.d/S05xkeen etc/init.d/S99xkeen-ui etc/abvpn/update.sh etc/abvpn/run-logged.sh'.split())
    with tarfile.open(path,'r:') as t:
        for item in t:
            p=P(item.name)
            check(not p.is_absolute() and '..' not in p.parts and p not in names and
                  (item.isdir() or item.isfile() or item.issym()),'Небезопасный путь или тип файла')
            names[p]=item
            size+=item.size
            if str(p) in required|executables:
                check(item.isfile() and item.size and item.uid==0,'Проверь файл в архиве • '+str(p))
                if str(p) in executables:check(item.mode&0o100,'Нет права запуска • '+str(p))
                if str(p) in ('etc/dropbear/dropbear_ed25519_host_key','etc/dropbear/authorized_keys','etc/abvpn/url'):
                    check(not item.mode&0o077,'Проверь права • '+str(p))
                with t.extractfile(item) as f:
                    manifest.append(hashlib.file_digest(f,'sha256').hexdigest()+'  '+str(p))
    for p in names:
        check(all(parent not in names or names[parent].isdir() for parent in p.parents),'Путь через ссылку')
    for name in required|executables:
        obj=names.get(P(name))
        check(obj and obj.isfile() and obj.size,'Неполная копия Entware')
    check(path.parent.name.lower() in ('kn','nc'),'Выбери папку KN или NC')
    return r'''#!/bin/bash
set -euo pipefail
[[ "$EUID" == 0 && $# == 1 && -d "$1" ]] || { echo "sudo bash $0 /mnt/usb"; exit 1; }
dst=$(realpath -e -- "$1")
cd -- "$(dirname -- "$0")"
archive="$PWD/ARCHIVE"
[[ "$dst" == /mnt/* || "$dst" == /media/* || "$dst" == /run/media/* ]] || exit 2
[[ "$(findmnt -rn -M "$dst" -o FSTYPE)" == ext4 ]] || exit 3
dev=$(findmnt -rn -M "$dst" -o SOURCE)
[[ -b "$dev" && "$(lsblk -dnro TYPE "$dev")" == part ]] || exit 4
[[ "$(lsblk -sno TRAN "$dev")" == *usb* ]] || exit 5
[[ "$(stat -c %d "$dst")" != "$(stat -c %d /)" ]] || exit 6
[[ "$(findmnt -Rrn -M "$dst" | wc -l)" == 1 ]] || exit 7
echo "DIGEST  ARCHIVE" | sha256sum -c -
[[ $(df -B1 --output=avail "$dst" | tail -1) -gt REQUIRED ]] || exit 8
echo "Restore ROLE to $dev ($dst). Type RESTORE to continue"
read -r answer
[[ "$answer" == RESTORE ]] || exit 9
cd -- "$dst"
[[ "$(findmnt -rn -M "$dst" -o SOURCE)" == "$dev" ]] || exit 10
files=$(find . -mindepth 1 -maxdepth 1 ! -name lost+found -print -quit)
[[ -z "$files" ]] || { echo 'Not empty'; exit 11; }
echo "DIGEST  $archive" | sha256sum -c -
tar --numeric-owner --same-permissions --extract --file="$archive"
sync
sha256sum -c - <<'CHECKSUMS'
MANIFEST
CHECKSUMS
for f in EXECUTABLES; do test -x "$f" || exit 12; done
test -x etc/init.d/rc.unslung && test -s etc/mihomo/config.yaml || exit 12
echo 'Entware restored. Unmount USB before disconnecting.'
'''.replace('ARCHIVE',path.name).replace('DIGEST',sha).replace('REQUIRED',str(size+64*1024**2)).replace('ROLE',path.parent.name.upper()).replace('MANIFEST','\n'.join(manifest)).replace('EXECUTABLES',' '.join(sorted(executables)))

def dry_restore():
    result=[]
    for role in ('kn','nc'):
        try:
            path=max((D/'RouterPair-private'/role).glob('????????-??????.tar'))
            script=recovery_script(path)
            count=len(re.findall(r'^[a-f0-9]{64}  ',script,re.M))
            result.append(f'{role.upper()} • {path.name} • SHA-256 и {count} файлов проверены')
        except ValueError:result.append(role.upper()+' • нет полного архива MCP')
        except Stop as e:result.append(role.upper()+' • '+str(e))
        except Exception:result.append(role.upper()+' • ошибка чтения архива или суммы')
    return '  •  '.join(result)

def export_recovery(role):
    base=D/'RouterPair-private'/role
    archives=sorted(base.glob('????????-??????.tar'))
    check(archives,'Не найден архив /opt от MCP для '+role.upper())
    path=archives[-1]
    script=recovery_script(path)
    out=base/('restore-'+role+'-'+path.stem+'.sh')
    atomic(out,script.encode())
    os.startfile(str(base))
    return 'Проверен '+path.name+' • Рядом создан '+out.name+'. Выполнение только в Linux.'

def observations(i,items=(),days=1):
    import sqlite3
    now=int(time.time())
    from contextlib import closing
    with closing(sqlite3.connect(ROOT/'availability.db',timeout=6)) as db,db:
        db.execute('CREATE TABLE IF NOT EXISTS samples(router TEXT,node TEXT,stamp INTEGER,ms INTEGER,PRIMARY KEY(router,node,stamp))')
        key=h((cfg[i]['model']+'|'+cfg[i]['host']).encode())
        batch=[]
        for p in items:
            name=p.get('name','')
            if not name or len(name)>85 or re.search(r'[\x00-\x1f@/?=]|[a-zA-Z0-9_-]{30,}',name):continue
            for v in (p.get('history') or [])[-10:]:
                try:ts=int(datetime.datetime.fromisoformat(v['time'].replace('Z','+00:00')).timestamp())
                except (KeyError,ValueError,TypeError,OverflowError,OSError):continue
                if now-30*86400<=ts<=now+120 and type(v.get('delay'))==int and 0<=v['delay']<1000000:
                    batch.append((key,name,ts,v['delay']))
        db.executemany('INSERT OR IGNORE INTO samples VALUES(?,?,?,?)',batch)
        db.execute('DELETE FROM samples WHERE stamp<?',(now-30*86400,))
        return [(n,str(cnt),f'{100*ok/cnt:.1f}%',str(round(avg))+' мс' if avg else '—',time.strftime('%d.%m %H:%M',time.localtime(last))) for n,cnt,ok,avg,last in db.execute('SELECT node,count(*),sum(ms>0),avg(nullif(ms,0)),max(stamp) FROM samples WHERE router=? AND stamp>=? GROUP BY node ORDER BY node',(key,now-days*86400))]

def roster(i,items=None):
    import sqlite3
    from contextlib import closing
    key=h((cfg[i]['model']+'|'+cfg[i]['host']).encode())
    with closing(sqlite3.connect(ROOT/'availability.db',timeout=6)) as db,db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS roster(router TEXT PRIMARY KEY, nodes TEXT)')
        db.execute('CREATE TABLE IF NOT EXISTS changes(router TEXT, stamp INTEGER, event TEXT, node TEXT)')
        now=int(time.time())
        if items is not None:
            nodes=[v['name'] for v in items]
            check(nodes and len(nodes)==len(set(nodes)) and all(0<len(n)<=85 and not re.search(r'[\x00-\x1f@/?=]|[a-zA-Z0-9_-]{30,}',n) for n in nodes),'Проверь названия узлов')
            old=db.execute('SELECT nodes FROM roster WHERE router=?',(key,)).fetchone()
            before=set(json.loads(old[0])) if old else set()
            for event,diff in [('Добавлен' if old else 'Первый снимок',set(nodes)-before),('Удалён',before-set(nodes))]:
                db.executemany('INSERT INTO changes VALUES(?,?,?,?)',[(key,now,event,n) for n in sorted(diff)])
            db.execute('INSERT OR REPLACE INTO roster VALUES(?,?)',(key,json.dumps(nodes)))
        db.execute('DELETE FROM changes WHERE stamp<?',(now-30*86400,))
        return [(time.strftime('%d.%m %H:%M',time.localtime(t)),e,n) for t,e,n in db.execute('SELECT stamp,event,node FROM changes WHERE router=? ORDER BY stamp DESC,rowid DESC',(key,))]

def reserve_info(ps,items):
    g=ps.get('ABVPN PRO Резервирование',{})
    names=set(g.get('all') or [])
    live={p['name']:p.get('alive') for p in items}
    if not names or g.get('type')!='Fallback' or any(type(live.get(n))!=bool for n in names):
        return 'Нет данных','Проверь состав группы','Группа резервирования не подтверждена'
    count=sum(live[n] for n in names)
    spares=max(0,count-1)
    warning=['Нет рабочих узлов ABVPN PRO','Нет запасных узлов ABVPN PRO','Остался один запасной узел ABVPN PRO'][count] if count<3 else ''
    return f'{count} из {len(names)}',f'Запасных • {spares}',warning

def subscription_audit(raw,updated):
    now=int(raw[4])
    ends=[(int(t),code) for line in raw[6:] for t,code in re.findall(r'^(\d+) END (\d+)$',line.strip())]
    stamp,code=ends[-1] if ends else (0,None)
    if not stamp:job='Нет записи END'
    elif code!='0':job='Ошибка '+code
    elif now-stamp>13*3600:job='Старше 13 ч'
    else:job='END 0'
    try:
        dt=datetime.datetime.fromisoformat(updated.replace('Z','+00:00'))
        if dt.tzinfo is None:raise ValueError()
        read=dt.timestamp()
        label=dt.astimezone().strftime('%d.%m %H:%M:%S')
    except (AttributeError,ValueError,TypeError,OverflowError):
        return job,'Нет времени','Чтение не подтверждено'
    if read>now+90:state='Проверить часы'
    elif read<max(int(raw[5]) if raw[5].isdigit() else 0,stamp if code=='0' else 0)-5:state='Чтение до обновления'
    elif now-read>13*3600:state='Старше 13 ч'
    else:state='Время согласуется'
    return job,label,state

def collect(i,m,audit=None):
    data=m['api']('/providers/proxies/ABVPN-source')
    check(data.get('proxies'),'Нет узлов ABVPN')
    if audit is not None:audit['read']=data.get('updatedAt')
    observations(i,data['proxies'])
    roster(i,data['proxies'])
    if audit is not None:
        try:
            updates=incident_update(i,{'ABVPN':[v['name'] for v in data['proxies']]})
            audit['events']=[cfg[i]['model']+' • '+k+' • '+msg for k,msg in updates]
        except Exception:audit['events']=['Не удалось сохранить уведомления ABVPN']
    return data['proxies']

def report(i,events=None):
    name=cfg[i]['model'];rows=[];warnings=[];chain=''
    try:
        m=module(i)
        raw=ssh(m,r"""
df -k /opt | tail -1 | awk '{print $4}'
if pidof crond >/dev/null; then echo on; else echo off; fi
if crontab -l 2>/dev/null | grep -Eq '^15 4,16 \* \* \* /opt/(bin/abvpn-update|etc/abvpn/run-logged.sh)'; then echo on; else echo off; fi
if dmesg >/dev/null 2>&1; then dmesg | grep -Eic 'USB disconnect|I/O error|EXT4-fs error|reset .*USB device' || true; else echo '?'; fi
date +%s
stat -c %Y providers/abvpn.yaml 2>/dev/null || date -r providers/abvpn.yaml +%s 2>/dev/null || echo 0
if test -f /opt/etc/abvpn/run-history.log; then tail -24 /opt/etc/abvpn/run-history.log; fi
ip addr show 2>/dev/null | awk '/^[0-9]+:/{wg=($2 ~ /^(nwg|wg)[0-9]+:/)} wg && $1=="inet" {split($2,a,"/");print "WG " a[1]}'
""",timeout=15).decode().splitlines()
        free=int(raw[0])//1024
        if free<128:warnings.append('Критически мало места на /opt' if free<70 else 'На /opt осталось меньше 128 МБ')
        rows.append((name,'Свободно /opt',str(free)+' МБ','Проверить место' if free<128 else 'Доступен'))
        rows.append((name,'События USB / I/O',raw[3],'Проверить журнал' if raw[3]!='0' else 'В буфере ошибок нет'))
        if raw[3].isdigit() and int(raw[3]):warnings.append('События USB или I/O в журнале • '+raw[3])
        elif not raw[3].isdigit():warnings.append('Журнал USB недоступен')
        cron=raw[1:3]==['on','on']
        rows.append((name,'ABVPN • cron','Работает' if cron else 'Проверить','04:15 и 16:15' if cron else 'Проверь расписание'))
        if not cron:warnings.append('Расписание не подтверждено')
        if raw[5].isdigit() and int(raw[5]):
            age=(int(raw[4])-int(raw[5]))//60
            rows.append((name,'Файл ABVPN',datetime.datetime.fromtimestamp(int(raw[5])).strftime('%d.%m %H:%M'),'Старше 13 ч' if age>780 else 'Время изменения'))
            if age>780:warnings.append('Файл ABVPN старше 13 часов')
        latest=None
        attempts=[]
        for line in raw[6:]:
            if re.fullmatch(r'\d{10} END \d+',line):
                ts,_,code=line.split()
                attempts.append((datetime.datetime.fromtimestamp(int(ts)).strftime('%d.%m %H:%M'),'Успешно' if code=='0' else 'Ошибка '+code))
                latest=code
        for index,(stamp,outcome) in enumerate(reversed(attempts[-6:]),1):
            rows.append((name,'Запуск ABVPN №'+str(index),stamp,outcome))
        if not attempts:rows.append((name,'Запуск ABVPN №1','Нет записей','Ожидается запуск'))
        if latest is not None and latest!='0':warnings.append('Последнее обновление ABVPN завершилось ошибкой')
        check(m['api']('/version').get('version'),'Нет ответа ядра')
        rows.append((name,'Mihomo','Работает','Локальный API'))
        if i:
            wg='WG '+cfg[i]['host'] in raw
            rows.append((name,'Путь к ведомому','SSH доступен','Через адрес WireGuard' if wg else 'Адрес WG не подтверждён'))
            if not wg and urllib.parse.urlsplit(cfg[i]['panel']).hostname and '.netcraze.pro' in cfg[i]['panel']:
                warnings.append('Не удалось подтвердить адрес WireGuard')
    except Exception:
        if rows:warnings.append('Проверь Mihomo и локальный API')
        else:
            warnings.append('Нет доступа к Entware. Проверь SSH и USB'+(', а также WireGuard' if i else ''))
        if i:
            try:
                address=ipaddress.IPv4Address(cfg[i]['host'])
                check(address.is_private and not address.is_loopback,'Нужен частный адрес')
                with socket.create_connection((str(address),443),timeout=4):pass
                rows.append((name,'Путь к ведомому','TCP 443 доступен','Проверь USB, SSH и ключи'))
            except Exception:
                rows.append((name,'Путь к ведомому','Нет ответа','Проверь WireGuard и SSH'))
                warnings.append('Ведомый не отвечает по SSH и TCP 443')
        rows.append((name,'Entware','Нет данных','Проверь VPN и ключи'))
        return rows,warnings,chain
    items=None
    audit={}
    try:items=collect(i,m,audit)
    except Exception:warnings.append('Не удалось записать историю ABVPN')
    if events is not None:events.extend(audit.get('events',[]))
    if audit:
        job,label,state=subscription_audit(raw,audit['read'])
        rows.append((name,'Итог запуска',job,'Журнал ABVPN'))
        rows.append((name,'Чтение Mihomo',label,state))
        if job=='Старше 13 ч':warnings.append('Нет свежего запуска ABVPN')
        if state!='Время согласуется':warnings.append('ABVPN • '+state)
    if items:
        lte=sum('LTE' in p['name'].upper() for p in items)
        rows.append((name,'Состав ABVPN',str(len(items))+' узлов','LTE • '+str(lte)))
        if lte:warnings.append('В подписке обнаружены узлы LTE')
    try:
        ps=proxies(m);chain=route_chain(ps)
        observe_reserve(i,ps)
        if items and 'ABVPN PRO Резервирование' in ps:
            group=ps['ABVPN PRO Резервирование']
            pool=group.get('all') or []
            blocked=sum(bool(re.search(r'Россия|Великобритания|Russia|United Kingdom|Britain|🇷🇺|🇬🇧|\b(?:RU|GB|UK)\b',n,re.I)) for n in pool)
            rows.append((name,'Фильтр резерва',('Проверить' if blocked else 'Соблюдён') if pool else 'Нет данных','Россия и Британия • '+str(blocked)))
            if blocked:warnings.append('В резерве есть исключённые страны')
            value,detail,warning=reserve_info(ps,items)
            rows.append((name,'Доступно ABVPN PRO',value,detail))
            if warning:warnings.append(warning)
        rows.append((name,'Маршрут PROXY',chain.split(' → ')[-1],ps['PROXY'].get('now','—')))
        delay=m['api']('/proxies/PROXY/delay?timeout=8000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204')['delay']
        check(delay>0,'Нет ответа')
        rows.append((name,'Тест PROXY',str(delay)+' мс','Есть ответ'))
    except Exception:
        warnings.append('Тест PROXY не прошёл');rows.append((name,'Тест PROXY','Ошибка','Проверь доступность узлов'))
    return rows,warnings,chain
def autosave(i,m):
    pair=read(m)
    sel=selectors(proxies(m))
    check(sel.get('PROXY') and pair[1] and b'external-controller: 127.0.0.1:9090' in pair[0],'Неполные данные')
    files=history_files(i)
    if files:
        try:
            if unpack(files[0])==(pair,sel):return False
        except (Stop,ValueError,OSError,tarfile.TarError):pass
    check(read(m)==pair and selectors(proxies(m))==sel,'Настройки изменились при чтении')
    save(('KN','NC')[i],pair,sel)
    check(unpack(history_files(i)[0])==(pair,sel),'Проверка автокопии')
    return True

def tunnel_state(data):
    wg=data['wireguard']
    peers=wg['peer']
    if isinstance(peers,dict):peers=list(peers.values()) if 'enabled' not in peers else [peers]
    enabled=[p for p in peers if p.get('enabled') is True]
    check(len(enabled)==1,'Проверь выбор пира')
    peer=enabled[0]
    age=peer.get('last-handshake')
    if wg.get('status')!='up' or peer.get('online') is False:return 'Нет связи','Проверь туннель','WireGuard0 • нет связи'
    check(peer.get('online') is True and type(age)==int and age>=0,'Нет показаний')
    return ('В сети',f'Обмен ключами • {age} с назад','' if age<=300 else 'WireGuard0 • обмен ключами старше 5 минут')

def security_config(body):
    lines=body.replace('\r','').splitlines()
    check('service http' in lines or 'no service http' in lines,'Неполная конфигурация')
    levels={'private':'Частная сеть','public':'Публичный','public ssl':'Публичный HTTPS','protected':'Защищённая сеть'}
    result={}
    def field(prefix,values):
        return next((values[l[len(prefix):]] for l in lines if l.startswith(prefix) and l[len(prefix):] in values),'Не указано')
    result['Веб-панель']=field('ip http security-level ',levels)
    for label,block in [('WebDAV','ip http webdav'),('Telnet','ip telnet'),('FTP','ip ftp')]:
        level='Не указано'
        if block in lines:
            for line in lines[lines.index(block)+1:]:
                if not line.startswith((' ','\t')):break
                if line.strip().startswith('security-level '):
                    level=levels.get(line.strip()[15:],'Не указано')
        result[label]=level
    for key,cmd in [('Служба Telnet','service telnet'),('Служба FTP','service ftp'),('UPnP','service upnp'),('Блокировка входа','ip http lockout-policy enable')]:
        result[key]='Включено' if cmd in lines else 'Не отмечено'
    for key,prefix in [('HTTP','ip http port '),('HTTPS','ip http ssl port ')]:
        result[key]=next((l[len(prefix):] for l in lines if l.startswith(prefix) and re.fullmatch(r'[0-9]{1,5}',l[len(prefix):])),'По умолчанию')
    for label,prefixes in [('Пробросы вручную',('ip static ',)),('Правила доступа',('access-list ','permit ','deny ','ip access-group ','ipv6 access-group '))]:
        rules=[l.strip() for l in lines if l.strip().startswith(prefixes)]
        result[label]=str(len(rules))+' • '+h('\n'.join(rules).encode())[:8] if rules else 'Нет записей'
    return result

def mapping_list(data):
    check(isinstance(data,dict) and ('entry' in data or set(data)=={'prompt'}),'Нет ответа UPnP')
    entries=data.get('entry',[])
    if isinstance(entries,dict):entries=[entries] if 'port' in entries else list(entries.values())
    ports=set()
    for item in entries:
        proto=str(item['protocol']).upper()
        check(proto in ('TCP','UDP'),'Протокол UPnP')
        port=int(item['port']);target=int(item.get('to-port',port))
        check(0<port<=65535 and 0<target<=65535,'Порт UPnP')
        addr=str(ipaddress.ip_address(item['to-address']))
        ports.add(f'{proto} {port} → {addr}:{target}')
    return sorted(ports)

def security_delta(old,new):
    if not old:return []
    events=[]
    for key,value in new.items():
        if key not in old or old[key]==value:continue
        if isinstance(value,list):
            events.extend((key,'—',x) for x in sorted(set(value)-set(old[key])))
            events.extend((key,x,'—') for x in sorted(set(old[key])-set(value)))
        else:events.append((key,old[key],value))
    return events

def security_file(device):
    return ROOT/('access-'+h(device['cid'].encode())+'.json')

def security_index(i):
    return ROOT/('last-access-'+h((cfg[i]['model']+'|'+cfg[i]['host']).encode()))

def local_access_history():
    rows=[]
    for i,c in enumerate(cfg):
        index=security_index(i)
        if not index.exists():continue
        filename=index.read_text('ascii')
        check(re.fullmatch(r'access-[a-f0-9]{64}\.json',filename),'Проверь индекс безопасности')
        events=json.loads((ROOT/filename).read_text('utf8'))['events']
        rows.extend((stamp,c['model'],key,was,now) for stamp,key,was,now in events)
    rows.sort(reverse=True)
    return dict(rows=rows,note='Локальный журнал • '+str(len(rows)) if rows else 'Изменений пока нет. Для создания снимка открой «Безопасность».')

def security_scan(call,device,i):
    path=security_file(device)
    history=json.loads(path.read_text('utf8')) if path.exists() else {}
    old=history.get('last',{})
    now={};errors=[]
    def show(cmd,index):
        return call('cli_show',dict(cid=device['cid'],command='show '+cmd),70+i*10+index)['router_response']['parse']
    try:
        body=call('get_device_config',dict(cid=device['cid'],config='running'),70+i*10)['body']
        now.update(security_config(body))
    except Exception:errors.append('Настройки доступа')
    try:now['UPnP IPv4']=mapping_list(show('upnp redirect',1))
    except Exception:errors.append('UPnP IPv4')
    try:
        data=show('upnp pinhole',2)
        check('entry' in data or set(data)=={'prompt'},'Нет данных IPv6')
        entries=data.get('entry',[])
        if isinstance(entries,dict):entries=[entries] if 'protocol' in entries else list(entries.values())
        now['UPnP IPv6']=sorted('Правило '+h(json.dumps({k:v for k,v in e.items() if k not in ('description','index','bytes','packets','lifetime','expires','timeout')},sort_keys=True).encode())[:12] for e in entries)
    except Exception:errors.append('UPnP IPv6')
    changes=security_delta(old,now)
    stamp=time.strftime('%Y-%m-%d %H:%M:%S')
    events=[[stamp,*change] for change in changes]+history.get('events',[])
    if now:
        atomic(path,json.dumps(dict(last=old|now,events=events[:400],stamp=stamp),ensure_ascii=False).encode())
        atomic(security_index(i),path.name.encode())
    rows=[];name=cfg[i]['model']
    for k,v in now.items():
        if isinstance(v,list):
            rows.append((name,k,str(len(v))+' правил',''))
            for item in v:rows.append((name,k+' • правило',item,''))
        else:rows.append((name,k,v,''))
    for key in errors:rows.append((name,key,'Нет данных','Снимок сохранён без замены этих данных'))
    return rows,changes,errors,events[:400]

def security_pair(call=None,devices=None):
    if devices is None:
        try:call,devices=firmware(True)
        except Exception:devices=[]
    result=[];alerts=[];missing=[]
    for i,c in enumerate(cfg):
        name=c['model']
        try:
            device,=[d for d in devices if d.get('hw_id')==name]
            rows,changes,errors,events=security_scan(call,device,i)
            if errors:missing.append(name)
            result.extend(rows)
            for key,was,now in changes:
                msg=f'{name} • {key} • {was} → {now}'
                record(msg)
                if now!='—':alerts.append(msg)
        except Exception:
            missing.append(name)
            result.append((name,'Netcraze Cloud','Нет данных','Проверь подключение'))
    return dict(rows=result,security_alerts=alerts,note=('Нет полных данных • '+', '.join(missing)) if missing else 'Проверено '+time.strftime('%H:%M')+' • Показаны настройки, доступность из интернета не проверялась')

def incident_db():
    import sqlite3
    db=sqlite3.connect(ROOT/'incidents.db',timeout=3)
    db.execute('CREATE TABLE IF NOT EXISTS baseline(profile TEXT, kind TEXT, value TEXT, PRIMARY KEY(profile,kind))')
    db.execute('CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY AUTOINCREMENT, stamp INTEGER, model TEXT, kind TEXT, detail TEXT, seen INTEGER DEFAULT 0)')
    return db

def incident_update(i,values=None,messages=()):
    from contextlib import closing
    model=cfg[i]['model']
    profile=h((model+'|'+cfg[i]['host']).encode())
    with closing(incident_db()) as db,db:
        db.execute('BEGIN IMMEDIATE')
        now=int(time.time())
        db.execute('DELETE FROM incidents WHERE stamp<?',(now-90*86400,))
        events=list(messages)
        for kind,value in (values or {}).items():
            if kind=='WAN IPv4':
                try:ip=ipaddress.IPv4Address(str(value))
                except ValueError:continue
                if ip.is_unspecified or ip.is_loopback or ip.is_multicast:continue
                value=str(ip)
            elif kind=='WireGuard':
                if value not in ('В сети','Нет связи'):continue
            elif kind=='Запасные':
                if type(value)!=int or value<0:continue
            elif kind=='ABVPN':
                if not value:continue
                value=sorted(set(value))
            else:continue
            prev=db.execute('SELECT value FROM baseline WHERE profile=? AND kind=?',(profile,kind)).fetchone()
            old=json.loads(prev[0]) if prev else None
            if old==value:continue
            db.execute('INSERT OR REPLACE INTO baseline VALUES(?,?,?)',(profile,kind,json.dumps(value)))
            if old is None:
                if value=='Нет связи' or value==0:events.append((kind,'Нет связи' if kind=='WireGuard' else 'Нет запасных узлов'))
                continue
            if kind=='ABVPN':
                for label,nodes in [('Добавлены',set(value)-set(old)),('Удалены',set(old)-set(value))]:
                    if nodes:events.append((kind,label+' • '+', '.join(sorted(nodes))))
            else:
                label=('Снижение • ' if value<old else 'Увеличение • ') if kind=='Запасные' else ''
                events.append((kind,label+str(old)+' → '+str(value)))
        db.executemany('INSERT INTO incidents(stamp,model,kind,detail) VALUES(?,?,?,?)',[(now,model,k,d) for k,d in events])
    return events

def incident_rows(mark=()):
    from contextlib import closing
    with closing(incident_db()) as db,db:
        if mark:db.executemany('UPDATE incidents SET seen=1 WHERE id=?',[(x,) for x in mark])
        return db.execute('SELECT id,stamp,model,kind,detail,seen FROM incidents WHERE stamp>=? ORDER BY id DESC',(int(time.time())-90*86400,)).fetchall()

def incident_poll(addresses,alerts,checks=None):
    notes=[]
    for i,c in enumerate(cfg):
        prefix=c['model']+' • '
        values={'WAN IPv4':addresses.get(i)}
        if checks:
            for _,key,val,detail in checks[i][0]:
                if key=='WireGuard0':values['WireGuard']=val
                if key=='Доступно ABVPN PRO' and detail.startswith('Запасных • '):
                    values['Запасные']=int(detail.split()[-1])
        try:
            events=incident_update(i,values,[('Новый MAC',x[len(prefix):]) for x in alerts if x.startswith(prefix)])
            notes.extend(prefix+k+' • '+d for k,d in events if k!='Новый MAC')
        except Exception:notes.append(prefix+'Не удалось сохранить уведомления')
    return notes

def network_poll():
    addresses={}
    try:
        call,devices=firmware(True)
        alerts,errors=pm.collect(ROOT,cfg,atomic,call,devices,addresses=addresses)
    except Exception:alerts,errors=[],['Netcraze Cloud']
    return dict(rows=[],network=True,client_alerts=alerts,incidents=incident_poll(addresses,alerts),note='Показан последний снимок • нет данных '+', '.join(errors) if errors else 'Карта обновлена. Время в истории соответствует опросам на этом ПК.')

def version_report():
    data=check_versions()
    rows=[]
    try:call,devices=firmware(True)
    except Exception:devices=[]
    for i,c in enumerate(cfg):
        name=c['model']
        try:
            dev,=[x for x in devices if x.get('hw_id')==name]
            title=call('get_device',{'cid':dev['cid']},90+i).get('update_title') or 'Нет объявления в облаке'
        except Exception:title='Облако недоступно'
        rows.append((name,'Прошивка',data[i][0],title))
        try:
            controller,=[x for x in devices if x.get('hw_id')==name]
            mesh=call('get_router_state',dict(cid=controller['cid'],sections=['mesh']),95+i)['sections']['mesh']['summary']
            counts={}
            for m,(v,note) in zip(mesh['members'],pm.mesh_versions(call,mesh,2000+i*1000)):
                model=str(m.get('model') or 'Mesh')[:48]
                counts[model]=counts.get(model,0)+1
                label=model if counts[model]==1 else f'{model} №{counts[model]}'
                rows.append((name,label,v,note+'  '+str(m.get('ip') or '')))
        except Exception:rows.append((name,'Mesh','Нет данных','Ошибка опроса'))
        for key,j in [('XKeen',4),('XKeen UI',1),('Mihomo',2)]:rows.append((name,key,data[i][j],''))
        try:
            raw=ssh(module(i),'opkg list-upgradable',timeout=18).decode().splitlines()
            packages=[x for x in raw if re.fullmatch(r'[a-zA-Z0-9._+:-]+ - [^ ]+ - [^ ]+',x)]
            check(len(raw)==len(packages),'Ошибка opkg')
            rows.append((name,'Entware',str(len(packages))+' обновлений','По локальному индексу'))
            for x in packages:
                pkg,a,b=x.split(' - ')
                rows.append((name,pkg,a,b))
        except Exception:rows.append((name,'Entware','Нет данных','Проверь SSH и opkg'))
    return dict(rows=rows,note='Сведения облака и индексы Entware могут устареть. Установка не запускалась.')

def diagnose():
    updates=[[],[]]
    with ThreadPoolExecutor(2) as pool:
        checks=list(pool.map(report,[0,1],updates))
    try:call,devices=firmware(True)
    except Exception:devices=[]
    for i,(rows,warnings,_) in enumerate(checks):
        name=cfg[i]['model']
        try:
            device,=[d for d in devices if d.get('hw_id')==name]
            response=call('cli_show',dict(cid=device['cid'],command='show interface Wireguard0'),50+i)
            state,note,alarm=tunnel_state(response['router_response']['parse'])
            if alarm:warnings.append(alarm)
        except Exception:state,note='Нет данных','Проверь облако и интерфейс'
        rows.append((name,'WireGuard0',state,note))
        if (ROOT/'autocopy.off').exists():continue
        try:
            with (ROOT/'lock').open('a+b') as f:
                msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
                check(not (ROOT/'pending').exists(),'Ожидается завершение')
                changed=autosave(i,module(i))
            if changed:record(name+' • Создана автокопия настроек Mihomo')
            rows.append((name,'Автокопия','Сохранена' if changed else 'Без изменений','На этом ПК'))
        except Exception:
            warnings.append('Автокопия не подтверждена')
            rows.append((name,'Автокопия','Нет копии за этот опрос','Проверь SSH и журнал'))
    sec=security_pair(call if devices else None,devices)
    addresses={}
    alerts,errors=pm.collect(ROOT,cfg,atomic,call if devices else None,devices,checks,addresses)
    for i,(rows,_,_) in enumerate(checks):
        try:address=str(ipaddress.IPv4Address(str(addresses.get(i))))
        except ValueError:address='Нет данных'
        rows.append((cfg[i]['model'],'WAN IPv4',address,'Адрес у провайдера'))
    return dict(checks=checks,incidents=updates[0]+updates[1]+incident_poll(addresses,alerts,checks),security_alerts=sec['security_alerts'],security_note=sec['note'],client_alerts=alerts,network_errors=errors)


INSTALL=ROOT/'installation.json'
def shortcuts(target,choices,old):
    # Windows resolves redirected Desktop and Programs folders for this account.
    script="""
$ErrorActionPreference='Stop'
$ws=New-Object -ComObject WScript.Shell
foreach ($folder in 'Desktop','Programs'){
 $dir=$ws.SpecialFolders.Item($folder)
 if (!$dir){throw 'Folder unavailable'}
 $link=Join-Path $dir 'RouterPair.lnk'
 $want=[Environment]::GetEnvironmentVariable('RP_'+$folder)
 if ($want -eq 'skip'){continue}
 $l=$ws.CreateShortcut($link)
 if ((Test-Path -LiteralPath $link) -and ($l.TargetPath -ne $env:RP_OLD) -and ($l.TargetPath -ne $env:RP_EXE)){throw 'Shortcut already exists'}
 if ($want -eq 'yes'){
  $l.TargetPath=$env:RP_EXE
  $l.WorkingDirectory=Split-Path $env:RP_EXE
  $l.IconLocation=$env:RP_EXE+',0'
  $l.Description='RouterPair'
  $l.Save()
 } elseif (Test-Path -LiteralPath $link){Remove-Item -LiteralPath $link}
}
"""
    env=dict(os.environ,RP_EXE=str(target),RP_OLD=old.get('exe',''))
    for k in ('Desktop','Programs'):
        env['RP_'+k]='yes' if choices[k] else ('no' if old.get(k) else 'skip')
    sp.run([str(Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'),'-NoProfile','-NonInteractive','-Command',script],env=env,check=True,creationflags=sp.CREATE_NO_WINDOW,timeout=25,capture_output=True)

def install_local(choices):
    src=Path(sys.executable)
    dst=ROOT/'app'/VERSION/'RouterPair.exe'
    old=json.loads(INSTALL.read_text('utf8')) if INSTALL.exists() else {}
    if src.resolve()!=dst.resolve():
        data=src.read_bytes()
        if not dst.exists() or dst.read_bytes()!=data:atomic(dst,data)
        check(dst.read_bytes()==data,'Ошибка проверки копии')
    shortcuts(dst,choices,old)
    atomic(INSTALL,json.dumps(dict(choices,exe=str(dst))).encode())
    return dst

def compare_rows(rows,names):
    data={};counts={}
    for name,key,value,detail in rows:
        n=counts.get((name,key),0)
        counts[name,key]=n+1
        values=data.setdefault((key,n),{})
        values[name]=str(value)+('  ·  '+str(detail) if detail and detail!='—' else '')
    return [(key if not n else f'{key} ({n+1})',*(v.get(name,'—') for name in names)) for (key,n),v in data.items()]

import socket, socketserver, select, ssl, ctypes

class PanelHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        try:
            request=self.rfile.readline(2049).split()
            if len(request)!=3 or request[0]!=b'CONNECT' or request[1].lower()!=self.server.authority:
                self.wfile.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
                return
            for _ in range(60):
                if self.rfile.readline(4097)==b'\r\n':break
            else:return
            with socket.create_connection(self.server.target,timeout=8) as remote:
                self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                self.server.connected.set()
                while True:
                    readable,_,_=select.select([remote,self.connection],[],[],180)
                    if not readable:return
                    for src in readable:
                        data=src.recv(65536)
                        if not data:return
                        (remote if src is self.connection else self.connection).sendall(data)
        except OSError:return

def panel_server(name,ip):
    server=socketserver.ThreadingTCPServer(('127.0.0.1',0),PanelHandler)
    server.authority=(name+':443').encode('ascii')
    server.target=(ip,443)
    server.connected=threading.Event()
    server.daemon_threads=True
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return server

def open_wg():
    r=cfg[1]
    u=urllib.parse.urlsplit(r['panel'])
    name=u.hostname or ''
    check(u.scheme=='https' and u.port in (None,443) and u.username is None and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}\.netcraze\.pro',name),'Укажи HTTPS-адрес панели второго роутера в домене netcraze.pro.')
    ip=str(ipaddress.IPv4Address(r['host']))
    check(any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),'Для туннеля нужен внутренний IP.')
    edge=next((Path(os.environ[k])/'Microsoft/Edge/Application/msedge.exe' for k in ('ProgramFiles(x86)','ProgramFiles') if k in os.environ and (Path(os.environ[k])/'Microsoft/Edge/Application/msedge.exe').is_file()),None)
    check(edge,'Не найден Microsoft Edge.')
    try:
        ctx=ssl.create_default_context()
        with socket.create_connection((ip,443),timeout=7) as sock:
            with ctx.wrap_socket(sock,server_hostname=name) as tls:
                tls.sendall(('GET / HTTP/1.1\r\nHost: '+name+'\r\nConnection: close\r\n\r\n').encode())
                with tls.makefile('rb') as reply:
                    check(reply.readline(512).split()[1:2] in ([b'200'],[b'302'],[b'301']),'Панель не ответила ожидаемым кодом.')
    except OSError:raise Stop('Не подтверждено HTTPS-соединение. Проверь туннель и сертификат.')
    key=(name,ip)
    if key not in PANELS:PANELS[key]=panel_server(name,ip)
    server=PANELS[key]
    server.connected.clear()
    profile=ROOT/('WG-'+h(server.authority+ip.encode())[:16]+'-'+str(os.getpid()))
    sp.Popen([str(edge),'--user-data-dir='+str(profile),'--no-first-run','--no-default-browser-check','--inprivate','--proxy-server=http://127.0.0.1:'+str(server.server_address[1]),'--app=https://'+name+'/'])
    check(server.connected.wait(15),'Edge не подтвердил соединение через туннель. Закрой окно панели и проверь профиль Edge.')
    return 'HTTPS через '+ip+' • Оставь RouterPair открытым до завершения работы с панелью.'

PANELS={}
def set_icon(w):
    ico=Path(__file__).with_name('RouterPair.ico')
    if ico.is_file():w.iconbitmap(default=str(ico))


class App:
    def __init__(self,w):
        set_icon(w)
        theme(w,(ROOT/'dark.flag').exists())
        self.w=w;self.busy=False;self.q=queue.Queue();self.rows=None;self.page=0
        self.last={};self.nextcheck=time.monotonic()+30
        self.monitor=tk.BooleanVar(value=(ROOT/'notify.json').read_bytes()==b'true' if (ROOT/'notify.json').exists() else True)
        w.after(10000,self.watch)
        w.tk.call('tk','scaling',min(1.42,w.tk.call('tk','scaling')))
        w.title('RouterPair  ·  '+VERSION);w.configure(bg=BG)
        w.geometry('1080x708');w.minsize(940,660)
        rail=frame(w,NAV,width=206);rail.pack(side='left',fill='y');rail.pack_propagate(False)
        brand=row(rail);brand.pack_configure(padx=13,pady=(20,22))
        logo(brand).pack(side='left');text(brand,'RouterPair',15,"#ffffff",True).pack(side='left')
        text(rail,'УПРАВЛЕНИЕ',8,'#94aec1',True).pack(anchor='w',padx=24,pady=8)
        self.nav=[]
        labels=['Обзор','Синхронизация','Подключения','Обновления','Мониторинг','Прокси','Устройства','Резервные копии','Диагностика','Журнал','Безопасность']
        self.nav=[None]*len(labels)
        for i in [0,4,5,6,1,7,8,10,9,2,3]:
            label=labels[i]
            b=tk.Button(rail,text=label,command=lambda j=i:self.show(j),anchor='w',padx=16,pady=5,bd=0,relief='flat',font=('Segoe UI',11,'bold'),activebackground='#23445b',activeforeground="#ffffff",cursor='hand2')
            b.pack(fill='x',padx=12,pady=3);self.nav[i]=b
        self.theme_button=tk.Button(rail,text='Светлая тема' if DARK else 'Тёмная тема',command=self.switch_theme,
            bg='#22485a',fg='#ffffff',relief='flat',cursor='hand2',font=('Segoe UI',10))
        self.theme_button.pack(side='bottom',fill='x',padx=12,pady=8)
        self.msg=text(w,'',10,MUTE,wraplength=730,justify='left',height=3);self.msg.pack(side='bottom',fill='x',padx=30,pady=6)
        self.body=frame(w,BG);self.body.pack(fill='both',expand=True,padx=28,pady=(20,0))
        w.protocol('WM_DELETE_WINDOW',self.close)
        self.show(0 if PROFILE.exists() else 2);w.after(120,self.tick)
        if PROFILE.exists():self.go(check_versions)
        if getattr(sys,'frozen',False) and '--selftest' not in sys.argv and not (ROOT/('asked-'+VERSION)).exists():
            w.after(450,self.install_dialog)
    def close(self):
        if self.busy:messagebox.showinfo('RouterPair','Дождись завершения текущей операции.')
        else:self.w.destroy()
    def go(self,fn):
        if self.busy:return
        for attr in ('which','group','period'):
            c=getattr(self,attr,None)
            if c is not None and c.winfo_exists():c.configure(state='disabled')
        self.busy=True;self.msg.config(text='Выполняется проверка…',fg=TEAL)
        def run():
            try:self.q.put((True,fn()))
            except Exception as e:self.q.put((False,str(e) if isinstance(e,Stop) else type(e).__name__+' • Проверь подключение, ключи SSH и доступность сервиса.'))
        threading.Thread(target=run,daemon=True).start()
    def tick(self):
        self.w.after(120,self.tick)
        if self.q.empty():return
        ok,v=self.q.get();self.busy=False
        for attr in ('which','group','period'):
            c=getattr(self,attr,None)
            if c is not None and c.winfo_exists():c.configure(state='readonly')
        if not ok:record('Не выполнено • '+str(v)[:90])
        if ok and isinstance(v,str) and self.page in (1,7):record(v)
        if self.page==7 and ok:self.list_files()
        if isinstance(v,dict) and ('rows' in v or 'checks' in v or 'rule_data' in v):
            v=self.handle_result(v)
        elif isinstance(v,list):
            self.rows=v;self.show(self.page)
            v='Данные проверены в '+datetime.datetime.now().strftime('%H:%M')+'   ·   Фоновой синхронизации нет'
        elif isinstance(v,dict):
            if messagebox.askyesno('Новая версия','Загрузить и открыть выпуск '+v['browser_download_url'].split('/')[-2]+' из GitHub? Предыдущая версия останется на диске.'):
                self.go(lambda:download(v));return
            v='Обновление отложено'
        elif isinstance(v,Path):
            try:
                os.startfile(str(v));self.w.destroy();return
            except OSError:v='Обновление сохранено в '+str(v)
        if not ok and 'PAIR_ARMED' in v:v+=' • Дождись отката в течение 3 минут.'
        self.msg.config(text=v,fg=TEAL if ok else ('#ff9988' if DARK else '#ac3724'))
    def switch_theme(self):
        if self.busy:return
        if self.page==2 and not messagebox.askokcancel('Оформление','Перерисовать форму? Несохранённые поля будут сброшены.'):return
        f=ROOT/'dark.flag'
        if DARK:f.unlink(missing_ok=True)
        else:atomic(f,b'1')
        theme(self.w,not DARK)
        self.theme_button.configure(text='Светлая тема' if DARK else 'Тёмная тема')
        self.body.configure(bg=BG)
        self.msg.configure(bg=BG,fg=MUTE)
        self.show(self.page)

    def show(self,i):
        if self.busy:return
        self.page=i
        self.access_history=False
        self.msg.config(text='')
        for n,b in enumerate(self.nav):b.config(bg='#22485a' if n==i else NAV,fg='#63e4c1' if n==i else '#d3e2ef')
        for c in self.body.winfo_children():c.destroy()
        head=row(self.body)
        text(head,['Мои роутеры','Синхронизация','Подключения','Обновления','Мониторинг','Прокси','Устройства','Резервные копии','Диагностика','Журнал','Безопасность'][i],21,INK,True).pack(side='left')
        if i==0:button(head,'Обновить данные',lambda:self.go(check_versions),True).pack(side='right')
        if i==2:
            button(head,'Экспорт',self.export_profile).pack(side='right')
            button(head,'Токен Windows',self.cloud_token).pack(side='right',padx=6)
        if i==3:button(head,'Сводка версий',self.version_page,True).pack(side='right')
        if i==1:button(head,'Правило домена',self.rule_dialog,True).pack(side='right')
        if i==5:button(head,'История за 30 дней',self.stats_page).pack(side='right')
        if i==7:button(head,'Восстановление USB',self.recovery_dialog).pack(side='right')
        text(self.body,['Состояние устройств и быстрый доступ к панелям','Основной  →  Ведомый     /     Только по команде','Данные хранятся на этом ПК. Подсказки доступны по кнопке «?»','Версии программы и компонентов роутеров','Показания Netcraze Cloud. Температура относится к радиомодулям.','Статус по данным Mihomo. Ручной выбор доступен в группах Selector.','Клиенты двух сетей по данным Netcraze Cloud','Только локальные копии RouterPair. При восстановлении подписка не меняется.','Контроль SSH, USB и прокси, пока программа открыта.','Последние 400 событий программы на этом ПК','Сравнение уровней доступа и правил. Двойной щелчок открывает подробности.'][i],10,MUTE).pack(anchor='w',pady=(4,20))
        [self.dashboard,self.sync,self.settings,self.updates,lambda:self.cloud_page(4),self.proxy_page,lambda:self.cloud_page(6),self.backup_page,self.diagnostics,self.log_page,self.security_page][i]()
    def columns(self):
        g=frame(self.body,BG);g.pack(fill='x')
        for i in [0,1]:
            g.columnconfigure(i,weight=1,uniform='card')
            card=frame(g,padx=17,pady=15,highlightthickness=1,highlightbackground='#dfe7ef')
            card.grid(row=0,column=i,sticky='nsew',padx=(0,8) if not i else (8,0))
            yield i,card
    def dashboard(self):
        for i,p in self.columns():
            r=cfg[i];v=self.rows[i] if self.rows else ['—']*5
            top=row(p);text(top,['01    ОСНОВНОЙ','02    ВЕДОМЫЙ'][i],9,TEAL,True).pack(side='left')
            live=self.rows and v[1]!='Нет ответа SSH'
            text(top,('●  SSH' if live else '○  Нет связи' if self.rows else '○  Ожидание'),9,TEAL if live else MUTE,True).pack(side='right')
            text(p,r['model'] or 'Не настроен',19,INK,True).pack(anchor='w',pady=(12,0))
            text(p,r['host'] or 'Открой подключения',10,MUTE).pack(anchor='w',pady=(0,14))
            for key,val in zip(['Прошивка','XKeen','XKeen UI','Mihomo','qBittorrent'],[v[0],v[4],*v[1:3],r['torrent']]):
                frame(p,'#e9eff3',height=1).pack(fill='x')
                a=row(p);text(a,key,10,MUTE).pack(side='left',pady=3);text(a,val,9,INK,True).pack(side='right')
            text(p,v[3],9,MUTE,justify='left',height=2).pack(anchor='w',pady=10)
            a=row(p)
            for title,key in [('Роутер','panel'),('XKeen UI','ui')]:
                button(a,title,lambda x=r[key]:self.open(x),key=='ui').pack(side='left',expand=True,fill='x',padx=2)
            if i==1:
                button(a,'WG • HTTPS',lambda:self.go(open_wg),mini=True).pack(side='left',expand=True,fill='x',padx=2)
        strip=frame(self.body,PALE,padx=16,pady=12);strip.pack(fill='x',pady=14)
        a,b=[r[0] for r in self.rows] if self.rows else ('—','—')
        state='Прошивки не проверены' if any(v in ('—','нет данных') for v in (a,b)) else 'Версии прошивок совпадают' if a==b else 'Версии прошивок различаются'
        text(strip,state,10,TEAL,True).pack(side='left')
        button(strip,'Сравнить настройки',lambda:self.go(lambda:mirror(True))).pack(side='right')
    def open(self,u):
        if urllib.parse.urlsplit(u).scheme in ('http','https'):webbrowser.open_new_tab(u)
        else:self.show(2)
    def settings(self):
        self.inputs=[]
        for i,p in self.columns():
            text(p,['Основной','Ведомый'][i],13,INK,True).pack(anchor='w',pady=(0,8))
            items={};self.inputs.append(items)
            for k,title,helptext in FIELDS:
                a=row(p);a.pack_configure(pady=5)
                text(a,title,9,MUTE,width=13).pack(side='left')
                button(a,'?',lambda s=helptext,t=title:messagebox.showinfo(t,s),mini=True).pack(side='right',padx=(4,0))
                var=tk.StringVar(value=cfg[i][k]);items[k]=var
                if k in ('key','hosts'):button(a,'…',lambda z=var:self.pick(z),mini=True).pack(side='right')
                tk.Entry(a,textvariable=var,width=12,insertbackground=INK,bg=BG,fg=INK,relief='flat',font=('Segoe UI',10)).pack(side='left',fill='x',expand=True,ipady=5)
        bar=row(self.body);bar.pack_configure(pady=14)
        button(bar,'Netcraze Cloud  ?',lambda:messagebox.showinfo('Прошивка','Для сравнения прошивок открой «Боты и интеграции → MCP» в приложении Netcraze. Создай токен и сохрани только значение токена в переменной пользователя Windows NETCRAZE_ROUTER_MCP_TOKEN. Не публикуй её. Доступна программам твоего пользователя. Облако необязательно.')).pack(side='left')
        button(bar,'Импорт профиля',self.import_profile).pack(side='left',padx=6)
        button(bar,'Сохранить и проверить',self.save_settings,True).pack(side='right')
    def export_profile(self):
        try:
            values=pm.portable([{k:v.get().strip() for k,v in d.items()} for d in self.inputs])
            name=filedialog.asksaveasfilename(title='Без токенов, ключей и путей SSH',initialfile='RouterPair-profile.json',defaultextension='.json',filetypes=[('JSON','*.json')])
            if not name:return
            check(Path(name).resolve()!=PROFILE.resolve(),'Выбери другое имя')
            atomic(Path(name),json.dumps(values,ensure_ascii=False,indent=2).encode())
            self.msg.config(text='Сохранены адреса и модели. На новом ПК заново выбери ключи SSH, Known hosts и токен. Адреса панелей сохранены без путей.')
        except Exception:messagebox.showerror('Экспорт','Проверь поля и выбери отдельный файл для экспорта.')
    def cloud_token(self):
        from tkinter import simpledialog
        f=ROOT/'cloud.dpapi'
        raw=simpledialog.askstring('Облачный токен','Введи токен Netcraze без URL. Он будет зашифрован через Windows DPAPI для текущего пользователя. Переменная Windows останется без изменений. Пустое поле возвращает режим переменной.',show='*',parent=self.w)
        if raw is None:return
        try:
            if not raw:
                if f.exists() and messagebox.askyesno('Облачный токен','Удалить локальную зашифрованную копию и использовать переменную Windows?',default='no'):f.unlink()
                return
            check(re.fullmatch(r'[A-Za-z0-9._~-]{12,1024}',raw),'Формат токена')
            blob=pm.protect(raw.encode())
            check(pm.protect(blob,True)==raw.encode(),'Проверка DPAPI')
            atomic(f,blob)
            self.msg.config(text='Локальная копия защищена Windows. Новое подключение проверяется при следующем опросе.')
        except Exception:messagebox.showerror('Токен','Не сохранён. Проверь формат токена и доступ к профилю Windows.')
    def import_profile(self):
        name=filedialog.askopenfilename(title='Собственный файл devices.json',filetypes=[('Профиль RouterPair','*.json')])
        if not name:return
        try:
            data=json.loads(Path(name).read_text('utf-8-sig'))
            check(isinstance(data,list) and len(data)==2,'Нужно два устройства')
            for idx,items in enumerate(self.inputs):
                for k,v in items.items():v.set(data[idx][k])
            self.msg.config(text='Проверь адреса и выбери файлы .pub и Known hosts для обоих роутеров. Используй только свой профиль.')
        except Exception:messagebox.showerror('Импорт','Не удалось прочитать профиль')
    def pick(self,v):
        name=filedialog.askopenfilename(initialdir=D)
        if name:v.set(str(Path(name)))
    def save_settings(self):
        if self.busy:return
        try:
            values=[{k:v.get().strip() for k,v in d.items()} for d in self.inputs]
            for r in values:validate(r)
            check(values[0]['host']!=values[1]['host'],'Укажи разные IP для SSH')
            atomic(PROFILE,json.dumps(values,ensure_ascii=False,indent=2).encode())
            cfg[:]=values;self.rows=None;self.show(0);self.go(check_versions)
        except Exception as e:messagebox.showerror('Подключения',str(e))
    def action(self,title,desc,btn,fn,primary=False):
        a=frame(self.body,padx=16,pady=14);a.pack(fill='x',pady=(0,11))
        button(a,btn,fn,primary).pack(side='right',padx=(12,0))
        text(a,title,12,INK,True).pack(anchor='w')
        text(a,desc,10,MUTE,wraplength=475,justify='left').pack(anchor='w',pady=(4,0))
    def confirm(self,fn,prompt):
        if not self.busy and messagebox.askyesno('RouterPair',prompt,default='no'):self.go(fn)
    def recovery_dialog(self):
        i=self.which.current()
        role=('kn','nc')[i]
        self.confirm(lambda:export_recovery(role),'Последний локальный архив MCP '+role.upper()+' / '+cfg[i]['model']+'. Проверь соответствие модели. Проверить SHA-256 и создать рядом Linux-скрипт?\n\nСкопируй .tar и .sh в закрытую папку Linux. Архив содержит ключи! Подключи пустой раздел ext4 на новой флешке, затем sudo bash имя.sh /mnt/usb (укажи точку монтирования). Форматирования и записи на роутер сейчас не будет.')
    def roster_page(self):
        if self.busy:return
        i=self.which.current()
        for c in self.body.winfo_children():c.destroy()
        bar=row(self.body)
        button(bar,'← Прокси',lambda:self.show(5)).pack(side='right')
        self.select_device(bar,self.roster_refresh)
        self.which.current(i)
        button(bar,'Обновить',self.roster_refresh,True).pack(side='left')
        text(self.body,'Состав ABVPN в Mihomo  •  Время обнаружения изменений на этом ПК за 30 дней',10,MUTE).pack(anchor='w',pady=12)
        self.table(['Обнаружено','Изменение','Сервер'],[140,155,400])
        self.roster_refresh()
    def roster_refresh(self):
        if self.busy:return
        i=self.which.current()
        def fetch():
            try:items=collect(i,module(i))
            except Exception:return dict(rows=roster(i),note='Нет свежего снимка. Показан локальный журнал.')
            current=[('Сейчас','Доступен' if p.get('alive') else 'Нет ответа' if p.get('history') else 'Нет замеров',p['name']) for p in items]
            return dict(rows=current+roster(i),note=f'В подписке • {len(items)}. Потеря связи с узлом не считается удалением.')
        self.go(fetch)
    def stats_page(self):
        if self.busy:return
        for c in self.body.winfo_children():c.destroy()
        bar=row(self.body)
        button(bar,'← Прокси',lambda:self.show(5)).pack(side='right')
        self.select_device(bar,self.stats_refresh)
        self.period=ttk.Combobox(bar,state='readonly',width=14,values=['24 часа','7 дней','30 дней'])
        self.period.current(2);self.period.pack(side='left',ipady=4)
        self.period.bind('<<ComboboxSelected>>',lambda e:self.stats_refresh())
        button(bar,'Обновить',self.stats_refresh,True).pack(side='left',padx=8)
        text(self.body,'ABVPN  •  Только наблюдения с этого ПК. Пропущенные проверки не считаются сбоями.',10,MUTE).pack(anchor='w',pady=12)
        self.table(['Сервер','Замеры','Успешно','Среднее','Последний'],[270,80,96,95,120])
        self.stats_refresh()
    def stats_refresh(self):
        i=self.which.current();days=(1,7,30)[self.period.current()]
        def load_stats():
            note='Средняя задержка по успешным проверкам'
            try:collect(i,module(i))
            except Exception:note='Свежих данных нет. Показана локальная история.'
            return dict(rows=observations(i,days=days),note=note)
        self.go(load_stats)
    def rule_dialog(self):
        self.go(lambda:dict(rule_data=read(module(False))[0]))
    def rule_editor(self,data):
        items=domain_rows(data)
        w=tk.Toplevel(self.w,bg=BG);w.title('RouterPair · Правила доменов');w.geometry('900x540')
        w.transient(self.w);w.grab_set()
        text(w,'Правила основного роутера',15,INK,True).pack(anchor='w',padx=18,pady=10)
        bar=row(w);bar.pack_configure(padx=18)
        query=tk.StringVar();issues=tk.BooleanVar()
        text(bar,'Поиск').pack(side='left')
        ttk.Entry(bar,textvariable=query,width=36).pack(side='left',padx=10)
        ttk.Checkbutton(bar,text='Только конфликты и повторы',variable=issues).pack(side='left')
        text(w,'Учитываются простые DOMAIN и DOMAIN-SUFFIX. Наборы правил, IP и условия клиента могут изменить маршрут.',9,MUTE).pack(anchor='w',padx=18,pady=8)
        edit=row(w);edit.pack_configure(side='bottom',padx=18,pady=16)
        host=ttk.Entry(edit,width=38);host.pack(side='left')
        choice=ttk.Combobox(edit,state='readonly',values=['DIRECT','PROXY','Удалить'],width=11)
        choice.current(0);choice.pack(side='left',padx=8)
        text(w,'Выбери строку или введи точный домен. Изменения касаются только DOMAIN, без поддоменов.',10,MUTE).pack(side='bottom',anchor='w',padx=18)
        area=frame(w);area.pack(fill='both',expand=True,padx=18,pady=10)
        table=ttk.Treeview(area,columns=('n','kind','domain','target','issue'),show='headings',selectmode='browse')
        for col,title,width in zip(table['columns'],['№','Тип','Домен','Маршрут','Проверка'],[48,145,270,100,230]):
            table.heading(col,text=title);table.column(col,width=width,anchor='w')
        scroll=ttk.Scrollbar(area,command=table.yview);scroll.pack(side='right',fill='y')
        table.configure(yscrollcommand=scroll.set);table.pack(fill='both',expand=True)
        def refresh(*args):
            table.delete(*table.get_children())
            for item in items:
                if query.get().strip().lower() in item[2] and (not issues.get() or item[4]):
                    table.insert('','end',values=item)
        query.trace_add('write',refresh);issues.trace_add('write',refresh);refresh()
        def select(event):
            if table.selection():
                host.delete(0,'end');host.insert(0,table.set(table.selection()[0],'domain'))
        table.bind('<<TreeviewSelect>>',select)
        def submit():
            if self.busy:return
            value=host.get().strip();action=choice.get()
            try:
                new=domain_rule(data,value,action)
                domain=normalize_domain(value)
            except (Stop,UnicodeError) as e:
                messagebox.showwarning('Домен',str(e),parent=w);return
            if new==data:
                messagebox.showinfo('Домен','Точное правило уже записано.',parent=w);return
            prompt=domain+'  •  '+action+'\n'+domain_summary(items,domain)+'  →  '+domain_summary(domain_rows(new),domain)
            if messagebox.askyesno('Перенос на оба роутера',prompt+'\nПоказано первое простое совпадение. Новое или перекрытое правило получит приоритет после правил торрента.\n\nСохранить копии и применить на основном, затем на ведомом? Возможен перерыв прокси. При сбое второго первый сохранит изменение.',parent=w,default='no'):
                w.destroy();self.go(lambda:apply_domain(value,action,h(data)))
        button(edit,'Предпросмотр',submit,True).pack(side='right')
        button(edit,'Закрыть',w.destroy).pack(side='right',padx=8)
    def sync(self):
        self.action('Домены Mihomo','Поиск конфликтов и редактирование точных правил на обоих роутерах.','Правила',self.rule_dialog)
        self.action('Перенос настроек','Сначала проверь изменения. IP торрента и файл поставщика останутся местными.','Посмотреть перенос',lambda:self.go(lambda:mirror(True)),True)
        self.action('Резервные копии','Архивы содержат данные подписки. Храни их в защищённом месте.','Создать копии',lambda:self.go(backup_pair))
        self.action('Обновление ABVPN','Для совместимого скрипта на основном роутере. Запускается на ведомом в 04:15 и 16:15.','Настроить',lambda:self.confirm(deploy,'Скопировать файлы подписки и скрипт из /opt/etc/abvpn на ведомый, выполнить его от root и добавить расписание?'))
    def install_dialog(self):
        if not getattr(sys,'frozen',False):
            messagebox.showinfo('RouterPair','Запусти RouterPair.exe для установки.');return
        dialog=tk.Toplevel(self.w);dialog.title('Установка RouterPair');dialog.resizable(False,False)
        dialog.transient(self.w);dialog.configure(bg=WHITE);dialog.grab_set()
        old=json.loads(INSTALL.read_text('utf8')) if INSTALL.exists() else {}
        box=frame(dialog,WHITE);box.pack(padx=26,pady=22)
        text(box,'RouterPair  '+VERSION,18,INK,True).pack(anchor='w')
        text(box,'Установить для текущего пользователя',11,INK).pack(anchor='w',pady=8)
        text(box,str(ROOT/'app'/VERSION),9,MUTE).pack(anchor='w',pady=(0,12))
        opts={}
        for k,label in [('Desktop','Ярлык на рабочем столе'),('Programs','Ярлык в меню «Пуск»')]:
            opts[k]=tk.BooleanVar(value=old.get(k,True))
            tk.Checkbutton(box,text=label,variable=opts[k],selectcolor=BG,bg=WHITE,fg=INK,font=('Segoe UI',11)).pack(anchor='w')
        def finish(install):
            if install:
                try:dst=install_local({k:v.get() for k,v in opts.items()})
                except Exception:
                    messagebox.showerror('Установка','Проверь доступ к папкам и наличие чужого ярлыка RouterPair. Повторить можно в разделе «Обновления».',parent=dialog);return
                messagebox.showinfo('Готово','Приложение установлено. Для следующего запуска используй ярлык или файл '+str(dst),parent=dialog)
            atomic(ROOT/('asked-'+VERSION),b'1');dialog.destroy()
        bar=row(box)
        button(bar,'Установить',lambda:finish(True),True).pack(side='left',pady=10)
        button(bar,'Без установки',lambda:finish(False)).pack(side='left',padx=8)
    def comparison(self):
        self.names=[c['model'] or ('Основной','Второй')[j] for j,c in enumerate(cfg)]
        self.table(['Показатель',self.names[0]+'   /   Основной',self.names[1]+'   /   Второй'],[165,250,250])
        ttk.Style(self.w).configure('Treeview',rowheight=48)
        self.grid.bind('<Double-1>',self.detail)
    def detail(self,event):
        item=self.grid.identify_row(event.y)
        if item:
            k,a,b=self.full[int(item)]
            messagebox.showinfo(k,self.names[0]+'\n'+a+'\n\n'+self.names[1]+'\n'+b)
    def display_pair(self,rows):
        self.full=compare_rows(rows,self.names)
        self.populate([(k,a.replace('  ·  ','\n',1),b.replace('  ·  ','\n',1)) for k,a,b in self.full])
    def updates(self):
        self.action('RouterPair  '+VERSION,'Стабильный выпуск из GitHub. Загрузка после подтверждения с проверкой SHA-256.','Проверить версию',lambda:self.go(update_info),True)
        self.action('XKeen, XKeen UI и Mihomo','Проверка покажет версии на вкладке «Обзор». Установка через панель каждого устройства.','Проверить',self.refresh)
        for i,r in enumerate(cfg):
            self.action(r['model'] or ['Основной','Ведомый'][i],'Управление прошивкой на сайте роутера.','Прошивка',lambda u=r['panel']:self.open(u.rstrip('/')+'/ci/firmware'))
        button(self.body,'Установка и ярлыки',self.install_dialog).pack(anchor='w',pady=3)
        button(self.body,'Все выпуски на GitHub ↗',lambda:self.open('https://github.com/'+REPO+'/releases')).pack(anchor='w')

    def table(self,labels,widths):
        box=frame(self.body);box.pack(fill='both',expand=True,pady=10)
        style=ttk.Style(self.w);style.theme_use('clam')
        style.configure('Treeview',background=WHITE,foreground=INK,rowheight=32,borderwidth=0,font=('Segoe UI',10))
        style.configure('Treeview.Heading',background=PALE if DARK else '#dce8f0',foreground=INK,font=('Segoe UI',9,'bold'),padding=7)
        style.map('Treeview',background=[('selected','#007969')],foreground=[('selected','#ffffff')])
        self.grid=ttk.Treeview(box,columns=list(range(len(labels))),show='headings',selectmode='browse',height=9)
        for j,(title,width) in enumerate(zip(labels,widths)):
            self.grid.heading(j,text=title,anchor='w');self.grid.column(j,width=width,minwidth=30,anchor='w')
        scroll=ttk.Scrollbar(box,orient='vertical',command=self.grid.yview);scroll.pack(side='right',fill='y')
        self.grid.configure(yscrollcommand=scroll.set);self.grid.pack(fill='both',expand=True)
        self.grid.tag_configure('alt',background=BG if DARK else '#f4f8fa')
    def populate(self,rows):
        self.grid.delete(*self.grid.get_children())
        for j,v in enumerate(rows):self.grid.insert('','end',iid=str(j),values=v,tags=('alt',) if j%2 else ())
    def select_device(self,bar,refresh):
        self.which=ttk.Combobox(bar,state='readonly',width=19,values=['Основной','Ведомый'])
        self.which.current(0);self.which.pack(side='left',ipady=4,padx=(0,8))
        self.which.bind('<<ComboboxSelected>>',lambda e:refresh())
    def version_page(self):
        if self.busy:return
        for c in self.body.winfo_children():c.destroy()
        bar=row(self.body)
        button(bar,'← Обновления',lambda:self.show(3)).pack(side='left')
        text(bar,'Версии и кандидаты на обновление',13,INK,True).pack(side='left',padx=12)
        self.comparison()
        self.go(version_report)
    def network_map(self):
        for c in self.mapbox.winfo_children():c.destroy()
        self.mapbox.columnconfigure((0,1),weight=1,uniform='maps')
        self.mapbox.rowconfigure(0,weight=1)
        for i,c in enumerate(cfg):
            box=frame(self.mapbox)
            box.grid(row=0,column=i,sticky='nsew',padx=4)
            db=pm.read(ROOT,c)
            total=sum(v['on'] for k,v in db.get('clients',{}).items() if k not in db.get('mesh_macs',[]))
            title=frame(box,NAV);title.pack(fill='x')
            text(title,c['model']+'   •   '+(pm.client_count(total) if db.get('stamp') else 'Нет снимка'),11,'#ffffff',True).pack(anchor='w',padx=10,pady=3)
            text(title,c['host']+'   ·   '+pm.clock(db.get('stamp')),9,'#b4c7d9').pack(anchor='w',padx=10)
            canvas=tk.Canvas(box,bg=WHITE,highlightthickness=0,width=1,height=1,yscrollincrement=20)
            scroll=ttk.Scrollbar(box,command=canvas.yview)
            canvas.configure(yscrollcommand=scroll.set)
            scroll.pack(side='right',fill='y');canvas.pack(fill='both',expand=True)
            canvas.bind('<MouseWheel>',lambda e:e.widget.yview_scroll(-int(e.delta/120),'units'))
            canvas.bind('<Configure>',lambda e,d=db,r=c:self.draw_map(e.widget,d,r))
    def draw_map(self,cv,db,c):
        cv.delete('all')
        cv.actions={}
        if not getattr(cv,'bound',False):
            def hit(e):
                return next((cv.actions[t] for t in cv.gettags('current') if t in cv.actions),None)
            cv.bind('<Button-1>',lambda e:hit(e) and hit(e)())
            cv.bind('<Motion>',lambda e:cv.config(cursor='hand2' if hit(e) else ''))
            cv.bound=True
        width=max(250,cv.winfo_width())
        y=8
        query=self.device_query.get().strip()
        def card(title,details,tone=INK,fill=BG if DARK else '#f3f7fa',indent=0,action=None):
            nonlocal y
            tag='card'+str(y)
            x=9+indent
            top=y
            if indent:
                cv.create_line(x-10,y-5,x-10,y+16,x,y+16,fill='#89bcb6',width=2)
                cv.create_oval(x-13,y+13,x-7,y+19,fill=TEAL,outline='')
            y+=5
            for k,line in enumerate([title]+details):
                obj=cv.create_text(x+9,y,anchor='nw',tags=tag,width=width-x-26,text=line,
                    font=('Segoe UI',10 if not k else 9,'bold' if not k else 'normal'),
                    fill=tone if not k else ('#d4e9f4' if fill==NAV else MUTE))
                y=cv.bbox(obj)[3]+2
            y+=4
            bg=cv.create_rectangle(x,top,width-7,y,fill=fill,outline='',tags=tag)
            cv.tag_lower(bg)
            if action:
                cv.actions[tag]=action
            y+=5
        hosts=db.get('clients',{})
        mesh=db.get('mesh',[])
        macs=db.get('mesh_macs',[])
        groups={}
        def address(v):
            if v['ip'] not in ('—','0.0.0.0'):return v['ip']
            last=v.get('last_ip')
            return 'Ранее '+last if last and last not in ('—','0.0.0.0') else 'IP неизвестен'
        for mac,v in sorted(hosts.items(),key=lambda x:pm.sort_key(x,self.order.get())):
            if mac in macs or (self.weak.get() and (not v['on'] or v.get('rssi',0)>-70)):continue
            if not pm.matches(query,v['name'],address(v),mac):continue
            parent=v.get('parent',-1) if v['on'] else -2
            link=v.get('link','')
            if parent==0:parent='2,4' if '2,4 ГГц' in link else '5' if '5 ГГц' in link else 0
            groups.setdefault(parent,[]).append((mac,v))
        def group(j,label,details=None):
            rows=groups.get(j,[])
            if not rows and not details:return
            key=(c['model'],j)
            closed=self.folded.get(key,j==-2) and not query and not self.weak.get()
            def toggle():
                self.folded[key]=not closed
                self.draw_map(cv,db,c)
            prefix=('＋  ' if closed else '−  ') if rows and not query and not self.weak.get() else ''
            card(prefix+label+'   •   '+str(len(rows)),details or [],TEAL,PALE,action=toggle if prefix else None)
            if closed:return
            for mac,v in rows:
                info=v.get('link','Нет данных о канале') if v['on'] else ('Последний опрос в сети  ·  '+time.strftime('%d.%m.%Y %H:%M',time.localtime(v['seen'])) if v['seen'] else 'Нет истории подключений')
                r=v.get('rssi')
                tone=INK if v['on'] else MUTE
                if r is not None:tone=('#ff9c91' if DARK else '#ae392a') if r<=-70 else ('#ffc680' if DARK else '#915509') if r<-60 else TEAL
                card(('●  ' if r is not None else '')+v['name'],[address(v)+'   ·   '+mac,info],tone,indent=17,
                     action=lambda m=mac:self.device_detail(db,m))
        versions=db.get('mesh_versions',[])
        found=False
        for j,(model,ip,on,_) in enumerate(mesh):
            mac=macs[j] if j<len(macs) else ''
            if not groups.get(j+1) and (self.weak.get() or not pm.matches(query,model+' '+hosts.get(mac,{}).get('name',''),ip,mac)):continue
            found=True
            version,note=versions[j] if j<len(versions) else ('Обновите карту','')
            group(j+1,model+('   •   в сети' if on else '   •   нет связи'),[ip+'   '+mac,'Прошивка  '+version+'  '+note])
        for key,label in [('2,4','Wi-Fi 2,4 ГГц'),('5','Wi-Fi 5 ГГц'),(0,'Wi-Fi роутера'),(-1,'Ethernet и прочие подключения'),(-2,'Не в сети')]:
            group(key,label)
        if not groups and not found:card('Нет совпадений' if db.get('stamp') else 'Нет снимка',[])
        cv.configure(scrollregion=(0,0,width,max(y,cv.winfo_height())))
    def compare_signal(self,db,mac):
        names=db['clients']
        others=sorted((m for m in names if m!=mac and db.get('signals',{}).get(m)),
                      key=lambda m:(not names[m]['on'],names[m]['name'].casefold()))
        if not others:
            messagebox.showinfo('Сигнал','Нужны замеры ещё одного Wi-Fi-устройства. Обновите карту.')
            return
        win=tk.Toplevel(self.w,bg=BG)
        win.title('RouterPair · Сравнение Wi-Fi')
        panel=frame(win,BG);panel.pack(padx=18,pady=16,fill='both',expand=True)
        text(panel,'Сравнить с устройством этой сети',11,INK,True).pack(anchor='w')
        bar=row(panel)
        choice=ttk.Combobox(bar,state='readonly',width=43,
                            values=[names[m]['name']+'   ·   '+m for m in others])
        choice.pack(side='left',fill='x',expand=True,pady=10)
        choice.current(0)
        span=ttk.Combobox(bar,state='readonly',width=11,values=['1 час','24 часа','7 дней','30 дней'])
        span.current(1);span.pack(side='right',padx=6)
        graph=tk.Canvas(panel,width=610,height=340,bg=WHITE,highlightthickness=0)
        graph.pack(fill='both',expand=True)
        note=text(panel,'',10,MUTE,wraplength=600,justify='left')
        note.pack(anchor='w',pady=8)
        def draw(*_):
            graph.delete('all')
            other=others[choice.current()]
            points=pm.paired_signal(db,mac,other,[1,24,168,720][span.current()],time.time())
            width=max(610,graph.winfo_width())
            colors=[TEAL,'#ffc680' if DARK else '#a54608']
            for i,key in enumerate((mac,other)):
                graph.create_text(18,20+i*26,anchor='w',fill=colors[i],font=('Segoe UI',10,'bold'),
                                  text='●  '+names[key]['name'][:38]+'   ·   '+key)
            if not points:
                note.config(text='Нет общих замеров. Выберите другой период или обновите карту.')
                return
            start,end=points[0][0],points[-1][0]
            values=[r for _,a,b in points for r in (a,b)]
            low=min(-80,int(min(values)//10)*10)
            high=max(-40,int(max(values)//10+1)*10)
            def y(r):return 285-205*(r-low)/(high-low)
            for level in range(low,high+1,10):
                graph.create_text(28,y(level),text=str(level),fill=MUTE)
                graph.create_line(52,y(level),width-24,y(level),fill=MUTE if level==-70 else BG,dash=(4,4))
            for i,color in enumerate(colors):
                prev=None
                for t,a,b in points:
                    x=56+(width-86)*(t-start)/(end-start) if end>start else width/2
                    v=y((a,b)[i])
                    if prev and t-prev[2]<=1800:graph.create_line(*prev[:2],x,v,fill=color,width=2)
                    radius=4-i*2
                    graph.create_oval(x-radius,v-radius,x+radius,v+radius,fill=color,outline='')
                    prev=x,v,t
            for x,t in [(103,start),(width-82,end)]:
                graph.create_text(x,315,text=time.strftime('%d.%m %H:%M:%S',time.localtime(t)),fill=MUTE)
            diff=sum(a-b for _,a,b in points)/len(points)
            note.config(text=f'Общих замеров {len(points)}   ·   Последний {points[-1][1]} / {points[-1][2]} дБм   ·   Средняя разница {diff:+.1f} дБ (первый минус второй).\nЧем выше линия, тем сильнее сигнал на роутере. История включает все диапазоны.')
        choice.bind('<<ComboboxSelected>>',draw)
        span.bind('<<ComboboxSelected>>',draw)
        graph.bind('<Configure>',draw)

    def device_detail(self,db,mac):
        v=db['clients'][mac]
        win=tk.Toplevel(self.w,bg=BG)
        win.title('RouterPair · Устройство')
        box=frame(win);box.pack(fill='both',expand=True,padx=16,pady=16)
        def line(t,b=False):text(box,t,12 if b else 10,INK if b else MUTE,b,wraplength=485).pack(anchor='w',padx=12,pady=3)
        line(v['name'],True)
        line(mac+'   ·   '+v.get('link','Нет активного соединения'))
        if 'rxbytes' in v and 'txbytes' in v:
            line('Счётчики роутера, МиБ   RX %.2f   TX %.2f'%(v['rxbytes']/1048576,v['txbytes']/1048576))
        data=db.get('signals',{}).get(mac,[])
        if data:
            button(box,'Сравнить сигнал',lambda:self.compare_signal(db,mac),True,mini=True).pack(anchor='w',padx=12,pady=3)
            line('Сигнал Wi-Fi, дБм   ·   '+str(len(data))+' замеров',True)
            graph=tk.Canvas(box,width=490,height=160,bg=WHITE,highlightthickness=0);graph.pack()
            start,end=data[0][0],data[-1][0]
            for level in (-40,-55,-70,-85):
                y=15+(-level-40)*2
                graph.create_text(23,y,text=str(level),fill=MUTE)
                graph.create_line(42,y,475,y,fill=BG)
            prev=None
            for t,r in data:
                x=45+425*(t-start)/max(1,end-start);y=max(4,min(128,15+(-r-40)*2))
                if prev and t-prev[2]<=1800:graph.create_line(*prev[:2],x,y,fill=TEAL,width=2)
                graph.create_oval(x-2,y-2,x+2,y+2,fill=TEAL,outline='')
                prev=x,y,t
            for x,t in [(78,start),(415,end)]:graph.create_text(x,143,text=pm.clock(t),fill=MUTE)
        line('История подключений',True)
        events=[e for e in db.get('events',[]) if e[-1]==mac]
        if not events:line('Изменений пока не зафиксировано')
        for e in events[:8]:line(pm.clock(e[0])+'   ·   '+e[1]+'   '+e[3])
    def client_history(self):
        if self.busy:return
        for c in self.body.winfo_children():c.destroy()
        bar=row(self.body)
        button(bar,'← Карта',lambda:self.show(6)).pack(side='left')
        text(bar,'История устройств   •   время обнаружения',12,INK,True).pack(side='left',padx=10)
        self.table(['Дата','Роутер','Событие','Имя','IP','MAC'],[122,85,110,155,105,144])
        rows=[(ts,c['model'],event,name,ip,mac) for c in cfg for ts,event,name,ip,mac in pm.read(ROOT,c).get('events',[])]
        self.populate([(pm.clock(t),*rest) for t,*rest in sorted(rows,reverse=True)])
        self.msg.config(text='Первый снимок — исходный список. Изменения между опросами могут быть пропущены. Новый MAC может принадлежать знакомому устройству.')
    def graphs(self):
        if self.busy:return
        for c in self.body.winfo_children():c.destroy()
        bar=row(self.body)
        button(bar,'← Мониторинг',lambda:self.show(4)).pack(side='left')
        metric=ttk.Combobox(bar,state='readonly',width=26,values=['Процессор, %','Память, %','Приём WAN, Мбит/с','Передача WAN, Мбит/с','Задержка PROXY, мс'])
        metric.current(0);metric.pack(side='left',padx=10)
        period=ttk.Combobox(bar,state='readonly',width=12,values=['24 часа','7 дней','30 дней'])
        period.current(0);period.pack(side='left')
        legend=row(self.body);colors=[TEAL,('#ffc680' if DARK else '#ab5414')]
        series=[pm.read(ROOT,c).get('samples',[]) for c in cfg]
        labels=[]
        for c,color in zip(cfg,colors):
            item=text(legend,c['model'],11,color,True);item.pack(side='left',padx=15,pady=12);labels.append(item)
        chart=tk.Canvas(self.body,bg=WHITE,highlightthickness=0)
        chart.pack(fill='both',expand=True)
        def draw(event=None):
            idx=metric.current()+1;days=(1,7,30)[period.current()]
            for c,label,data in zip(cfg,labels,series):
                last=next((v for v in reversed(data) if v[idx] is not None and v[0]>=time.time()-days*86400),None)
                label.config(text=c['model']+'  •  '+(str(last[idx])+'   '+pm.clock(last[0]) if last else 'нет замеров'))
            pm.graph(chart,series,idx,days,colors)
        for combo in (metric,period):combo.bind('<<ComboboxSelected>>',draw)
        chart.bind('<Configure>',draw)
        self.msg.config(text='Локальные данные за период. WAN — средняя скорость между опросами. Задержка измеряется при диагностике. Открой график повторно для обновления.')
    def cloud_page(self,i):
        bar=row(self.body)
        if i==6:
            button(bar,'Обновить карту',lambda:self.go(network_poll),True).pack(side='left')
            button(bar,'История устройств',self.client_history).pack(side='left',padx=8)
            text(bar,'Имя, IP или MAC',9,MUTE).pack(side='left',padx=4)
            self.device_query=tk.StringVar()
            self.folded=getattr(self,'folded',{})
            self.order=tk.StringVar(value='Имя')
            self.weak=tk.BooleanVar()
            opts=row(self.body)
            text(opts,'Сортировка',9,MUTE).pack(side='left')
            sort=ttk.Combobox(opts,state='readonly',textvariable=self.order,values=['Имя','IP','Сигнал'],width=10)
            sort.pack(side='left',padx=8)
            sort.bind('<<ComboboxSelected>>',lambda e:self.network_map())
            tk.Checkbutton(opts,text='Только слабый сигнал (≤ −70 дБм)',variable=self.weak,command=self.network_map,
                           bg=BG,fg=INK,selectcolor=WHITE,activebackground=BG,activeforeground=INK).pack(side='left')
            text(opts,'Нажми на устройство для подробностей',9,MUTE).pack(side='right')
            search=ttk.Entry(bar,textvariable=self.device_query,width=17)
            search.pack(side='left',expand=True,fill='x',padx=4)
            button(bar,'×',lambda:self.device_query.set(''),mini=True).pack(side='left')
            self.device_query.trace_add('write',lambda *_:self.network_map())
            self.mapbox=frame(self.body,BG);self.mapbox.pack(fill='both',expand=True,pady=10)
            self.network_map();self.go(network_poll)
            return
        button(bar,'Получить данные',lambda:self.go(lambda:dict(rows=cloud_view(i))),True).pack(side='left')
        button(bar,'Графики',self.graphs).pack(side='left',padx=8)
        self.comparison()
        self.go(lambda:dict(rows=cloud_view(i)))
    def proxy_page(self):
        bar=row(self.body)
        self.select_device(bar,lambda:self.proxy_query(reset=True))
        self.group=ttk.Combobox(bar,width=25,state='readonly',values=['PROXY']);self.group.current(0)
        self.group.pack(side='left',ipady=4);self.group.bind('<<ComboboxSelected>>',lambda e:self.proxy_query())
        button(bar,'Проверить',lambda:self.proxy_query(True)).pack(side='left',padx=4)
        button(bar,'Состав',self.roster_page).pack(side='left')
        button(bar,'Резерв',self.reserve_page).pack(side='left',padx=3)
        button(bar,'Выбрать',self.pick_proxy,True).pack(side='right')
        text(self.body,'Успешно / всего за последние 10 проверок Mihomo. Прочерк означает отсутствие данных.',9,MUTE).pack(anchor='w',pady=(8,0))
        self.table(['Выбор','Узел или группа','Состояние','Задержка','Успешно / всего'],[60,260,110,95,130])
        self.proxy_query()
    def reserve_page(self):
        if self.busy:return
        i=self.which.current()
        for c in self.body.winfo_children():c.destroy()
        bar=row(self.body)
        button(bar,'← Прокси',lambda:self.show(5)).pack(side='right')
        text(bar,cfg[i]['model']+'   •   ABVPN PRO Резервирование',13,INK,True).pack(side='left')
        text(self.body,'Первое наблюдение и изменения за 30 дней. Между опросами возможны пропуски.',10,MUTE).pack(anchor='w',pady=8)
        self.table(['Замечено на ПК','Узел группы','Маршрут PROXY'],[165,345,180])
        try:self.populate(reserve_log(i))
        except Exception:self.msg.config(text='Журнал недоступен. Повтори после диагностики.')
    def proxy_query(self,probe=False,reset=False):
        if self.busy:return
        i=self.which.current();g='PROXY' if reset else self.group.get()
        self.bound=None;self.populate([])
        self.go(lambda:proxy_rows(i,g,probe))
    def pick_proxy(self):
        if not self.grid.selection() or self.busy:return
        i=self.which.current();g=self.group.get()
        if self.bound!=(i,g) or not self.manual:
            messagebox.showinfo('Прокси','Выбери группу типа Selector. Для автоматических групп выбор делает Mihomo.');return
        target=self.targets[int(self.grid.selection()[0])]
        self.confirm(lambda:select_proxy(i,g,target),cfg[i]['model']+' • '+g+'\nВыбрать '+target+'? Открытые соединения могут прерваться.')
    def backup_page(self):
        top=row(self.body)
        button(top,'Проверить архивы USB',lambda:self.go(dry_restore)).pack(side='left')
        self.copy_enabled=tk.BooleanVar(value=not (ROOT/'autocopy.off').exists())
        tk.Checkbutton(top,variable=self.copy_enabled,text='Копировать изменения Mihomo при диагностике',bg=BG,fg=INK,command=self.toggle_copy).pack(side='left',padx=8)
        bar=row(self.body);self.select_device(bar,self.list_files)
        button(bar,'Снять обе копии',lambda:self.go(backup_pair)).pack(side='left')
        button(bar,'Сравнить и восстановить',self.backup_action,True).pack(side='right')
        self.table(['Дата и время','Размер','SHA-256 набора'],[200,140,345]);self.list_files()
    def toggle_copy(self):
        flag=ROOT/'autocopy.off'
        if self.copy_enabled.get():flag.unlink(missing_ok=True)
        else:atomic(flag,b'off')
        self.msg.config(text='Автокопии на ПК при диагностике. Фоновая проверка каждые 15 минут, пока включено наблюдение и открыта программа.' if self.copy_enabled.get() else 'Автокопии отключены.')
    def list_files(self):
        self.files=history_files(self.which.current())
        self.populate([(datetime.datetime.strptime(f.name[:15],'%Y%m%d-%H%M%S').strftime('%d.%m.%Y %H:%M:%S'),str(f.stat().st_size//1024)+' КБ',f.stem.split('-')[-1][:32]) for f in self.files])
    def backup_action(self):
        if not self.grid.selection():return
        i=self.which.current();f=self.files[int(self.grid.selection()[0])]
        self.go(lambda:restore(i,f,False))
    def diagnostics(self):
        bar=row(self.body)
        button(bar,'Уведомления',self.incident_page).pack(side='right')
        button(bar,'Проверить оба',lambda:self.go(diagnose),True).pack(side='left')
        tk.Checkbutton(bar,variable=self.monitor,text='Уведомлять каждые 15 мин при изменениях',bg=BG,activebackground=BG,fg=INK,font=('Segoe UI',10),command=self.toggle).pack(side='left',padx=12)
        self.comparison()
        self.go(diagnose)
    def toggle(self):
        atomic(ROOT/'notify.json',json.dumps(self.monitor.get()).encode())
        self.nextcheck=time.monotonic()+900
        self.msg.config(text='Наблюдение работает, пока открыто приложение.' if self.monitor.get() else 'Наблюдение выключено.')
    def watch(self):
        self.w.after(10000,self.watch)
        if self.monitor.get() and not self.busy and not self.w.grab_current() and time.monotonic()>=self.nextcheck and PROFILE.exists():
            self.nextcheck=time.monotonic()+900;self.go(diagnose)
    def security_page(self):
        bar=row(self.body)
        button(bar,'Обновить',lambda:self.go(security_pair),True).pack(side='left')
        button(bar,'История изменений',self.security_history).pack(side='left',padx=8)
        text(bar,'Первый снимок принимается за исходный',9,MUTE).pack(side='right')
        self.comparison()
        self.go(security_pair)
    def security_history(self):
        if self.busy:return
        self.access_history=True
        for c in self.body.winfo_children():c.destroy()
        bar=row(self.body)
        button(bar,'← Безопасность',lambda:self.show(10)).pack(side='left')
        text(bar,'Изменения доступа  •  время обнаружения на ПК',11,INK,True).pack(side='left',padx=12)
        self.table(['Время','Роутер','Параметр','Было','Стало'],[146,82,125,170,170])
        def detail(event):
            row_id=self.grid.identify_row(event.y)
            if row_id:messagebox.showinfo('Изменение доступа','\n'.join(map(str,self.grid.item(row_id,'values'))))
        self.grid.bind('<Double-1>',detail)
        self.go(local_access_history)
    def incident_page(self):
        w=tk.Toplevel(self.w,bg=BG);w.title('RouterPair · Центр уведомлений')
        w.geometry('960x540');w.transient(self.w);w.grab_set()
        header=text(w,'Уведомления',16,INK,True);header.pack(anchor='w',padx=18,pady=14)
        bar=row(w);bar.pack_configure(padx=18)
        model=ttk.Combobox(bar,state='readonly',width=16,values=['Оба роутера']+[c['model'] for c in cfg]);model.current(0);model.pack(side='left')
        kind=ttk.Combobox(bar,state='readonly',width=16,values=['Все события','Новый MAC','WAN IPv4','WireGuard','ABVPN','Запасные']);kind.current(0);kind.pack(side='left',padx=8)
        unread=tk.BooleanVar(master=w)
        text(w,'За 90 дней на этом ПК. Время соответствует опросам. Двойной щелчок открывает событие.',10,MUTE).pack(anchor='w',padx=18,pady=8)
        area=frame(w);area.pack(fill='both',expand=True,padx=18,pady=(0,12))
        table=ttk.Treeview(area,columns=('date','model','kind','msg'),show='headings',selectmode='browse')
        for key,title,width in zip(table['columns'],['Замечено','Роутер','Категория','Изменение'],[155,115,130,460]):
            table.heading(key,text=title,anchor='w');table.column(key,width=width,anchor='w')
        scroll=ttk.Scrollbar(area,command=table.yview);scroll.pack(side='right',fill='y')
        table.configure(yscrollcommand=scroll.set);table.pack(fill='both',expand=True)
        table.tag_configure('new',background=PALE,foreground=INK)
        shown={}
        def refresh(event=None,mark=()):
            try:rows=incident_rows(mark)
            except Exception:
                header.config(text='Журнал уведомлений недоступен');return
            table.delete(*table.get_children());shown.clear()
            for idx,stamp,name,k,msg,seen in rows:
                if model.current() and name!=model.get() or kind.current() and k!=kind.get() or unread.get() and seen:continue
                date=time.strftime('%d.%m %H:%M:%S',time.localtime(stamp))
                shown[str(idx)]=name+' • '+date+'\n'+k+'\n\n'+msg
                table.insert('','end',iid=str(idx),values=(('' if seen else '● ')+date,name,k,msg),tags=() if seen else ('new',))
            header.config(text=f'Уведомления   •   новых {sum(not r[-1] for r in rows)}   ·   показано {len(shown)}')
        def detail(event):
            idx=table.identify_row(event.y)
            if idx in shown:
                messagebox.showinfo('RouterPair',shown[idx],parent=w);refresh(mark=[idx])
        table.bind('<Double-1>',detail)
        for choice in (model,kind):choice.bind('<<ComboboxSelected>>',refresh)
        ttk.Checkbutton(bar,text='Только новые',variable=unread,command=refresh).pack(side='left')
        button(bar,'Прочитать показанные',lambda:refresh(mark=list(shown))).pack(side='right')
        button(bar,'Обновить',refresh).pack(side='right',padx=6)
        refresh()
    def log_page(self):
        bar=row(self.body)
        button(bar,'Перечитать',self.load_log).pack(side='left')
        button(bar,'Центр уведомлений',self.incident_page,True).pack(side='right')
        self.table(['Локальное время','Событие'],[185,510]);self.load_log()
    def load_log(self):
        self.populate([(s[:19],s[21:]) for s in reversed(EVENTS.read_text('utf8').splitlines())] if EVENTS.exists() else [])
    def diff_window(self,v):
        win=tk.Toplevel(self.w,bg=BG)
        archive=v.get('archive')
        i,f=archive or (1,None)
        win.title('RouterPair · Архив '+f.name[:15] if archive else 'RouterPair · Перенос на ведомый')
        win.geometry('920x530')
        win.transient(self.w)
        win.grab_set()
        text(win,'Изменения на '+cfg[i]['model']+'   •   '+str(len(v['rows'])),15,INK,True).pack(anchor='w',padx=16,pady=10)
        text(win,'Слева текущее состояние, справа результат переноса. Двойной щелчок открывает строку полностью.',10,MUTE).pack(anchor='w',padx=16)
        bar=row(win);bar.pack_configure(side='bottom',padx=16,pady=12)
        def apply():
            win.destroy()
            if archive:
                self.confirm(lambda:restore(i,f,True,v['revision']),'Восстановить весь YAML и группы на '+cfg[i]['model']+' из '+f.name[:15]+'? Адрес торрента будет взят из архива. Возможен перерыв связи.')
                return
            self.confirm(lambda:mirror(False,v['revision']),'Сохранить копии и перенести YAML и выбор групп на ведомый? Возможен перерыв связи.')
        button(bar,'Закрыть',win.destroy).pack(side='left')
        button(bar,'Восстановить YAML и группы' if archive else 'Перенести на ведомый',apply,True).pack(side='right')
        text(win,'Восстановится весь YAML, включая адрес торрента. Файл подписки сохранится.' if archive else 'Для закрытых разделов показаны короткие контрольные суммы. Подписки и адреса торрента сохраняются.',9,MUTE).pack(side='bottom',anchor='w',padx=16)
        box=frame(win);box.pack(fill='both',expand=True,padx=16,pady=12)
        table=ttk.Treeview(box,columns=('key','old','new'),show='headings',selectmode='browse')
        for k,title,width in [('key','Раздел',190),('old','Сейчас',325),('new','После переноса',325)]:
            table.heading(k,text=title,anchor='w')
            table.column(k,width=width)
        scroll=ttk.Scrollbar(box,command=table.yview)
        scroll.pack(side='right',fill='y')
        table.configure(yscrollcommand=scroll.set)
        table.pack(fill='both',expand=True)
        table.tag_configure('diff',background=PALE,foreground=INK)
        for i,r in enumerate(v['rows']):table.insert('','end',iid=str(i),values=r,tags=('diff',) if i%2==0 else ())
        def detail(e):
            item=table.identify_row(e.y)
            if item:
                key,old,new=v['rows'][int(item)]
                messagebox.showinfo(key,'Сейчас\n'+old+'\n\nПосле переноса\n'+new,parent=win)
        table.bind('<Double-1>',detail)

    def handle_result(self,v):
        if 'rule_data' in v:
            self.rule_editor(v['rule_data'])
            return 'Правила основного загружены.'
        if 'revision' in v:
            self.diff_window(v)
            return 'Предпросмотр готов. Настройки не изменены.'
        changes=v.get('incidents',[])
        if changes and self.monitor.get() and 'checks' not in v:
            messagebox.showinfo('RouterPair • Уведомления','\n'.join(changes)[:850])
        new=v.get('client_alerts',[])
        for device in new:record('Новый MAC • '+device)
        if new and (self.monitor.get() or v.get('network')):
            messagebox.showinfo('Новые MAC-адреса','Проверь устройства. Телефон может менять MAC.\n'+'\n'.join(new[:10]))
        if v.get('network'):
            self.network_map()
            return v['note']
        alerts=v.get('security_alerts',[])
        if alerts and self.monitor.get():
            self.w.bell()
            messagebox.showwarning('Изменения доступа', '\n'.join(alerts[:8])+('\nПодробнее в журнале' if len(alerts)>8 else ''))
        if 'checks' in v:
            notices=list(changes);results=[]
            for j,(rows,warnings,chain) in enumerate(v['checks']):
                results+=rows
                for item in rows:
                    if item[1]=='Файл ABVPN' or (item[1].startswith('Запуск ABVPN №') and item[2]!='Нет записей'):
                        summary=' • '.join((item[0],item[1].split(' №')[0],*item[2:]))
                        if not EVENTS.exists() or summary not in EVENTS.read_text('utf8'):record(summary)
                prev=self.last.get(j)
                if prev!=(warnings,chain):
                    title=cfg[j]['model']+' • '
                    if prev and chain and prev[1]!=chain:record(title+'Маршрут изменился • '+chain)
                    if warnings:notices.append(title+', '.join(warnings))
                    elif prev and prev[0]:notices.append(title+'Работа восстановлена')
                    if not warnings and not prev:record(title+'Диагностика пройдена')
                    self.last[j]=(warnings,chain)
            for msg in notices:record(msg)
            if self.page==8:self.display_pair(results)
            if self.page==9:self.load_log()
            if self.monitor.get() and notices:
                self.w.bell();messagebox.showwarning('RouterPair', '\n'.join(notices))
            if v.get('security_note','').startswith('Нет полных'):return 'Безопасность • '+v['security_note']
            if v.get('network_errors'):return 'Карта и графики • неполные данные • '+', '.join(v['network_errors'])
            if self.page==6 and self.mapbox.winfo_exists():self.network_map()
            return 'Диагностика • '+time.strftime('%H:%M')+' · предупреждений '+str(sum(len(x[1]) for x in v['checks']))
        if 'groups' in v:
            self.group.configure(values=v['groups']);self.group.set(v['group'])
            self.bound=(self.which.current(),v['group']);self.manual=v['manual']
            self.targets=[r[1] for r in v['rows']]
        if self.page in (3,4,10) and not getattr(self,'access_history',False):self.display_pair(v['rows'])
        else:self.populate(v['rows'])
        return v.get('note','Строк получено • '+str(len(v['rows'])))


    def refresh(self):
        self.show(0);self.go(check_versions)
if __name__=='__main__':
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('RouterPair.Desktop')
    root=tk.Tk()
    if '--selftest' in sys.argv:
        root.withdraw()
        PROFILE=ROOT/'no-profile-test'
        app=App(root)
        app.go=lambda fn:None
        for page in range(11):app.show(page);root.update_idletasks()
        app.security_history();root.update_idletasks()
        app.show(6);app.client_history();app.show(4);app.graphs();app.show(3);app.version_page();root.update_idletasks()
        app.show(5);app.roster_page();app.show(5);app.stats_page();root.update_idletasks()
        root.destroy()
    else:
        App(root);root.mainloop()

