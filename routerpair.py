"""Mihomo pair. Windows OpenSSH, pinned hosts. No credentials in this file."""
from pathlib import Path
import base64, hashlib, subprocess as sp, sys, os, re, json, time, datetime, tempfile, shutil, runpy, io, tarfile, msvcrt
from urllib.parse import quote
from shlex import quote as sq

import ipaddress, urllib.parse
VERSION="3.0.0"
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
    p=sp.run(args,input=data,capture_output=True,timeout=timeout,creationflags=sp.CREATE_NO_WINDOW)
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
    if files and files[-1].name.startswith(now[:8]) and files[-1].stem.endswith(sig):return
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
    print('COMMIT',m['HOST'].split()[0],flush=True)
import tkinter as tk
from tkinter import ttk,messagebox
import queue,threading,webbrowser,urllib.request,xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
WIN=Path(os.environ['SystemRoot'])/'System32'
def mirror(preview):
    check(cfg[0]['host']!=cfg[1]['host'],'Укажи разные IP для SSH')
    with (ROOT/'lock').open('a+b') as f:
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        check(not (ROOT/'pending').exists(),'Проверь предыдущую незавершённую операцию')
        k,n=module(False),module(True)
        a,b=read(k),read(n)
        check(a[0].count(b'external-controller: 127.0.0.1:9090')==1,'Требуется локальный контроллер 127.0.0.1:9090')
        x,y=selectors(proxies(k)),selectors(proxies(n))
        check(x.get('PROXY'),'Нет активной группы')

        target=(rewrite(a[0],cfg[0]['torrent'],cfg[1]['torrent']),b[1])
        diff=[name for name,u,v in zip(['YAML','поставщик','выбор групп'],[*target,x],[*b,y]) if u!=v]
        if not diff:return 'Правила и выбор совпадают. Файлы подписок обновляются отдельно.'
        if preview:return 'Будут перенесены на ведомый — '+', '.join(diff)
        save('KN',a,x);save('NC',b,y)
        check(read(k)==a and read(n)==b and selectors(proxies(k))==x,'Настройки изменились. Сравни ещё раз.')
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
def actual(remote):
    try:
        m=module(remote)
        raw=ssh(m,"p=$(pidof xkeen-ui | awk '{print $1}'); if test -n \"$p\"; then sha256sum /proc/$p/exe | cut -d ' ' -f1; else echo off; fi",timeout=18).strip().decode()
    except Exception:return ('offline','?')
    try:v=m['api']('/version')['version']
    except Exception:v='?'
    return raw,v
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
        table=pool.submit(digests)
        data=[pool.submit(actual,r) for r in (False,True)]
        rows=[]
        for i,item in enumerate(data):
            system=fw.result()[i]
            extra=stats[i].result()
            sha,core=item.result()
            if sha=='offline':rows.append((system,'Нет ответа SSH','Не проверено',extra));continue
            ui=table.result().get('sha256:'+sha,'не определена' if sha!='off' else 'остановлена')
            rows.append((system,label(ui,u.result()),label(core,v.result()),extra))
        return rows
import winreg
class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):return None
def firmware():
    out=['нет данных']*2
    try:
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
        for j,model in enumerate([r['model'] for r in cfg]):
            matches=[d for d in devices if d['hw_id']==model]
            if len(matches)==1:
                v=call('get_device_info',{'cid':matches[0]['cid']},3+j)['body']['version']
                if re.fullmatch('[a-zA-Z0-9._+-]{1,48}',v):out[j]=v
    except Exception:pass
    return out

UPHASH='25032cf46f13ea96e5fc3b3c06eeb79970049dc35fe624b3bcea6304bb57ab11'
def device(remote):
    try:
        m=module(remote)
        raw=ssh(m,r"""
df -k /opt | tail -1 | awk '{print $4}'
if pidof crond >/dev/null && crontab -l 2>/dev/null | grep -Eq '^15 4,16 \* \* \* /opt/bin/abvpn-update([[:space:]]|$)'; then echo on; else echo unknown; fi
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
if grep -qE 'abvpn-update|abvpn/update.sh' "$b/before"; then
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
def text(p,s,size=10,color=INK,bold=False,**kw):
    return tk.Label(p,text=s,bg=p['bg'],fg=color,font=('Segoe UI',size,'bold' if bold else 'normal'),anchor='w',**kw)
def button(p,s,fn,primary=False,mini=False):
    bg=TEAL if primary else '#eaf0f5';hover='#006259' if primary else '#dae6ef'
    b=tk.Button(p,text=s,command=fn,bg=bg,fg=WHITE if primary else INK,activebackground=hover,activeforeground=WHITE if primary else INK,relief='flat',bd=0,padx=7 if mini else 14,pady=4 if mini else 8,cursor='hand2',font=('Segoe UI',9,'bold'))
    b.bind('<Enter>',lambda e:b.config(bg=hover));b.bind('<Leave>',lambda e:b.config(bg=bg))
    return b
def frame(p,bg=WHITE,**kw):return tk.Frame(p,bg=bg,**kw)
def row(p):
    r=frame(p,p['bg']);r.pack(fill='x');return r
def logo(p):
    c=tk.Canvas(p,width=44,height=42,bg=NAV,highlightthickness=0)
    for x,y in [(15,25),(29,13)]:
        c.create_oval(x-10,y-10,x+10,y+10,outline='#54e2bd' if x==15 else WHITE,width=3)
    c.create_line(12,28,32,10,fill='#54e2bd',width=3)
    return c
class App:
    def __init__(self,w):
        self.w=w;self.busy=False;self.q=queue.Queue();self.rows=None;self.page=0
        w.tk.call('tk','scaling',min(1.42,w.tk.call('tk','scaling')))
        w.title('RouterPair  ·  '+VERSION);w.configure(bg=BG)
        w.geometry('1080x708');w.minsize(940,660)
        rail=frame(w,NAV,width=206);rail.pack(side='left',fill='y');rail.pack_propagate(False)
        brand=row(rail);brand.pack_configure(padx=13,pady=(26,42))
        logo(brand).pack(side='left');text(brand,'RouterPair',15,WHITE,True).pack(side='left')
        text(rail,'УПРАВЛЕНИЕ',8,'#94aec1',True).pack(anchor='w',padx=24,pady=8)
        self.nav=[]
        for i,label in enumerate(['Обзор','Синхронизация','Подключения','Обновления']):
            b=tk.Button(rail,text=label,command=lambda j=i:self.show(j),anchor='w',padx=16,pady=11,bd=0,relief='flat',font=('Segoe UI',11,'bold'),activebackground='#23445b',activeforeground=WHITE,cursor='hand2')
            b.pack(fill='x',padx=12,pady=3);self.nav.append(b)
        text(rail,'RouterPair   /   '+VERSION,9,'#a5bac8').pack(side='bottom',pady=24)
        self.msg=text(w,'',10,MUTE,wraplength=730,justify='left',height=3);self.msg.pack(side='bottom',fill='x',padx=30,pady=6)
        self.body=frame(w,BG);self.body.pack(fill='both',expand=True,padx=28,pady=(20,0))
        w.protocol('WM_DELETE_WINDOW',self.close)
        self.show(0 if PROFILE.exists() else 2);w.after(120,self.tick)
        if PROFILE.exists():self.go(check_versions)
    def close(self):
        if self.busy:messagebox.showinfo('RouterPair','Дождись завершения текущей операции.')
        else:self.w.destroy()
    def go(self,fn):
        if self.busy:return
        self.busy=True;self.msg.config(text='Выполняется проверка…',fg=TEAL)
        def run():
            try:self.q.put((True,fn()))
            except Exception as e:self.q.put((False,str(e) if isinstance(e,Stop) else type(e).__name__+' • Проверь подключение, ключи SSH и доступность сервиса.'))
        threading.Thread(target=run,daemon=True).start()
    def tick(self):
        self.w.after(120,self.tick)
        if self.q.empty():return
        ok,v=self.q.get();self.busy=False
        if isinstance(v,list):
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
        self.msg.config(text=v,fg=TEAL if ok else '#ac3724')
    def show(self,i):
        if self.busy:return
        self.page=i
        self.msg.config(text='')
        for n,b in enumerate(self.nav):b.config(bg='#22485a' if n==i else NAV,fg='#63e4c1' if n==i else '#d3e2ef')
        for c in self.body.winfo_children():c.destroy()
        head=row(self.body)
        text(head,['Мои роутеры','Синхронизация','Подключения','Обновления'][i],21,INK,True).pack(side='left')
        if i==0:button(head,'Обновить данные',lambda:self.go(check_versions),True).pack(side='right')
        text(self.body,['Состояние устройств и быстрый доступ к панелям','Основной  →  Ведомый     /     Только по команде','Данные хранятся на этом ПК. Подсказки доступны по кнопке «?»','Версии программы и компонентов роутеров'][i],10,MUTE).pack(anchor='w',pady=(4,20))
        [self.dashboard,self.sync,self.settings,self.updates][i]()
    def columns(self):
        g=frame(self.body,BG);g.pack(fill='x')
        for i in [0,1]:
            g.columnconfigure(i,weight=1,uniform='card')
            card=frame(g,padx=17,pady=15,highlightthickness=1,highlightbackground='#dfe7ef')
            card.grid(row=0,column=i,sticky='nsew',padx=(0,8) if not i else (8,0))
            yield i,card
    def dashboard(self):
        for i,p in self.columns():
            r=cfg[i];v=self.rows[i] if self.rows else ['—']*4
            top=row(p);text(top,['01    ОСНОВНОЙ','02    ВЕДОМЫЙ'][i],9,TEAL,True).pack(side='left')
            live=self.rows and v[1]!='Нет ответа SSH'
            text(top,('●  SSH' if live else '○  Нет связи' if self.rows else '○  Ожидание'),9,TEAL if live else MUTE,True).pack(side='right')
            text(p,r['model'] or 'Не настроен',19,INK,True).pack(anchor='w',pady=(12,0))
            text(p,r['host'] or 'Открой подключения',10,MUTE).pack(anchor='w',pady=(0,14))
            for key,val in zip(['Прошивка','XKeen UI','Mihomo','qBittorrent'],[*v[:3],r['torrent']]):
                frame(p,'#e9eff3',height=1).pack(fill='x')
                a=row(p);text(a,key,10,MUTE).pack(side='left',pady=7);text(a,val,9,INK,True).pack(side='right')
            text(p,v[3],9,MUTE,justify='left',height=2).pack(anchor='w',pady=10)
            a=row(p)
            for title,key in [('Роутер','panel'),('XKeen UI','ui')]:
                button(a,title,lambda x=r[key]:self.open(x),key=='ui').pack(side='left',expand=True,fill='x',padx=2)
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
                tk.Entry(a,textvariable=var,width=12,bg=BG,fg=INK,relief='flat',font=('Segoe UI',10)).pack(side='left',fill='x',expand=True,ipady=5)
        bar=row(self.body);bar.pack_configure(pady=14)
        button(bar,'Netcraze Cloud  ?',lambda:messagebox.showinfo('Прошивка','Для сравнения прошивок открой «Боты и интеграции → MCP» в приложении Netcraze. Создай токен и сохрани только значение токена в переменной пользователя Windows NETCRAZE_ROUTER_MCP_TOKEN. Не публикуй её. Доступна программам твоего пользователя. Облако необязательно.')).pack(side='left')
        button(bar,'Импорт профиля',self.import_profile).pack(side='left',padx=6)
        button(bar,'Сохранить и проверить',self.save_settings,True).pack(side='right')
    def import_profile(self):
        name=filedialog.askopenfilename(title='Собственный файл devices.json',filetypes=[('Профиль RouterPair','*.json')])
        if not name:return
        try:
            data=json.loads(Path(name).read_text('utf-8-sig'))
            check(isinstance(data,list) and len(data)==2,'Нужно два устройства')
            for idx,items in enumerate(self.inputs):
                for k,v in items.items():v.set(data[idx][k])
            self.msg.config(text='Проверь адреса и пути к ключам до сохранения. Используй только свой профиль.')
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
    def sync(self):
        self.action('Сравнение','Проверить YAML и выбранные группы без записи.','Сравнить',lambda:self.go(lambda:mirror(True)))
        self.action('Перенос настроек','Правила и порядок из основного YAML заменят настройки ведомого. IP торрента и файл поставщика останутся местными.','Сохранить на ведомом',lambda:self.confirm(lambda:mirror(False),'Сохранить копии и применить конфигурацию на ведомом? Возможен перерыв связи.'),True)
        self.action('Резервные копии','Архивы содержат данные подписки. Храни их в защищённом месте.','Создать копии',lambda:self.go(backup_pair))
        self.action('Обновление ABVPN','Для совместимого скрипта на основном роутере. Запускается на ведомом в 04:15 и 16:15.','Настроить',lambda:self.confirm(deploy,'Скопировать файлы подписки и скрипт из /opt/etc/abvpn на ведомый, выполнить его от root и добавить расписание?'))
    def updates(self):
        self.action('RouterPair  '+VERSION,'Стабильный выпуск из GitHub. Загрузка после подтверждения с проверкой SHA-256.','Проверить версию',lambda:self.go(update_info),True)
        self.action('XKeen UI и Mihomo','Проверка покажет версии на вкладке «Обзор». Установка через панель каждого устройства.','Проверить',self.refresh)
        for i,r in enumerate(cfg):
            self.action(r['model'] or ['Основной','Ведомый'][i],'Управление прошивкой на сайте роутера.','Прошивка',lambda u=r['panel']:self.open(u.rstrip('/')+'/ci/firmware'))
        button(self.body,'Все выпуски на GitHub ↗',lambda:self.open('https://github.com/'+REPO+'/releases')).pack(anchor='w')
    def refresh(self):
        self.show(0);self.go(check_versions)
if __name__=='__main__':
    root=tk.Tk()
    if '--selftest' in sys.argv:
        root.withdraw()
        PROFILE=ROOT/'no-profile-test'
        app=App(root)
        for page in [0,1,2,3]:app.show(page);root.update_idletasks()
        root.destroy()
    else:
        App(root);root.mainloop()

