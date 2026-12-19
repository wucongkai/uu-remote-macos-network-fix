#!/usr/bin/env python3
"""UU-only loopback CONNECT proxy; TLS stays encrypted and verified by UU."""
import argparse, ipaddress, logging, select, socket, socketserver, struct, threading, time
from logging.handlers import RotatingFileHandler

ALLOWED_SUFFIXES=('163.com','netease.com','gameviewer.com','126.net','127.net')
DNS_SERVERS=('223.5.5.5','210.32.32.1','210.32.32.10','119.29.29.29')
CACHE={}
BAD_IPS={}
FAILED_IP_HOST={}
IP_HOSTS={}
BAD_IP_TTL=300
IP_HOST_TTL=300
LOCK=threading.Lock()

def recv_exact(sock,n):
 data=b''
 while len(data)<n:
  part=sock.recv(n-len(data))
  if not part:raise ConnectionError('connection closed')
  data+=part
 return data

def skip_name(data,pos):
 while True:
  size=data[pos]
  if size&0xc0==0xc0:return pos+2
  pos+=1
  if not size:return pos
  pos+=size

RFC1918_NETS=(
 ipaddress.IPv4Network('10.0.0.0/8'),
 ipaddress.IPv4Network('172.16.0.0/12'),
 ipaddress.IPv4Network('192.168.0.0/16'),
)
CGNAT_NET=ipaddress.IPv4Network('100.64.0.0/10')
ENABLE_P2P=False
UDP_SEND_TARGET=None

def is_p2p_allowed_ip(addr):
 if addr.version!=4 or addr.is_multicast:return False
 if addr.is_global:return True
 return any(addr in net for net in RFC1918_NETS) or (addr in CGNAT_NET)

def filter_global_ipv4(candidates):
 out=[]
 for raw in candidates:
  try:addr=ipaddress.IPv4Address(raw)
  except ValueError:continue
  if addr.is_global:
   ip=str(addr)
   if ip not in out:out.append(ip)
 return out

def query_tcp_dns_server(server,host,timeout=3):
 qid=__import__('secrets').randbits(16)
 question=b''.join(bytes([len(label)])+label.encode('ascii') for label in host.split('.'))+b'\0'+struct.pack('!HH',1,1)
 packet=struct.pack('!HHHHHH',qid,0x100,1,0,0,0)+question
 with socket.create_connection((server,53),timeout=timeout) as s:
  s.settimeout(timeout)
  s.sendall(struct.pack('!H',len(packet))+packet)
  reply=recv_exact(s,int.from_bytes(recv_exact(s,2),'big'))
 ident,flags,qd,an,ns,ar=struct.unpack('!HHHHHH',reply[:12])
 if ident!=qid or flags&15:raise OSError('DNS response error')
 pos=12
 for _ in range(qd):pos=skip_name(reply,pos)+4
 ips=[];ttl=300
 for _ in range(an):
  pos=skip_name(reply,pos)
  rtype,rclass,rttl,length=struct.unpack('!HHIH',reply[pos:pos+10]);pos+=10
  value=reply[pos:pos+length];pos+=length
  if rtype==1 and rclass==1 and length==4:
   ip=socket.inet_ntoa(value)
   if ipaddress.IPv4Address(ip).is_global:
    if ip not in ips:ips.append(ip)
    ttl=min(ttl,rttl)
 if not ips:raise OSError('DNS no public IPv4 address')
 return ips,ttl

def mark_bad_ip(ip,host=''):
 exp=time.monotonic()+BAD_IP_TTL
 with LOCK:
  BAD_IPS[ip]=exp
  if host and allowed(host):FAILED_IP_HOST[ip]=(host,exp)

def clear_bad_ip(ip):
 with LOCK:
  BAD_IPS.pop(ip,None)
  FAILED_IP_HOST.pop(ip,None)

def learn_ip_hosts(host,ips):
 if not allowed(host):return
 exp=time.monotonic()+IP_HOST_TTL
 with LOCK:
  for ip in ips:IP_HOSTS[ip]=(host,exp)

def lookup_ip_host(ip):
 return _lookup_ip_mapping(IP_HOSTS,ip)

def _lookup_ip_mapping(store,ip):
 now=time.monotonic()
 with LOCK:
  saved=store.get(ip)
  if not saved:return None
  if saved[1]<=now:
   store.pop(ip,None)
   return None
  return saved[0]

def lookup_failed_ip_host(ip):
 return _lookup_ip_mapping(FAILED_IP_HOST,ip)

def partition_good_bad(ips):
 now=time.monotonic();good=[];bad=[]
 with LOCK:
  for ip in ips:
   exp=BAD_IPS.get(ip)
   if exp is not None:
    if exp>now:bad.append(ip);continue
    BAD_IPS.pop(ip,None)
   good.append(ip)
 return good,bad

def resolve_system(host,timeout=2.0):
 collected=[];last_err=None
 for server in DNS_SERVERS[1:]:
  try:
   ips,_=query_tcp_dns_server(server,host,timeout=min(1.5,timeout))
   collected.extend(ips)
   good,_=partition_good_bad(filter_global_ipv4(collected))
   if good:
    learn_ip_hosts(host,good)
    return good
  except (OSError,ValueError,IndexError,struct.error) as e:last_err=e
 result=[];err=[]
 def worker():
  try:
   infos=socket.getaddrinfo(host,None,socket.AF_INET,socket.SOCK_STREAM)
   result.extend(info[4][0] for info in infos)
  except OSError as e:err.append(e)
 t=threading.Thread(target=worker,daemon=True);t.start();t.join(timeout)
 if not t.is_alive() and not err:collected.extend(result)
 elif t.is_alive():last_err=TimeoutError('system DNS timed out')
 elif err:last_err=err[0]
 ips=filter_global_ipv4(collected)
 if not ips:raise last_err or OSError('fallback DNS no public IPv4 address')
 learn_ip_hosts(host,ips)
 return ips

def resolve(host):
 now=time.monotonic()
 with LOCK:
  saved=CACHE.get(host)
 if saved and saved[1]>now and saved[0]:
  learn_ip_hosts(host,saved[0])
  return list(saved[0])
 last=None
 for server in DNS_SERVERS:
  try:
   ips,ttl=query_tcp_dns_server(server,host,timeout=3)
   learn_ip_hosts(host,ips)
   with LOCK:CACHE[host]=(list(ips),now+max(10,min(300,ttl)))
   return ips
  except (OSError,ValueError,IndexError,struct.error) as e:last=e
 raise OSError('TCP DNS resolution failed') from last

def dial_upstream(host,port,enable_p2p=False):
 try:
  addr=ipaddress.ip_address(host)
 except ValueError:
  addr=None
 if addr is not None:
  ok=is_p2p_allowed_ip(addr) if enable_p2p else (addr.version==4 and addr.is_global)
  if not ok:raise OSError('IPv6 or disallowed upstream IP')
  ip=str(addr)
  if port==443:
   mapped_host=lookup_failed_ip_host(ip)
   if mapped_host:
    logging.info('literal IP hit failed node, redirecting via host=%s ip=%s',mapped_host,ip)
    return dial_upstream(mapped_host,port,enable_p2p=False)
  try:
   return socket.create_connection((ip,port),timeout=3),ip
  except OSError:
   # The client resolved the domain itself (e.g. campus DNS) and handed us a
   # literal IP. If that node is unreachable, retry through the whitelisted
   # domain learned from earlier TCP DNS answers so multi-IP failover applies.
   # Only 443 is redirected: other ports keep their original reachability rules.
   if port!=443:
    raise
   learned=lookup_ip_host(ip)
   if not learned or not allowed(learned):
    logging.info('literal IP unreachable without known host mapping ip=%s',ip)
    raise
   logging.info('literal IP unreachable, retrying via learned host=%s ip=%s',learned,ip)
   mark_bad_ip(ip,learned)
   return dial_upstream(learned,port,enable_p2p=False)
 deadline=time.monotonic()+12.0
 primary_deadline=time.monotonic()+6.0
 tried=set();deferred_bad=[];last_err=None;dns_err=None
 try:ips=filter_global_ipv4(resolve(host))
 except OSError as e:ips=[];dns_err=e
 good,bad=partition_good_bad(ips)
 deferred_bad.extend(bad)
 for ip in good:
  if ip in tried:continue
  rem=min(3.0,primary_deadline-time.monotonic(),deadline-time.monotonic())
  if rem<=0:break
  tried.add(ip)
  try:
   conn=socket.create_connection((ip,port),timeout=rem)
   clear_bad_ip(ip)
   with LOCK:
    saved=CACHE.get(host)
    if saved and ip in saved[0] and saved[0][0]!=ip:
     CACHE[host]=([ip]+[x for x in saved[0] if x!=ip],saved[1])
   return conn,ip
  except OSError as e:mark_bad_ip(ip,host);last_err=e
 with LOCK:CACHE.pop(host,None)
 rem=deadline-time.monotonic()
 if rem>0:
  logging.info('primary candidates failed, falling back to secondary DNS host=%s',host)
  try:fb_ips=filter_global_ipv4(resolve_system(host,timeout=min(2.0,rem)))
  except OSError as e:
   logging.warning('fallback DNS failed host=%s error=%s',host,type(e).__name__)
   fb_ips=[]
   if dns_err is not None:dns_err=OSError(f'{dns_err}; fallback: {e}')
   else:dns_err=e
  fb_good,fb_bad=partition_good_bad(fb_ips)
  deferred_bad.extend(fb_bad)
  for ip in fb_good:
   if ip in tried:continue
   rem=min(3.0,deadline-time.monotonic())
   if rem<=0:break
   tried.add(ip)
   try:
    conn=socket.create_connection((ip,port),timeout=rem)
    clear_bad_ip(ip)
    with LOCK:CACHE[host]=([ip]+[x for x in fb_good if x!=ip],time.monotonic()+300)
    return conn,ip
   except OSError as e:mark_bad_ip(ip,host);last_err=e
 for ip in deferred_bad:
  if ip in tried:continue
  rem=min(3.0,deadline-time.monotonic())
  if rem<=0:break
  tried.add(ip)
  try:
   conn=socket.create_connection((ip,port),timeout=rem)
   clear_bad_ip(ip)
   with LOCK:CACHE[host]=([ip],time.monotonic()+300)
   return conn,ip
  except OSError as e:mark_bad_ip(ip,host);last_err=e
 raise last_err or dns_err or OSError('upstream connection failed')

def allowed(host):
 return any(host==suffix or host.endswith('.'+suffix) for suffix in ALLOWED_SUFFIXES)

def parse_socks5_udp_packet(pkt):
 if len(pkt)<10 or pkt[0]!=0 or pkt[1]!=0 or pkt[2]!=0:return None
 atyp=pkt[3]
 if atyp==1:
  host=socket.inet_ntoa(pkt[4:8])
  port=int.from_bytes(pkt[8:10],'big')
  return host,port,pkt[10:]
 if atyp==3:
  dlen=pkt[4]
  if dlen==0 or len(pkt)<5+dlen+2:return None
  try:host=pkt[5:5+dlen].decode('ascii').lower().rstrip('.')
  except UnicodeError:return None
  port=int.from_bytes(pkt[5+dlen:7+dlen],'big')
  return host,port,pkt[7+dlen:]
 return None

def build_socks5_udp_packet(ip_str,port,payload):
 return b'\x00\x00\x00\x01'+socket.inet_aton(ip_str)+port.to_bytes(2,'big')+payload

def resolve_udp_dest(host):
 try:
  addr=ipaddress.ip_address(host)
  return str(addr) if is_p2p_allowed_ip(addr) else None
 except ValueError:
  if not allowed(host):return None
  try:ips=filter_global_ipv4(resolve(host))
  except OSError:
   try:ips=filter_global_ipv4(resolve_system(host,timeout=2.0))
   except OSError:return None
  return ips[0] if ips else None

def forward_initial(client,upstream,host):
 # Only the framing of the plaintext ClientHello record changes. The TLS
 # transcript, certificates, encrypted payload and application bytes are intact.
 client.settimeout(8)
 first=recv_exact(client,1)
 logging.info('tunnel start host=%s record_type=%d',host,first[0])
 if first!=b'\x16':
  upstream.sendall(first);return
 rest=recv_exact(client,4);header=first+rest
 size=int.from_bytes(header[3:5],'big')
 logging.info('TLS ClientHello host=%s version=%s length=%d',host,header[1:3].hex(),size)
 if size>18432:raise ValueError('oversized TLS record')
 payload=recv_exact(client,size)
 needle=host.encode('ascii')
 at=payload.lower().find(needle.lower())
 cut=1
 if not 0<cut<size:upstream.sendall(header+payload);return
 upstream.sendall(header[:3]+cut.to_bytes(2,'big')+payload[:cut])
 time.sleep(.02)
 upstream.sendall(header[:3]+(size-cut).to_bytes(2,'big')+payload[cut:])

def relay(a,b):
 a.settimeout(None);b.settimeout(None)
 totals=[0,0];initial=[True,True]
 while True:
  ready,_,_=select.select([a,b],[],[],300)
  if not ready:return
  for source in ready:
   target=b if source is a else a
   data=source.recv(65536)
   if not data:
    logging.info('tunnel closed direction=%s client_bytes=%d server_bytes=%d', 'client' if source is a else 'server',*totals);return
   index=0 if source is a else 1
   totals[index]+=len(data)
   if initial[index]:
    initial[index]=False
    logging.info('tunnel first direction=%s record_type=%d bytes=%d','client' if index==0 else 'server',data[0],len(data))
   target.sendall(data)

class Handler(socketserver.StreamRequestHandler):
 def handle(self):
  upstream=None;host='unknown';connected=False
  try:
   self.connection.settimeout(15)
   initial=self.connection.recv(1,socket.MSG_PEEK)
   if initial==b'\x05':
    self.handle_socks5();return
   logging.info('client protocol=HTTP')
   request=self.rfile.readline(8193)
   if len(request)>8192:return
   parts=request.decode('ascii').strip().split()
   if len(parts)!=3:return
   method,target,version=parts
   if method!='CONNECT':
    self.wfile.write(b'HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');return
   host,port_text=target.rsplit(':',1);host=host.lower().rstrip('.');port=int(port_text)
   if not allowed(host) or port!=443:
    logging.warning('denied host=%s port=%d',host,port)
    self.wfile.write(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');return
   total=0
   while True:
    line=self.rfile.readline(8193);total+=len(line)
    if total>32768:raise ValueError('oversized headers')
    if line in (b'\r\n',b'\n'):break
    if not line:raise ConnectionError('incomplete request')
   upstream,ip=dial_upstream(host,port)
   self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n');self.wfile.flush();connected=True
   # rbufsize=0 ensures no ClientHello bytes are hidden in a buffered reader.
   forward_initial(self.connection,upstream,host)
   logging.info('connected host=%s ip=%s',host,ip)
   relay(self.connection,upstream)
  except (OSError,ValueError,UnicodeError) as e:
   logging.warning('failed host=%s error=%s',host,type(e).__name__)
   if not connected:
    try:self.wfile.write(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    except OSError:pass
  finally:
   if upstream:upstream.close()
 def handle_socks5(self):
  upstream=None;host='unknown'
  try:
   version,count=recv_exact(self.connection,2)
   methods=recv_exact(self.connection,count)
   if 0 not in methods:
    self.connection.sendall(b'\x05\xff');return
   self.connection.sendall(b'\x05\x00')
   version,command,reserved,kind=recv_exact(self.connection,4)
   if kind==3:host=recv_exact(self.connection,recv_exact(self.connection,1)[0]).decode('ascii').lower().rstrip('.')
   elif kind==1:host=socket.inet_ntoa(recv_exact(self.connection,4))
   elif kind==4:host=socket.inet_ntop(socket.AF_INET6,recv_exact(self.connection,16))
   else:raise ValueError('invalid SOCKS address type')
   port=int.from_bytes(recv_exact(self.connection,2),'big')
   logging.info('client protocol=SOCKS5 host=%s port=%d',host,port)
   p2p=getattr(self.server,'enable_p2p',ENABLE_P2P)
   if version!=5:
    self.connection.sendall(b'\x05\x02\x00\x01'+b'\0'*6);return
   if command==3:
    if not p2p:
     logging.warning('denied SOCKS5 UDP ASSOCIATE (P2P mode disabled)')
     self.connection.sendall(b'\x05\x02\x00\x01'+b'\0'*6);return
    self.handle_socks5_udp_associate();return
   try:
    ip_obj=ipaddress.ip_address(host)
    permitted=(is_p2p_allowed_ip(ip_obj) and 1<=port<=65535) if p2p else (ip_obj.version==4 and ip_obj.is_global and port==443)
   except ValueError:
    permitted=allowed(host) and port==443
   if command!=1 or not permitted:
    self.connection.sendall(b'\x05\x02\x00\x01'+b'\0'*6);return
   upstream,ip=dial_upstream(host,port,enable_p2p=p2p)
   self.connection.sendall(b'\x05\x00\x00\x01'+b'\0'*6)
   if port==443:
    forward_initial(self.connection,upstream,host)
   logging.info('connected SOCKS5 host=%s ip=%s port=%d',host,ip,port)
   relay(self.connection,upstream)
  except (OSError,ValueError,UnicodeError) as e:
   logging.warning('failed SOCKS5 host=%s error=%s',host,type(e).__name__)
  finally:
   if upstream:upstream.close()
 def handle_socks5_udp_associate(self):
  local_udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
  remote_udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
  try:
   local_udp.bind(('127.0.0.1',0))
   remote_udp.bind(('0.0.0.0',0))
   bind_port=local_udp.getsockname()[1]
   self.connection.sendall(b'\x05\x00\x00\x01'+socket.inet_aton('127.0.0.1')+bind_port.to_bytes(2,'big'))
   self.connection.settimeout(None)
   logging.info('SOCKS5 UDP ASSOCIATE ready local=127.0.0.1:%d',bind_port)
   pinned=None
   while True:
    ready,_,_=select.select([self.connection,local_udp,remote_udp],[],[],300)
    if not ready:return
    if self.connection in ready:
     if not self.connection.recv(1024):return
    if local_udp in ready:
     try:data,src=local_udp.recvfrom(65535)
     except OSError:continue
     if src[0]!='127.0.0.1':continue
     if pinned is None:pinned=src
     elif src!=pinned:continue
     parsed=parse_socks5_udp_packet(data)
     if not parsed:continue
     dst_host,dst_port,payload=parsed
     if dst_port<=0:continue
     dst_ip=resolve_udp_dest(dst_host)
     if not dst_ip:continue
     target=(dst_ip,dst_port)
     if UDP_SEND_TARGET is not None:target=UDP_SEND_TARGET(target)
     try:remote_udp.sendto(payload,target)
     except OSError:continue
    if remote_udp in ready:
     try:data,src=remote_udp.recvfrom(65535)
     except OSError:continue
     if pinned is None or len(data)+10>65507:continue
     try:local_udp.sendto(build_socks5_udp_packet(src[0],src[1],data),pinned)
     except OSError:continue
  finally:
   local_udp.close();remote_udp.close()
 rbufsize=0

class Server(socketserver.ThreadingTCPServer):
 allow_reuse_address=True
 daemon_threads=True
 request_queue_size=64
 enable_p2p=False

if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('--port',type=int,default=17891);parser.add_argument('--log');parser.add_argument('--enable-p2p',action='store_true',help='Enable opt-in SOCKS5 UDP ASSOCIATE and P2P TCP forwarding (disabled by default)')
 args=parser.parse_args()
 handlers=[RotatingFileHandler(args.log,maxBytes=524288,backupCount=2,encoding='utf-8')] if args.log else [logging.StreamHandler()]
 logging.basicConfig(handlers=handlers,level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
 with Server(('127.0.0.1',args.port),Handler) as server:
  server.enable_p2p=args.enable_p2p
  logging.info('UU connection adapter listening on 127.0.0.1:%d (p2p=%s)',args.port,args.enable_p2p)
  server.serve_forever()
