#!/usr/bin/env python3
"""Offline ARM64 configuration and single-process fixed-leaf routing proof.
No provider data; local VLESS fixtures, no external DNS or Internet.
QEMU memory is deliberately NOT recorded as router RAM.
"""
import base64,copy,http.server,json,pathlib,socket,subprocess,tempfile,threading,time,sys
runner=["qemu-aarch64"] if sys.argv[1]=="qemu" else []
bins=[pathlib.Path(x).resolve() for x in sys.argv[2:]]
uuid="11111111-1111-4111-8111-111111111111"
def leaf(tag,port):
    return {"type":"vless","tag":tag,"server":"127.0.0.1","server_port":port,"uuid":uuid,"routing_mark":255}
def socks(tag,port):
    return {"type":"socks","tag":tag,"listen":"127.0.0.1","listen_port":port}
def config(c,folder,name):
    f=folder/(name+".json"); f.write_text(json.dumps(c));return f
def reserve():
    s=socket.socket();s.bind(("127.0.0.1",0));return s
def port():
    with reserve() as s:return s.getsockname()[1]
def wait(p,listen):
    for _ in range(200):
        if p.poll() is not None:raise AssertionError("core exited: "+str(p.returncode))
        try:
            with socket.create_connection(("127.0.0.1",listen),timeout=.2):return
        except OSError:time.sleep(.05)
    raise AssertionError("startup timeout")
def stop(p):
    p.terminate()
    try:p.wait(5)
    except subprocess.TimeoutExpired:p.kill();p.wait()
class Fixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.end_headers();self.wfile.write(b"x"*65536)
    def log_message(self,*args):pass
def read(s,n):
    b=b""
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x:raise EOFError()
        b+=x
    return b
def get(sp,hp):
    with socket.create_connection(("127.0.0.1",sp),timeout=3) as s:
        s.settimeout(5);s.sendall(b"\x05\x01\x00");assert read(s,2)==b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"+hp.to_bytes(2,"big"))
        h=read(s,4);assert h[:2]==b"\x05\x00",h
        if h[3]==1:read(s,6)
        elif h[3]==4:read(s,18)
        elif h[3]==3:read(s,read(s,1)[0]+2)
        else:raise AssertionError(h)
        s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data=b""
        while True:
            x=s.recv(65536)
            if not x:break
            data+=x
        return data
with tempfile.TemporaryDirectory() as d:
    folder=pathlib.Path(d)
    # Check schema for feature matrix before actual transfer.
    for binary in bins:
        for transport in ("tcp","ws","httpupgrade","grpc","xhttp","xhttp-h3"):
            o=leaf("leaf",12345)
            if transport!="tcp":
                typ="xhttp" if transport=="xhttp-h3" else transport
                o["transport"]={"type":typ}
                if typ=="xhttp":o["transport"].update(mode="packet-up",path="/",x_padding_bytes="100-200")
                elif typ=="grpc":o["transport"]["service_name"]="test"
                else:o["transport"]["path"]="/"
            if transport=="xhttp-h3":
                o["tls"]={"enabled":True,"server_name":"example.org","alpn":["h3"]}
                o["transport"]["finalmask_udp"]=[{"type":"salamander","settings":{"password":"fixture"}}]
                o["transport"]["quic_params"]={"congestion":"bbr"}
            else:
                o["tls"]={"enabled":True,"server_name":"example.org","utls":{"enabled":True,"fingerprint":"chrome"},"reality":{"enabled":True,"public_key":base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),"short_id":"0123456789abcdef","key_share":"hybrid"},"finalmask_fragment":{"packets":"tlshello","length":"40","delay":"0"}}
                if transport=="tcp":o["tcp_concurrent"]=True
            c={"inbounds":[socks("test",18989),{"type":"tproxy","tag":"tp","listen":"127.0.0.1","listen_port":18990},{"type":"redirect","tag":"redirect","listen":"127.0.0.1","listen_port":18991}],"outbounds":[o,{"type":"direct","tag":"direct","routing_mark":255},{"type":"block","tag":"block"},{"type":"urltest","tag":"pool","outbounds":["leaf"],"passive_guard":True}],"route":{"final":"pool"},"lx":{"sniff_guard":{"nodes":{"outbound_type":["vless"],"sni_mismatch":True},"override":False,"tls":{"method":"record_fragment"}}}}
            f=config(c,folder,transport)
            subprocess.run(runner+[str(binary),"check","-c",str(f)],check=True,timeout=60)
        print(binary.name,"six transport configs passed",flush=True)
    # Two VLESS fixture servers, separate logs, one client process with two pinned SOCKS inbounds.
    # Distinct VLESS servers count actual TCP accepts; both serve the same HTTP destination.
    httpd=http.server.ThreadingHTTPServer(("127.0.0.1",0),Fixture)
    th=threading.Thread(target=httpd.serve_forever,daemon=True);th.start()
    hp=httpd.server_address[1]
    for binary in bins:
        a,b,sa,sb=[port() for _ in range(4)]
        logs=[];servers=[]
        try:
            for label,p in (("A",a),("B",b)):
                c={"log":{"level":"info","timestamp":False},"inbounds":[{"type":"vless","tag":label,"listen":"127.0.0.1","listen_port":p,"users":[{"uuid":uuid}]}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}
                f=config(c,folder,label)
                log=open(folder/(label+".log"),"w+");logs.append(log)
                s=subprocess.Popen(runner+[str(binary),"run","-c",str(f)],stdout=log,stderr=log);servers.append(s);wait(s,p)
            oa,ob=leaf("leaf-a",a),leaf("leaf-b",b)
            # No mark in non-root CI fixture. Production preserves mark 255 and exact DNS semantics.
            oa.pop("routing_mark");ob.pop("routing_mark")
            c={"log":{"level":"info"},"inbounds":[socks("probe-a",sa),socks("probe-b",sb)],"outbounds":[oa,ob,{"type":"block","tag":"blocked"}],"route":{"rules":[{"inbound":["probe-a"],"action":"route","outbound":"leaf-a"},{"inbound":["probe-b"],"action":"route","outbound":"leaf-b"}],"final":"blocked"}}
            f=config(c,folder,"pinned")
            with open(folder/"client.log","w+") as log:
                p=subprocess.Popen(runner+[str(binary),"run","-c",str(f)],stdout=log,stderr=log)
                try:
                    wait(p,sa);wait(p,sb)
                    def count(l):
                        l.seek(0);return l.read().count("outbound connection to 127.0.0.1:"+str(hp))
                    before=[count(l) for l in logs]
                    assert get(sa,hp).endswith(b"x"*65536)
                    time.sleep(.2);after=[count(l) for l in logs];assert after[0]>before[0] and after[1]==before[1],(before,after)
                    assert get(sb,hp).endswith(b"x"*65536)
                    time.sleep(.2);end=[count(l) for l in logs];assert end[0]==after[0] and end[1]>after[1],(after,end)
                    stop(servers[0]);servers[0]=None
                    try:result=get(sa,hp)
                    except (OSError,EOFError,AssertionError):result=b""
                    assert not result.endswith(b"x"*65536),"failed leaf silently fell back"
                    assert get(sb,hp).endswith(b"x"*65536)
                    print(binary.name,"single-process fixed-leaf transfer and no fallback passed",flush=True)
                finally:stop(p)
        finally:
            for s in servers:
                if s is not None:stop(s)
            for l in logs:l.close()
    httpd.shutdown()
