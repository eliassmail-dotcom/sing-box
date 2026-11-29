#!/usr/bin/env python3
"""Verify existing pinned ARM64 binary, offline loopback ClientHello record capture.
Not a successful proxy session or a measurement of the real router.
"""
import base64, copy, json, pathlib, socket, subprocess, tempfile, time
binary=str(pathlib.Path("packed/sing-box").resolve())
def reserve():
    s=socket.socket();s.bind(("127.0.0.1",0));return s
def recv_exact(s,n):
    b=b""
    while len(b)<n:
        part=s.recv(n-len(b))
        if not part:raise EOFError("connection closed")
        b+=part
    return b
def run(kind,reality):
    with reserve() as server, reserve() as port:
        server.listen(4);server.settimeout(20)
        sp=port.getsockname()[1];port.close()
        tls={"enabled":True,"server_name":"example.org","alpn":["h2"],"finalmask_fragment":{"packets":"tlshello","length":"40","delay":"0","max_split":"3"}}
        if reality:
            tls.update(utls={"enabled":True,"fingerprint":"chrome"},reality={"enabled":True,"public_key":base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("="),"short_id":"0123456789abcdef"})
        tr={"type":kind}
        if kind=="xhttp":tr.update(mode="packet-up",path="/",x_padding_bytes="100-200")
        else:tr["service_name"]="probe"
        c={"log":{"level":"warn"},"inbounds":[{"type":"socks","tag":"socks","listen":"127.0.0.1","listen_port":sp}],"outbounds":[{"type":"vless","tag":"leaf","server":"127.0.0.1","server_port":server.getsockname()[1],"uuid":"11111111-1111-4111-8111-111111111111","transport":tr,"tls":tls}],"route":{"final":"leaf"},"lx":{"sniff_guard":{"nodes":{"outbound_type":["vless"],"sni_mismatch":True},"override":False,"tls":{"method":"record_fragment"}}}}
        with tempfile.TemporaryDirectory() as d:
            f=pathlib.Path(d)/"test.json";f.write_text(json.dumps(c))
            subprocess.run(["qemu-aarch64",binary,"check","-c",str(f)],check=True,timeout=30)
            with open(pathlib.Path(d)/"log","w+") as log:
                p=subprocess.Popen(["qemu-aarch64",binary,"run","-c",str(f)],stdout=log,stderr=log)
                try:
                    until=time.monotonic()+20
                    while True:
                        try:client=socket.create_connection(("127.0.0.1",sp),timeout=1);break
                        except OSError:
                            if p.poll() is not None or time.monotonic()>until:raise
                            time.sleep(.1)
                    with client:
                        client.settimeout(15);client.sendall(b"\x05\x01\x00")
                        assert recv_exact(client,2)==b"\x05\x00"
                        host=b"example.org";client.sendall(b"\x05\x01\x00\x03"+bytes([len(host)])+host+b"\x01\xbb")
                        with server.accept()[0] as conn:
                            conn.settimeout(15)
                            lengths=[]
                            for _ in range(2):
                                header=recv_exact(conn,5)
                                assert header[0]==22 and header[1]==3,header.hex()
                                n=int.from_bytes(header[3:5],"big");recv_exact(conn,n);lengths.append(n)
                            assert lengths[0]==40 and lengths[1]==40,lengths
                            print(kind,"REALITY" if reality else "TLS","ClientHello record payload lengths",lengths,flush=True)
                finally:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait()
                    log.seek(0);print(log.read()[-3000:])
for kind in ("xhttp","grpc"):
    for reality in (False,True):
        run(kind,reality)
print("4 packed ARM64 TLS FinalMask wire cases passed")
