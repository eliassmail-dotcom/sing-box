#!/usr/bin/env python3
"""Native Linux ARM64 process measurement. Synthetic LAN only, no router data.
Samples RSS/HWM/PSS, CPU and startup, plus identical HTTP transfer via loopback VLESS.
System memory here is runner memory, not OpenWrt. Fixture server excluded from core PSS.
"""
import csv,http.server,json,os,pathlib,platform,socket,statistics,subprocess,sys,tempfile,threading,time
assert platform.machine() in ("aarch64","arm64"),"native ARM64 required"
BINS=[pathlib.Path(x).resolve() for x in sys.argv[2:]]
assert len(BINS) >= 2, "server binary and at least one measured client required"
SERVER_BIN, MEASURED_BINS = BINS[0], BINS[1:]
OUT=pathlib.Path(sys.argv[1]);OUT.mkdir(exist_ok=True)
UUID="11111111-1111-4111-8111-111111111111"
def port():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
def readproc(p):
    try:
        fields={}
        for fname,keys in [("status",("VmRSS","VmHWM","RssAnon","RssFile","Threads")),("smaps_rollup",("Pss","Private_Clean","Private_Dirty"))]:
            try:
                for line in pathlib.Path(f"/proc/{p.pid}/{fname}").read_text().splitlines():
                    k,_,v=line.partition(":")
                    if k in keys:fields[k]=int(v.split()[0])
            except (FileNotFoundError,PermissionError,ProcessLookupError):pass
        return fields
    except ProcessLookupError:return {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200);self.send_header("Content-Length",str(16*1024*1024));self.end_headers()
        try:
            for _ in range(256):self.wfile.write(b"x"*65536)
        except (BrokenPipeError,ConnectionResetError):pass
    def log_message(self,*a):pass
def stop(p):
    p.terminate()
    try:p.wait(5)
    except subprocess.TimeoutExpired:p.kill();p.wait()
def start(binary,conf,log,env):
    t=time.monotonic()
    p=subprocess.Popen([str(binary),"run","-c",str(conf)],stdout=log,stderr=log,env=env)
    return p,t
def wait(p,sp):
    for _ in range(500):
        if p.poll() is not None:raise AssertionError("process exited")
        try:
            with socket.create_connection(("127.0.0.1",sp),timeout=.1):return
        except OSError:time.sleep(.01)
    raise AssertionError("startup timeout")
def transfer(sp,url):
    t=time.monotonic()
    r=subprocess.run(["curl","--noproxy","","--socks5-hostname",f"127.0.0.1:{sp}","-fsS","--max-time","20","-o","/dev/null","-w","%{size_download}",url],capture_output=True,text=True,check=True)
    assert int(r.stdout)==16*1024*1024
    return 16*1024*1024*8/(time.monotonic()-t)/1e6
def cfg(path,n,sp,vp):
    leaves=[{"type":"vless","tag":"leaf"+str(i),"server":"127.0.0.1","server_port":vp,"uuid":UUID} for i in range(n)]
    # Dormant leaves intentionally not in URLTest: separate isolated fixture tests
    # fixed leaf routing. No background delay measurements bias the memory test.
    c={"log":{"level":"error"},"inbounds":[{"type":"socks","tag":"socks","listen":"127.0.0.1","listen_port":sp}],"outbounds":leaves,"route":{"final":"leaf0"}}
    path.write_text(json.dumps(c))
def trial(binary,profile,extra,rep,mode,serverport,url,tmp,writer):
    env=os.environ.copy()
    for k in ("GOGC","GOMEMLIMIT","GOMAXPROCS"):env.pop(k,None)
    env.update(extra)
    processes={};logs=[];phase=["startup"];end=threading.Event();rows=[]
    def sample():
        while not end.is_set():
            t=time.monotonic()
            for role,p in list(processes.items()):
                r=readproc(p)
                if r:rows.append({"binary":binary.name,"profile":profile,"mode":mode,"repeat":rep,"phase":phase[0],"role":role,"time":round(t,3),**r})
            end.wait(.025)
    th=threading.Thread(target=sample);th.start()
    try:
        a=port();conf=tmp/"work.json";cfg(conf,31,a,serverport)
        log=open(tmp/"work.log","w+");logs.append(log)
        p,t=start(binary,conf,log,env);processes["work"]=p;wait(p,a);startup=time.monotonic()-t
        phase[0]="idle";time.sleep(.5)
        if mode=="dual":
            phase[0]="probe-start";b=port();conf=tmp/"probe.json";cfg(conf,1,b,serverport)
            log=open(tmp/"probe.log","w+");logs.append(log)
            probe,t=start(binary,conf,log,env);processes["probe"]=probe;wait(probe,b);probe_start=time.monotonic()-t
            phase[0]="probe-idle";time.sleep(.3)
        else:b=a;probe_start=0
        phase[0]="transfer"
        speed=transfer(b,url)
        phase[0]="settled";time.sleep(.5)
        # Observe resident/high-water status after transfer before stopping.
        summary={}
        for role,p in processes.items():
            current=readproc(p)
            assert current.get("VmHWM",0)>0,current
            rr=[r for r in rows if r["role"]==role]
            summary[role]={"hwm_kib":current["VmHWM"],"peak_pss_kib":max((r.get("Pss",0) for r in rr),default=0),"idle_pss_kib":max((r.get("Pss",0) for r in rr if r["phase"] in ("idle","probe-idle")),default=0),"settled_rss_kib":current.get("VmRSS",0)}
        # PSS summed only for contemporaneous samples with all expected processes.
        by_time={}
        for row in rows:
            if "Pss" in row:by_time.setdefault(row["time"],{})[row["role"]]=row["Pss"]
        joint=[sum(v.values()) for v in by_time.values() if set(v)==set(processes)]
        result={"peak_joint_pss_kib":max(joint,default=0),"binary":binary.name,"profile":profile,"mode":mode,"repeat":rep,"startup_s":round(startup,3),"probe_start_s":round(probe_start,3),"synthetic_mbps":round(speed,2),"processes":summary}
        print(json.dumps(result),flush=True)
        return result
    finally:
        end.set();th.join()
        for p in processes.values():stop(p)
        for log in logs:log.close()
        writer.writerows(rows)
with tempfile.TemporaryDirectory() as d:
    tmp=pathlib.Path(d)
    serverport=port()
    httpd=http.server.ThreadingHTTPServer(("127.0.0.1",0),H)
    threading.Thread(target=httpd.serve_forever,daemon=True).start()
    url=f"http://127.0.0.1:{httpd.server_address[1]}/"
    serverconf=tmp/"server.json"
    serverconf.write_text(json.dumps({"log":{"level":"error"},"inbounds":[{"type":"vless","tag":"server","listen":"127.0.0.1","listen_port":serverport,"users":[{"uuid":UUID}]}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}))
    results=[]
    with open(tmp/"server.log","w+") as log,open(OUT/"samples.csv","w",newline="") as raw:
        s,_=start(SERVER_BIN,serverconf,log,os.environ.copy())
        try:
            wait(s,serverport)
            writer=csv.DictWriter(raw,fieldnames=["binary","profile","mode","repeat","phase","role","time","VmRSS","VmHWM","RssAnon","RssFile","Threads","Pss","Private_Clean","Private_Dirty"]);writer.writeheader()
            for binary in MEASURED_BINS:
                for profile,env in [("default",{}),("gc50",{"GOGC":"50"}),("limit32",{"GOMEMLIMIT":"32MiB"}),("gc50-limit32-procs2",{"GOGC":"50","GOMEMLIMIT":"32MiB","GOMAXPROCS":"2"})]:
                    for mode in ("single","dual"):
                        for rep in range(1,4):
                            results.append(trial(binary,profile,env,rep,mode,serverport,url,tmp,writer))
        finally:stop(s);httpd.shutdown()
    (OUT/"results.json").write_text(json.dumps(results,indent=2))
    with open(OUT/"summary.csv","w",newline="") as f:
        w=csv.writer(f);w.writerow(["binary","profile","mode","median_start_s","median_mbps","work_hwm_max_kib","probe_hwm_max_kib","work_peak_pss_max_kib","probe_peak_pss_max_kib","joint_peak_pss_max_kib"])
        for binary in MEASURED_BINS:
            for profile in ("default","gc50","limit32","gc50-limit32-procs2"):
                for mode in ("single","dual"):
                    a=[r for r in results if (r["binary"],r["profile"],r["mode"])==(binary.name,profile,mode)]
                    def maximum(role,k):return max(r["processes"].get(role,{}).get(k,0) for r in a)
                    row=[binary.name,profile,mode,round(statistics.median(r["startup_s"] for r in a),3),round(statistics.median(r["synthetic_mbps"] for r in a),2),maximum("work","hwm_kib"),maximum("probe","hwm_kib"),maximum("work","peak_pss_kib"),maximum("probe","peak_pss_kib"),max(r["peak_joint_pss_kib"] for r in a)]
                    w.writerow(row);print("SUMMARY",*row,flush=True)
