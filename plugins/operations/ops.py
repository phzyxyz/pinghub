"""Optional one-shot operations exporter. All input comes from the operator."""
import argparse
import base64
import concurrent.futures
import contextlib
import email.message
import hashlib
import http.client as client
import json
import math
import os
from pathlib import Path
import re
import shutil
import smtplib
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = Path(__file__).resolve().parent
CATALOG = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))
LIMIT = 1024 * 1024
TIMEOUT = 7


def require(condition, reason="Invalid input"):
    if not condition:
        raise ValueError(reason)


def private(path, directory=False):
    path = Path(path)
    require(path.is_absolute() and not path.is_symlink(), "Use private absolute paths")
    meta = path.lstat()
    require(stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode))
    if os.name == "nt":
        require(not meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    else:
        require(meta.st_uid in (0, os.geteuid()) and not meta.st_mode & 0o077,
                "Restrict private files to 0600 and directories to 0700")
    return path


def load(path):
    with private(path).open("rb") as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536)
    return json.loads(raw)


def secret(path):
    with private(path).open("rb") as stream:
        value = stream.read(8193).decode().strip()
    require(0 < len(value) <= 8192 and value.isprintable())
    return value


def atomic(path, value):
    data = json.dumps(value, allow_nan=False, separators=(",", ":")).encode()
    require(len(data) <= 65536)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


@contextlib.contextmanager
def exclusive(folder):
    path = folder / "run.lock"
    if path.exists() or path.is_symlink():
        private(path)
    with open(path, "a+b", opener=lambda name, flags: os.open(
            name, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)) as f:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def command(args, extra=None):
    # No shell, ambient database credentials, or inherited plugin secrets.
    keys = {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "TEMP", "TMP",
            "APPDATA", "LOCALAPPDATA", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "LANG"}
    env = {k: v for k, v in os.environ.items() if k.upper() in keys}
    env.update(extra or {})
    exe = shutil.which(args[0])
    require(exe and not exe.lower().endswith((".bat", ".cmd")), "Client missing")
    with subprocess.Popen([exe, *args[1:]], env=env, shell=False, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        timer = threading.Timer(TIMEOUT, child.kill)
        timer.start()
        try:
            result = child.stdout.read(65537)
            require(len(result) <= 65536 and child.wait(timeout=TIMEOUT) == 0, "Client failed")
            return result.decode().strip()
        finally:
            timer.cancel()
            if child.poll() is None:
                child.kill()


def http(url, headers=None, payload=None, limit=LIMIT):
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname and parsed.username is None
            and not parsed.fragment and "\\" not in url and url.isascii()
            and all(32 < ord(c) < 127 for c in url), "Expected a direct HTTPS URL")
    conn = client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=TIMEOUT,
                                       context=ssl.create_default_context())
    try:
        fields = {"User-Agent": "Pinghub-Operations", **(headers or {})}
        if payload is not None:
            fields["Content-Type"] = "application/json"
            payload = json.dumps(payload).encode()
        path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        conn.request("GET" if payload is None else "POST", path, payload, fields)
        res = conn.getresponse()
        require(200 <= res.status < 300, "Remote rejected request")
        data = res.read(limit + 1)
        require(len(data) <= limit)
        return data.decode()
    finally:
        conn.close()


def storage(c):
    path = Path(c["path"])
    require(path.is_absolute())
    disk = shutil.disk_usage(path)
    result = dict(usedPercent=100 * disk.used / disk.total, availableBytes=disk.free,
                  totalBytes=disk.total, _used=disk.used)
    if hasattr(os, "statvfs"):
        fs = os.statvfs(path)
        if fs.f_files:
            result["inodePercent"] = 100 * (1 - fs.f_ffree / fs.f_files)
    if sys.platform.startswith("linux"):
        dev = path.stat().st_dev
        device = Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}/stat")
        with contextlib.suppress(OSError, ValueError, IndexError):
            result["_busy"] = int(device.read_text().split()[9])
        with contextlib.suppress(OSError, ValueError, IndexError):
            result["ioPressure"] = float(Path("/proc/pressure/io").read_text().split()[1].split("=")[1])
    return result


def memory(raw):
    m = re.fullmatch(r"([0-9.]+)\s*([kmgtp]?)(i?)b?", raw.strip(), re.I)
    if not m:
        return None
    return round(float(m[1]) * (1024 if m[3] else 1000) ** " kmgtp".index(m[2].lower() or " "))


def containers(c):
    name, engine = c["container"], c["engine"]
    require(engine in ("docker", "podman") and re.fullmatch(r"[a-zA-Z0-9][\w.-]{0,127}", name))
    # Never capture inspect's full document, environment or health check output.
    fmt = ("{{.Id}}|{{.State.Running}}|{{.RestartCount}}|{{.State.OOMKilled}}|"
           "{{.HostConfig.Memory}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}")
    if engine == "podman":
        fmt = fmt.replace(".Id", ".ID")
    else:
        # Docker omits Health entirely when the container has no healthcheck.
        fmt = fmt.replace("{{if .State.Health}}{{.State.Health.Status}}{{end}}",
                          '{{with index .State "Health"}}{{.Status}}{{end}}')
    ident, running, count, oom, cap, health = command(
        [engine, "container", "inspect", "--format", fmt, name]).split("|")
    require(re.fullmatch("[a-f0-9]{12,64}", ident) and running in ("true", "false"))
    result = dict(running=int(running == "true"), restarts=int(count), _identity=ident,
                  limitBytes=int(cap) or None, oomKilled=int(oom == "true") if oom in ("true","false") else None,
                  unhealthy=int(health == "unhealthy") if health in ("healthy","unhealthy") else None)
    if result["running"]:
        with contextlib.suppress(ValueError, OSError, subprocess.SubprocessError):
            cpu, mem = command([engine, "stats", "--no-stream", "--format",
                                "{{.CPUPerc}}|{{.MemUsage}}", ident]).split("|")
            size = memory(mem.split("/")[0])
            result["memoryBytes"] = size
            if int(cap) > 0 and size is not None:
                result["memoryPercent"] = 100 * size / int(cap)
            result["cpuPercent"] = float(cpu.strip().rstrip("%"))
    return result


def postgres(c):
    # The service file owns the connection and TLS policy. No query text leaves the database.
    sql = """SELECT numbackends, (SELECT count(*) FROM pg_stat_activity
      WHERE datname=current_database() AND state='active' AND pid<>pg_backend_pid()
      AND now()-query_start>interval '1 second'), xact_commit+xact_rollback, deadlocks,
      (SELECT count(*) FROM pg_stat_replication WHERE state='streaming'),
      (SELECT extract(epoch from max(replay_lag)) FROM pg_stat_replication)
      FROM pg_stat_database WHERE datname=current_database()"""
    require(re.fullmatch(r"[\w.-]{1,64}", c["service"]))
    env = {"PGSERVICEFILE": str(private(c["serviceFile"])), "PGSERVICE": c["service"],
           "PGCONNECT_TIMEOUT":"4", "PGOPTIONS":"-c statement_timeout=3000 -c default_transaction_read_only=on"}
    row = command(["psql", "-XAtqw", "-v", "ON_ERROR_STOP=1", "-c", sql], env).split("|")
    require(len(row) == 6)
    return dict(zip(("connections","longQueries","transactions","deadlocks","replicas","replayLag"),
                    (float(n) if n else None for n in row)))


def mysql(c):
    prefix = ["mysql", "--defaults-file=" + str(private(c["defaultsFile"])),
              "--batch", "--skip-column-names", "--connect-timeout=4", "--execute"]
    fields = dict(Threads_connected="connections", Threads_running="running", Questions="questions",
                  Slow_queries="slowQueries")
    status = command(prefix + ["SHOW GLOBAL STATUS WHERE Variable_name IN ('" + "','".join(fields) + "')"])
    result = {fields[name]: int(n) for name, n in (row.split("\t") for row in status.splitlines())}
    require(len(result) == len(fields))
    if c.get("replication"):
        row = command(prefix + ["""SELECT COUNT(*), COALESCE(SUM(c.SERVICE_STATE <> 'ON'
             OR COALESCE(a.SERVICE_STATE,'OFF') <> 'ON'),0)
             FROM performance_schema.replication_connection_status c LEFT JOIN
             performance_schema.replication_applier_status a USING (CHANNEL_NAME)"""])
        result["replicas"], result["failedChannels"] = map(int, row.split())
    return result


def redis(c):
    client = c.get("client","redis-cli")
    require(client in ("redis-cli","valkey-cli"))
    args = [client, "--raw", "-h", c["host"], "-p", str(c.get("port",6379))]
    if c.get("user"):
        args += ["--user", c["user"]]
    if c.get("tls", True):
        args += ["--tls", "--sni", c["host"]]
        if c.get("caFile"):
            args += ["--cacert", c["caFile"]]
    else:
        require(c["host"] in ("127.0.0.1","::1"))
    auth = secret(c["passwordFile"]) if c.get("passwordFile") else None
    env = {"VALKEYCLI_AUTH" if client == "valkey-cli" else "REDISCLI_AUTH":auth} if auth else {}
    text = command(args + ["INFO"], env)
    info = dict(row.split(":",1) for row in text.splitlines() if ":" in row and not row.startswith("#"))
    result = {k:int(info[f]) for k,f in (("connections","connected_clients"), ("ops","instantaneous_ops_per_sec"),
              ("memoryBytes","used_memory"), ("limitBytes","maxmemory"), ("evicted","evicted_keys"),
              ("replicas","connected_slaves")) if f in info}
    require("connections" in result)
    result["limitBytes"] = result.get("limitBytes") or None
    if "master_link_status" in info:
        result["linkDown"] = int(info["master_link_status"] != "up")
    if c.get("slowlog"):
        result["slowLog"] = int(command(args + ["SLOWLOG", "LEN"], env))
    return result


def cloudflare(c):
    zone, host = c["zone"], c["hostname"]
    require(re.fullmatch("[0-9a-f]{32}", zone) and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host))
    headers = {"Authorization":"Bearer " + secret(c["tokenFile"])}
    base = "https://api.cloudflare.com/client/v4"
    end = int(time.time()) // 60 * 60
    timestamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    window = 'datetime_geq:"%s",datetime_lt:"%s"' % (timestamp(end-300), timestamp(end))
    def query(body):
        body = 'query {viewer {zones(filter:{zoneTag:"%s"}) {%s}}}' % (zone, body)
        data = json.loads(http(base + "/graphql", headers, {"query":body}))
        require(not data.get("errors"))
        return data["data"]["viewer"]["zones"][0]

    filters = window + ',requestSource:"eyeball",clientRequestHTTPHost:"' + host.lower() + '"'
    groups = {"total":"", "edge":",edgeResponseStatus_geq:500,edgeResponseStatus_lt:600",
              "origin":",originResponseStatus_geq:500,originResponseStatus_lt:600",
              "hits":',cacheStatus:"hit"'}
    rows = query(" ".join(
        alias + ":httpRequestsAdaptiveGroups(limit:1,filter:{" + filters + condition +
        "}){count sum{edgeResponseBytes}}" for alias, condition in groups.items()))
    def count(key):
        return rows[key][0]["count"] if rows[key] else 0
    n = count("total")
    result = dict(requests=n, bytes=rows["total"][0]["sum"]["edgeResponseBytes"] if n else 0,
                  edgeErrors=count("edge"), originErrors=count("origin"),
                  hitPercent=100*count("hits")/n if n else None)
    if c.get("firewall"):
        events = query('firewallEventsAdaptiveGroups(limit:1,filter:{' + window +
                       ',action:"block"}){count}')["firewallEventsAdaptiveGroups"]
        result["blocks"] = events[0]["count"] if events else 0
    if c.get("dns"):
        data = json.loads(http(base + "/zones/" + zone + "/dns_records?per_page=100&name=" + host, headers))
        require(data["success"] and data.get("result_info", {}).get("total_pages",1) <= 1)
        records = [r for r in data["result"] if r["type"] in ("A","AAAA","CNAME") and r["name"].lower()==host.lower()]
        result.update(dnsRecords=len(records), proxied=sum(r["proxied"] is True for r in records))
    return result


def kuma(c):
    key = base64.b64encode((":" + secret(c["apiKeyFile"])).encode()).decode()
    raw = http(c["metricsUrl"], {"Authorization":"Basic " + key})
    states = {}
    response, expiry, ratios = {}, {}, {}
    wanted = {str(n) for n in c.get("monitorIds", [])}
    for line in raw.splitlines():
        if not line.startswith("monitor_"):
            continue
        metric, sep, rest = line.partition("{")
        labels, _, reading = rest.rpartition("}")
        if not sep or not reading.strip():
            continue
        tags = dict(re.findall(r'(?:^|,)\s*(\w+)="((?:[^"\\]|\\.)*)"', labels))
        ident = tags.get("monitor_id", tags.get("monitor_name"))
        if not ident or (wanted and ident not in wanted):
            continue
        n = float(reading.split()[0])
        if not math.isfinite(n):
            continue
        if metric == "monitor_status":
            require(ident not in states and n in (0,1,2,3))
            states[ident] = n
        elif metric == "monitor_response_time":
            response[ident] = n
        elif metric == "monitor_cert_days_remaining":
            expiry[ident] = n
        elif metric == "monitor_uptime_ratio" and tags.get("window") in ("1d","24h"):
            ratios[ident] = n * 100
    require(states and (not wanted or wanted == states.keys()))
    result = {key:list(states.values()).count(index) for index,key in enumerate(("down","up","pending","maintenance"))}
    result.update(maxResponseMs=max((v for k,v in response.items() if states.get(k)==1),default=None),
                  minCertDays=min((v for k,v in expiry.items() if k in states),default=None),
                  minUptime24h=min((v for k,v in ratios.items() if k in states),default=None))
    return result


SOURCES = {fn.__name__:fn for fn in (storage,containers,postgres,mysql,redis,cloudflare,kuma)}
FIELDS = {
    "storage":"path", "containers":"engine container", "postgres":"service serviceFile",
    "mysql":"defaultsFile", "redis":"host", "cloudflare":"zone hostname tokenFile", "kuma":"metricsUrl apiKeyFile",
}
OPTIONAL = {"mysql":"replication", "redis":"port tls user client passwordFile caFile slowlog",
            "cloudflare":"dns firewall", "kuma":"monitorIds"}
CHANNELS = {"telegram":"tokenFile chatId", "slack":"urlFile", "discord":"urlFile",
            "ntfy":"urlFile", "webhook":"urlFile", "email":"host sender recipient"}
EXTRA = {"ntfy":"tokenFile", "webhook":"tokenFile", "email":"port user passwordFile"}


def numeric(x):
    return type(x) in (int,float) and math.isfinite(x)


def validate(cfg):
    require(isinstance(cfg,dict) and set(cfg) <= {"feeds","state","sources","channels","rules"})
    for name in ("sources","channels"):
        require(isinstance(cfg.get(name,{}),dict))
    require(isinstance(cfg.get("rules",[]),list))
    active = set()
    for key,c in cfg["sources"].items():
        require(key in SOURCES and type(c.get("enabled")) is bool)
        require(set(c) <= {"enabled", *FIELDS[key].split(), *OPTIONAL.get(key,"").split()})
        if not c["enabled"]:
            continue
        active.add(key)
        require(all(isinstance(c.get(f),str) and c[f] for f in FIELDS[key].split()))
        for k in ("tls","replication","slowlog","dns","firewall"):
            require(k not in c or type(c[k]) is bool)
        if key=="containers":
            require(c["engine"] in ("docker","podman") and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",c["container"]))
        if key=="storage":
            require(Path(c["path"]).is_absolute())
        if key=="kuma":
            ids = c.get("monitorIds",[])
            require(isinstance(ids,list) and len(ids)<=250 and all(type(i) is int and i>0 for i in ids))
        if key=="redis":
            require(re.fullmatch("[a-zA-Z0-9.:_-]+",c["host"]) and not c["host"].startswith("-"))
            require(c.get("tls",True) or c["host"] in ("127.0.0.1","::1"))
            require("user" not in c or re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_.-]*",c["user"]))
            require(type(c.get("port",6379)) is int and 0<c.get("port",6379)<65536)
    if active:
        for k in ("feeds", "state"):
            require(Path(cfg[k]).is_absolute())
        require(Path(cfg["feeds"]).resolve() != Path(cfg["state"]).resolve())
    channels = cfg.get("channels",{})
    require(len(channels) <= 8)
    enabled = set()
    for name,d in channels.items():
        kind = d["type"]
        require(kind in CHANNELS and re.fullmatch(r"[a-z][a-z0-9-]{0,31}",name))
        require(type(d.get("enabled")) is bool and
                set(d) <= {"type","enabled",*CHANNELS[kind].split(),*EXTRA.get(kind,"").split()})
        if d["enabled"]:
            require(all(isinstance(d.get(f),str) and d[f] for f in CHANNELS[kind].split()))
            if kind == "email":
                require(bool(d.get("user")) == bool(d.get("passwordFile")))
            enabled.add(name)
    names = set()
    require(len(cfg.get("rules",[]))<=24)
    for r in cfg.get("rules",[]):
        require(set(r) <= {"id","source","metric","op","threshold","recover","samples","channels"})
        require(r["id"] not in names and re.fullmatch("[a-z][a-z0-9-]{0,31}",r["id"]))
        names.add(r["id"])
        require(r["source"] in active and r["metric"] in {"unavailable",*(p[0] for p in CATALOG[r["source"]][2])})
        require(r["op"] in ("above","below") and numeric(r["threshold"]) and numeric(r.get("recover",0)))
        if "recover" in r:
            require(r["recover"] < r["threshold"] if r["op"]=="above" else r["recover"] > r["threshold"])
        require(type(r.get("samples",2)) is int and 1<=r.get("samples",2)<=30)
        require(isinstance(r["channels"],list) and set(r["channels"]) <= enabled)
    return active


def deliver(c, event):
    kind = c["type"]
    text = "Pinghub | {status} | {rule} | {source}.{metric} = {value}".format(**event)
    if kind == "email":
        msg = email.message.EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = c["sender"], c["recipient"], text
        msg.set_content(text)
        with smtplib.SMTP_SSL(c["host"], c.get("port",465), timeout=TIMEOUT,
                              context=ssl.create_default_context()) as smtp:
            if c.get("user"):
                smtp.login(c["user"],secret(c["passwordFile"]))
            smtp.send_message(msg)
        return
    if kind == "telegram":
        token = secret(c["tokenFile"])
        require(re.fullmatch("[0-9]+:[A-Za-z0-9_-]+",token))
        reply = http("https://api.telegram.org/bot" + token + "/sendMessage",
                     payload={"chat_id":c["chatId"],"text":text},limit=65536)
        require(json.loads(reply)["ok"] is True)
        return
    url = secret(c["urlFile"])
    parsed = urllib.parse.urlsplit(url)
    headers = {}
    if kind == "discord":
        require(parsed.hostname == "discord.com" and parsed.path.startswith("/api/webhooks/"))
        body = {"content":text,"allowed_mentions":{"parse":[]}}
    elif kind == "slack":
        require(parsed.hostname == "hooks.slack.com" and parsed.path.startswith("/services/"))
        body = {"text":text}
    else:
        if c.get("tokenFile"):
            headers["Authorization"] = "Bearer " + secret(c["tokenFile"])
        if kind == "ntfy":
            # ntfy JSON publishing uses the server root and a topic in the payload.
            topic = parsed.path.lstrip("/")
            require(re.fullmatch("[A-Za-z0-9_-]{1,64}",topic) and not parsed.query)
            url = urllib.parse.urlunsplit((parsed.scheme,parsed.netloc,"/","",""))
            body = {"topic":topic, "message":text}
        else:
            body = event
    http(url, headers, body, limit=65536)



def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()[:24]


def sample(key, cfg, state, now):
    result = SOURCES[key](cfg)
    require(all(v is None or numeric(v) or k=="_identity" for k,v in result.items()))
    old = state.get(key,{})
    identity = fingerprint([cfg,result.get("_identity")])
    age = now - old.get("time",now)
    if old.get("identity") == identity and 0 < age <= 180:
        for raw,name in (("restarts","newRestarts"),("evicted","newEvictions"),
                         ("slowQueries","newSlowQueries"),("transactions","transactionsPerSecond"),
                         ("questions","queriesPerSecond"),("_busy","busyPercent"),("_used","growthBytesPerHour")):
            if not numeric(old.get(raw)) or not numeric(result.get(raw)):
                continue
            delta = result[raw] - old[raw]
            if raw=="_used":
                result[name] = round(delta * 3600 / age)
            elif delta >= 0:
                if raw=="_busy":
                    result[name] = min(100,delta / (10 * age))
                else:
                    result[name] = delta / age if name.endswith("PerSecond") else delta
    state[key] = {"time":now,"identity":identity,**{k:v for k,v in result.items() if numeric(v)}}
    return {k:result.get(k) for k,_,_,_ in CATALOG[key][2]}


def evaluate(rule, value, record, now):
    # Missing data must never close a real incident.
    if not numeric(value):
        record["streak"] = 0
        return
    op = rule["op"]
    over = value > rule["threshold"] if op=="above" else value < rule["threshold"]
    clear = rule.get("recover",rule["threshold"])
    recovered = value <= clear if op=="above" else value >= clear
    change = recovered if record["open"] else over
    record["streak"] = record.get("streak",0) + 1 if change else 0
    if record["streak"] < rule.get("samples",2):
        return
    record.update(open=not record["open"],streak=0)
    event = dict(rule=rule["id"],source=rule["source"],metric=rule["metric"],value=value,
                 status="firing" if record["open"] else "recovered",timestamp=now)
    event["eventId"] = fingerprint(event)
    record["event"] = event
    for queue in record["channels"].values():
        # If firing was never delivered, coalesce it with its recovery.
        queue["next"] = 0
        queue["tries"] = 0


def cycle(cfg, folder, feeds, now, send=deliver):
    active = validate(cfg)
    db = folder/"state.json"
    state = load(db) if db.exists() else {}
    require(type(state) is dict)
    if state and now - state["at"] < 30:
        raise ValueError("Wait at least 30 seconds between samples")
    old = state.get("samples",{})
    previous = {k:old[k] for k in active if k in old}
    readings = {}
    failed = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        tasks = {k:pool.submit(sample,k,cfg["sources"][k],previous,now) for k in sorted(active)}
        for key,task in tasks.items():
            try:
                readings[key] = task.result()
            except Exception:
                # Client errors can include URLs, config paths or server responses.
                print(key + " unavailable. Check connectivity, client and grants.", file=sys.stderr)
                failed.add(key)

    rules = {}
    for rule in cfg.get("rules",[]):
        source = rule["source"]
        digest = fingerprint([rule,cfg["sources"][source]])
        record = state.get("rules",{}).get(digest,dict(open=False,channels={}))
        if now - state.get("at",0) > 180:
            record["streak"] = 0
        for name in rule["channels"]:
            key = fingerprint(cfg["channels"][name])
            if record["channels"].get(name,{}).get("key") != key:
                record["channels"][name] = dict(key=key,sent=False,next=0,tries=0)
        value = (int(source in failed) if rule["metric"]=="unavailable"
                 else readings.get(source,{}).get(rule["metric"]))
        evaluate(rule,value,record,now)
        rules[digest] = record
    state.update(at=now,rules=rules,samples=previous)
    atomic(db,state)
    incidents = [r["event"]["source"] for r in rules.values() if r["open"]]
    for key,values in readings.items():
        atomic(feeds/("org.pinghub."+key+".json"),dict(**values,alert=int(key in incidents)))

    attempts = pending = 0
    # Oldest due first. Each channel keeps its own delivery cursor.
    due = sorted(((q["next"],name,r,q) for r in rules.values() for name,q in r["channels"].items()
                  if q["sent"] != r["open"]), key=lambda item:item[0])
    for when,name,r,q in due:
        if now >= when and attempts < 6:
            attempts += 1
            try:
                send(cfg["channels"][name],r["event"])
            except Exception:
                q["tries"] = min(6,q["tries"]+1)
                q["next"] = now + min(1800,30 * 2**q["tries"])
                state["failed"] = state.get("failed",0)+1
                print(name + " delivery failed. Retry scheduled.",file=sys.stderr)
            else:
                q.update(sent=r["open"],tries=0,next=0)
                state["delivered"] = state.get("delivered",0)+1
            atomic(db,state)
        pending += q["sent"] != r["open"]
    report = dict(incidents=len(incidents),unavailable=len(failed),pending=pending,
                  failed=state.get("failed",0),delivered=state.get("delivered",0),
                  alert=int(bool(failed or pending)))
    atomic(feeds/"org.pinghub.delivery.json",report)
    return report


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("mode",choices=["check","once"])
    args.add_argument("config", type=Path)
    options = args.parse_args()
    os.umask(0o077)
    cfg = load(options.config.absolute())
    active = validate(cfg)
    if options.mode == "check" or not active:
        print("Enabled sources",", ".join(sorted(active)) or "none")
        return 0
    folder,feeds = (private(cfg[k],True) for k in ("state","feeds"))
    with exclusive(folder):
        report = cycle(cfg,folder,feeds,int(time.time()))
    print(json.dumps(report))
    return 1 if report["unavailable"] or report["pending"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print("Operations check failed ("+type(error).__name__+"). Check configuration, private paths, schedule and state.",file=sys.stderr)
        sys.exit(2)

