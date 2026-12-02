from __future__ import annotations

import ipaddress
import re
import shlex
from datetime import datetime, timezone
from typing import Any


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def add_timeline(state: dict[str, Any], kind: str, message: str, source: str | None=None) -> None:
    state["timeline"].append({"time":now_iso(),"kind":kind,"message":message,"source":source})


def add_node(state: dict[str, Any], node_id: str, label: str, kind: str, status: str="confirmed", meta: dict[str, Any] | None=None, source: str | None=None) -> None:
    nodes=state["knowledge"]["nodes"]
    n=next((x for x in nodes if x["id"]==node_id),None)
    if n is None:
        payload=dict(meta or {});payload.setdefault("discovered_at",now_iso())
        if source: payload["source"]=source
        nodes.append({"id":node_id,"label":label,"kind":kind,"status":status,"meta":payload})
    elif source:
        n.setdefault("meta",{}).setdefault("source",source)


def add_edge(state: dict[str, Any], source: str, target: str, relation: str) -> None:
    if not any(e["source"]==source and e["target"]==target and e["relation"]==relation for e in state["knowledge"]["edges"]):
        state["knowledge"]["edges"].append({"source":source,"target":target,"relation":relation})


def complete(state: dict[str, Any], oid: str) -> None:
    for o in state["objectives"]:
        if o["id"]==oid and not o["completed"]:
            o["completed"]=True;add_timeline(state,"objective",f"Objective completed: {o['text']}")


def _host_by_name(state: dict[str, Any], target: str) -> tuple[str,dict[str,Any]] | tuple[None,None]:
    target=target.lower().rstrip('.')
    for ip,h in state["definition"]["hosts"].items():
        if target in {ip,h["hostname"].lower(),h["fqdn"].lower()}:
            return ip,h
    return None,None


def _targets(state: dict[str, Any], token: str) -> list[str]:
    token=token.strip()
    ip,h=_host_by_name(state,token)
    if ip:return [ip]
    try:
        net=ipaddress.ip_network(token,strict=False)
        scope=ipaddress.ip_network(state["definition"]["network"])
        if not net.subnet_of(scope) and not scope.subnet_of(net): return []
        return [ip for ip in state["definition"]["hosts"] if ipaddress.ip_address(ip) in net]
    except ValueError:
        return []


def discover_host(state: dict[str, Any], ip: str, source: str) -> None:
    h=state["definition"]["hosts"][ip]
    add_node(state,"attacker:kali","KALI","attacker",source=source)
    add_node(state,f"network:{state['definition']['network']}",state["definition"]["network"],"network",source=source)
    add_edge(state,"attacker:kali",f"network:{state['definition']['network']}","connected to")
    add_node(state,f"host:{ip}",h["hostname"],"host","discovered",{"ip":ip,"role":h["role"]},source)
    add_edge(state,f"network:{state['definition']['network']}",f"host:{ip}","contains")
    facts=state["knowledge"]["facts"].setdefault(ip,{})
    if not facts.get("alive"):
        facts["alive"]=True;facts["hostname"]=h["hostname"];facts["role"]=h["role"]
        add_timeline(state,"discovery",f"Host discovered: {h['hostname']} ({ip})",source)


def discover_service(state: dict[str, Any], ip: str, port: str, service: str, source: str) -> None:
    discover_host(state,ip,source)
    nid=f"service:{ip}:{port}";add_node(state,nid,f"{port}/tcp {service}","service",source=source);add_edge(state,f"host:{ip}",nid,"exposes")
    state["knowledge"]["facts"].setdefault(ip,{}).setdefault("ports",{})[port]=service
    if service.startswith("kerberos") or port=="88":
        add_node(state,f"protocol:{ip}:kerberos","Kerberos","protocol",source=source);add_edge(state,f"host:{ip}",f"protocol:{ip}:kerberos","provides")
    if service in {"ldap","ldaps","globalcatLDAP","globalcatLDAPssl"}:
        add_node(state,f"protocol:{ip}:ldap","LDAP","protocol",source=source);add_edge(state,f"host:{ip}",f"protocol:{ip}:ldap","provides")


def discover_domain(state: dict[str, Any], domain: str, source: str) -> None:
    d=state["definition"]["domains"].get(domain)
    if not d:return
    did=f"domain:{domain}";add_node(state,did,domain,"domain",source=source)
    state["knowledge"]["directory"]["domains"][domain]={"sid":d["sid"],"netbios":d["netbios"]}
    complete(state,"identify_domain")
    for trust in d.get("trusts",[]):
        state["knowledge"]["directory"]["trusts"].append({"source":domain,**trust}) if {"source":domain,**trust} not in state["knowledge"]["directory"]["trusts"] else None


def discover_dc(state: dict[str, Any], ip: str, source: str) -> None:
    h=state["definition"]["hosts"][ip];discover_host(state,ip,source)
    if h["role"]!="domain_controller":return
    add_node(state,f"dc:{ip}",h["hostname"],"domain_controller",source=source);add_edge(state,f"domain:{h['domain']}",f"dc:{ip}","controlled by")
    discover_domain(state,h["domain"],source)
    state["knowledge"]["facts"].setdefault(ip,{})["domain"]=h["domain"]
    known=[x for x,f in state["knowledge"]["facts"].items() if f.get("role")=="domain_controller"]
    total=sum(1 for h2 in state["definition"]["hosts"].values() if h2["role"]=="domain_controller")
    if len(known)>=total:complete(state,"discover_dcs")


def discover_user(state: dict[str, Any], sam: str, source: str) -> None:
    u=state["definition"]["directory"]["users"].get(sam)
    if not u:return
    uid=f"user:{sam}";add_node(state,uid,sam,"user",meta={"upn":u["upn"],"domain":u["domain"]},source=source);add_node(state,f"domain:{u['domain']}",u["domain"],"domain",source=source);add_edge(state,f"domain:{u['domain']}",uid,"contains")
    state["knowledge"]["directory"]["users"][sam]={k:u[k] for k in ["upn","domain","enabled","preauth_required","spns","groups","description"]}


def discover_group(state: dict[str, Any], group: str, source: str) -> None:
    g=state["definition"]["directory"]["groups"].get(group)
    if not g:return
    gid=f"group:{group}";add_node(state,gid,group,"group",source=source);state["knowledge"]["directory"]["groups"][group]={"members":list(g["members"])}
    for m in g["members"]:
        if m in state["definition"]["directory"]["users"]:
            discover_user(state,m,source);add_edge(state,f"user:{m}",gid,"member of")
        elif m in state["definition"]["directory"]["groups"]:
            add_node(state,f"group:{m}",m,"group",source=source);add_edge(state,f"group:{m}",gid,"member of")


def discover_computer(state: dict[str, Any], hostname: str, source: str) -> None:
    c=state["definition"]["directory"]["computers"].get(hostname)
    if not c:return
    ip=c["ip"];discover_host(state,ip,source);state["knowledge"]["directory"]["computers"][hostname]=c.copy();add_node(state,f"computer:{hostname}",hostname,"computer",meta={"ip":ip,"role":c["role"]},source=source);add_edge(state,f"domain:{c['domain']}",f"computer:{hostname}","contains")


def discover_spn(state: dict[str, Any], sam: str, spn: str, source: str) -> None:
    discover_user(state,sam,source);sid=f"spn:{sam}:{spn}";add_node(state,sid,spn,"spn",source=source);add_edge(state,f"user:{sam}",sid,"owns SPN");state["knowledge"]["directory"]["spns"][spn]=sam;complete(state,"find_spn")


def discover_acl(state: dict[str, Any], acl: dict[str,str], source: str) -> None:
    if acl not in state["knowledge"]["directory"]["acls"]:state["knowledge"]["directory"]["acls"].append(acl.copy())
    s=acl["source"];t=acl["target"]
    if s in state["definition"]["directory"]["users"]:discover_user(state,s,source);sid=f"user:{s}"
    else:discover_group(state,s,source);sid=f"group:{s}"
    if t in state["definition"]["directory"]["groups"]:discover_group(state,t,source);tid=f"group:{t}"
    else:tid=f"object:{t}";add_node(state,tid,t,"object",source=source)
    add_edge(state,sid,tid,acl["right"]);complete(state,"discover_acl")


def add_credential(state: dict[str, Any], account: str, secret: str, source: str, typ: str="password") -> None:
    c=next((x for x in state["credentials"] if x["account"].lower()==account.lower()),None)
    if c:c.update({"secret":secret,"source":source,"type":typ})
    else:state["credentials"].append({"account":account,"secret":secret,"source":source,"type":typ,"valid":[],"failed":[],"discovered":True})
    cid=f"credential:{account}";add_node(state,cid,account,"credential",meta={"type":typ},source=source);add_timeline(state,"credential",f"Credential material recovered for {account}",source)


def _cred_parts(domain: str, user: str | None) -> tuple[str,str]:
    if not user:return domain,""
    if "\\" in user:
        d,u=user.split("\\",1);return d,u
    if "/" in user:
        d,u=user.split("/",1);return d,u
    if "@" in user:
        u,d=user.split("@",1);return d,u
    return domain,user


def authenticate(state: dict[str, Any], user: str | None, password: str | None) -> tuple[bool,str|None,str|None]:
    forest=state["definition"]["forest"];d,u=_cred_parts(forest,user)
    entry=state["definition"]["directory"]["users"].get(u)
    if entry and entry["domain"].lower()==d.lower() and password==entry["password"] and entry["enabled"]:
        account=f"{entry['domain']}\\{u}";return True,u,account
    return False,u,None


def mark_cred(state: dict[str,Any], user: str|None, password: str|None, target: str, ok: bool, source: str) -> None:
    if not user:return
    short=_cred_parts(state["definition"]["forest"],user)[1]
    for c in state["credentials"]:
        if c["account"].split("\\")[-1].lower()==short.lower() and (c.get("secret")==password or password is None):
            bucket="valid" if ok else "failed"
            if target not in c[bucket]:c[bucket].append(target)
    if ok:complete(state,"validate_cred")


def _parse_user_pass(args: list[str]) -> tuple[str|None,str|None]:
    u=p=None
    for flag in ["-u","--username"]:
        if flag in args:
            try:u=args[args.index(flag)+1]
            except:pass
    for flag in ["-p","--password"]:
        if flag in args:
            try:p=args[args.index(flag)+1]
            except:pass
    return u,p


def _exec_nmap(state: dict[str,Any], args: list[str], source: str) -> str:
    target=next((a for a in reversed(args[1:]) if not a.startswith('-') and not a.replace(',','').isdigit()),state["definition"]["network"])
    ts=_targets(state,target)
    if not ts:return "[LAB SECURITY] Target outside the isolated Active Directory training range."
    requested=[]
    if "-p" in args:
        try:requested=args[args.index("-p")+1].split(',')
        except:pass
    out=[]
    for ip in ts:
        h=state["definition"]["hosts"][ip];discover_host(state,ip,source)
        out += [f"Nmap scan report for {h['fqdn']} ({ip})","Host is up (0.0012s latency)."]
        if "-sn" in args:out.append("");continue
        ports=h["ports"] if not requested else {p:h["ports"][p] for p in requested if p in h["ports"]}
        out.append("PORT     STATE SERVICE")
        for p,s in ports.items():out.append(f"{p}/tcp  open  {s}");discover_service(state,ip,p,s,source)
        if h["role"]=="domain_controller" and any(p in ports for p in ["53","88","389"]):discover_dc(state,ip,source)
        out.append("")
    return "\n".join(out)+f"Nmap done: {len(ts)} host(s) scanned."


def _exec_nxc(state: dict[str,Any], args: list[str], source: str) -> str:
    if len(args)<3:return "usage: nxc {smb,ldap,winrm} <target> [options]"
    proto=args[1].lower();target=args[2];ts=_targets(state,target)
    if not ts:return "[LAB SECURITY] Target outside the isolated training range."
    user,pwd=_parse_user_pass(args);out=[]
    for ip in ts:
        h=state["definition"]["hosts"][ip];discover_host(state,ip,source)
        if proto=="ldap" and h["role"]!="domain_controller":continue
        port={"ldap":"389","smb":"445","winrm":"5985"}.get(proto,"445");service=h["ports"].get(port)
        if not service:continue
        discover_service(state,ip,port,service,source)
        if h["role"]=="domain_controller":discover_dc(state,ip,source)
        ok=False;short=None;account=None
        if user:ok,short,account=authenticate(state,user,pwd);mark_cred(state,user,pwd,h["hostname"],ok,source)
        prefix=proto.upper().ljust(8)
        if proto=="smb":out.append(f"SMB      {ip:<15} 445  {h['hostname']:<12} [*] {h['os']} (name:{h['hostname']}) (domain:{h['domain']}) (signing:{str(h['smb']['signing']=='required')}) (SMBv1:{h['smb']['smbv1']})")
        elif proto=="ldap":out.append(f"LDAP     {ip:<15} 389  {h['hostname']:<12} [*] {h['domain']} ({h['fqdn']})")
        else:out.append(f"WINRM    {ip:<15} 5985 {h['hostname']:<12} [*] {h['os']}")
        if user:
            full_short = f"{h['domain']}\\{short}" if short else ""
            pwn = ok and proto in {"smb", "winrm"} and (account in h.get("local_admins", []) or full_short in h.get("local_admins", []))
            out.append(f"{prefix} {ip:<15} {port:<4} {h['hostname']:<12} {'[+]' if ok else '[-]'} {account or user}{' (Pwn3d!)' if pwn else ''}")
        if proto=="ldap" and ok:
            if "--users" in args:
                for sam,u in state["definition"]["directory"]["users"].items():discover_user(state,sam,source);out.append(f"LDAP     {ip:<15} 389  {h['hostname']:<12} {sam:<22} {u['upn']}")
                complete(state,"enum_users")
            if "--groups" in args:
                for g in state["definition"]["directory"]["groups"]:discover_group(state,g,source);out.append(f"LDAP     {ip:<15} 389  {h['hostname']:<12} {g}")
                complete(state,"enum_users")
            if "--computers" in args:
                for c in state["definition"]["directory"]["computers"]:discover_computer(state,c,source);out.append(f"LDAP     {ip:<15} 389  {h['hostname']:<12} {c}")
                complete(state,"enum_computers")
            if "--find-delegation" in args:
                for d in state["definition"]["directory"]["delegations"]:out.append(f"LDAP     {ip:<15} 389  {h['hostname']:<12} {d['principal']} {d['type']} -> {d['target']}")
                if state["definition"]["directory"]["delegations"]:complete(state,"find_delegation")
            if "-M" in args and "maq" in args:
                out.append(f"MAQ      {ip:<15} 389  {h['hostname']:<12} MachineAccountQuota: {state['definition']['directory']['machine_account_quota']}")
            if "-M" in args and "daclread" in args:
                for acl in state["definition"]["directory"]["acls"]:discover_acl(state,acl,source);out.append(f"DACLREAD {ip:<15} 389  {h['hostname']:<12} {acl['source']} --{acl['right']}--> {acl['target']}")
            if "--gmsa" in args or ("-M" in args and "gmsa" in args):
                for name,g in state["definition"]["directory"]["gmsa"].items():
                    add_node(state,f"gmsa:{name}",name,"gmsa",meta={"readers":g['readers']},source=source);state["knowledge"]["directory"]["gmsa"][name]={"readers":g["readers"],"spn":g["spn"]};out.append(f"LDAP     {ip:<15} 389  {h['hostname']:<12} {name} readers={','.join(g['readers'])}");complete(state,"discover_gmsa")
                    if short and any(short in state["definition"]["directory"]["groups"].get(gr,{"members":[]})["members"] for gr in g["readers"]):
                        add_credential(state,f"{h['domain']}\\{name}",g["secret"],source,"gmsa");out.append(f"LDAP     {ip:<15} 389  {h['hostname']:<12} [+] managed password material recovered (simulated)");complete(state,"read_gmsa")
        if proto=="winrm" and ok:
            domain=state["definition"]["forest"];full=f"{domain}\\{short}";allowed=full in h.get("local_admins",[]) or short=="Administrator"
            if allowed:complete(state,"lateral_access");out.append(f"WINRM    {ip:<15} 5985 {h['hostname']:<12} [+] Remote management authorization confirmed in lab")
    return "\n".join(out) or "No applicable targets responded."


def _exec_ldapsearch(state: dict[str,Any], args: list[str], source: str) -> str:
    # Simulator accepts a useful subset: -H ldap://DC -D user@domain -w pass -b base filter attrs
    uri="";bind="";pwd=""
    for f in ["-H","-D","-w"]:
        if f in args:
            try:
                v=args[args.index(f)+1]
                if f=="-H":uri=v
                elif f=="-D":bind=v
                else:pwd=v
            except:pass
    target=uri.split('://')[-1].split('/')[0] if uri else next((h["fqdn"] for h in state["definition"]["hosts"].values() if h["role"]=="domain_controller"),"")
    ip,h=_host_by_name(state,target)
    if not ip or h["role"]!="domain_controller":return "ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)"
    discover_dc(state,ip,source);ok,short,account=authenticate(state,bind,pwd)
    if not ok:return "ldap_bind: Invalid credentials (49)\n\tadditional info: 52e: Invalid credentials"
    out=[f"# extended LDIF","#",f"# LDAPv3",f"# base <DC={h['domain'].replace('.',',DC=')}> with scope subtree"]
    flt=next((a for a in args if a.startswith('(')),"(objectClass=*)")
    if "user" in flt.lower() or "samaccountname" in flt.lower() or flt=="(objectClass=*)":
        for sam,u in state["definition"]["directory"]["users"].items():
            discover_user(state,sam,source);out += ["",f"dn: CN={sam},CN=Users,"+",".join(f"DC={x}" for x in u['domain'].split('.')),f"sAMAccountName: {sam}",f"userPrincipalName: {u['upn']}"]
        complete(state,"enum_users")
    return "\n".join(out)


def _identity_arg(args: list[str]) -> str:
    # last positional identity excluding common option values
    skip=False;vals={"-dc-ip","-dc-host","-request","-outputfile","-usersfile","-target-domain","-kdcHost","-u","-p","-H","-spn"}
    candidates=[]
    i=1
    while i<len(args):
        if args[i] in vals:i+=2;continue
        if not args[i].startswith('-'):candidates.append(args[i])
        i+=1
    return candidates[-1] if candidates else ""


def _exec_getnpusers(state: dict[str,Any], args: list[str], source: str) -> str:
    domain=state["definition"]["forest"];out=["Impacket - GetNPUsers (simulated isolated range)"]
    found=0
    for sam,u in state["definition"]["directory"]["users"].items():
        if not u["preauth_required"] and u["enabled"]:
            discover_user(state,sam,source);hashv=f"$krb5asrep$23${sam}@{domain.upper()}:{re.sub('[^0-9a-f]','a',u['password'].encode().hex())[:48]}"
            state["hashes"].append({"type":"asrep","account":sam,"hash":hashv,"crack_secret":u["password"]}) if not any(x["type"]=="asrep" and x["account"]==sam for x in state["hashes"]) else None
            out.append(hashv);found+=1;complete(state,"find_asrep")
    return "\n".join(out+[f"[*] {found} account(s) returned."])


def _exec_getuserspns(state: dict[str,Any], args: list[str], source: str) -> str:
    domain=state["definition"]["forest"]
    ident=_identity_arg(args);pwd=None
    if ':' in ident:
        left,pwd=ident.rsplit(':',1);ident=left
    ok,short,account=authenticate(state,ident,pwd)
    if not ok:return "[-] LDAP bind failed: valid domain credentials are required for this lab query."
    out=["Impacket - GetUserSPNs (simulated isolated range)","ServicePrincipalName                         Name            MemberOf"]
    request="-request" in args
    for sam,u in state["definition"]["directory"]["users"].items():
        for spn in u["spns"]:
            discover_spn(state,sam,spn,source);out.append(f"{spn:<44} {sam:<15} {','.join(u['groups'])}")
            if request:
                hv=f"$krb5tgs$23$*{sam}${domain.upper()}${spn.replace('/','~')}*${u['password'].encode().hex()[:64]}"
                if not any(x["type"]=="tgs" and x["account"]==sam for x in state["hashes"]):state["hashes"].append({"type":"tgs","account":sam,"hash":hv,"crack_secret":u["password"]})
                out.append(hv);complete(state,"recover_tgs")
    return "\n".join(out)


def _exec_crack(state: dict[str,Any], args: list[str], source: str) -> str:
    # Lab-only offline cracking emulator. Any known hash can be 'cracked' because the hidden scenario stores its intended weak secret.
    target=" ".join(args[1:]);matches=[]
    for h in state["hashes"]:
        if h["hash"] in target or h["account"] in target or not target:
            matches.append(h)
    if not matches and state["hashes"]:matches=[state["hashes"][-1]]
    if not matches:return "No captured lab hash material available."
    out=[]
    for h in matches:
        u=state["definition"]["directory"]["users"][h["account"]];account=f"{u['domain']}\\{h['account']}";add_credential(state,account,h["crack_secret"],source,"password")
        out.append(f"{h['account']}:{h['crack_secret']}  [SIMULATED OFFLINE LAB CRACK]")
        if h["type"]=="asrep":complete(state,"recover_asrep")
        if h["type"]=="tgs":complete(state,"recover_service_cred")
    return "\n".join(out)


def _exec_gettgt(state: dict[str,Any], args: list[str], source: str) -> str:
    ident=_identity_arg(args);pwd=None
    if ':' in ident:
        left,pwd=ident.rsplit(':',1);ident=left
    ok,short,account=authenticate(state,ident,pwd)
    if not ok:return "[-] Kerberos SessionError: KDC_ERR_PREAUTH_FAILED(Pre-authentication information was invalid)"
    filename=f"{short}.ccache";state["tickets"].append({"type":"TGT","account":account,"file":filename,"valid":True}) if not any(t["type"]=="TGT" and t["account"]==account for t in state["tickets"]) else None
    add_node(state,f"ticket:TGT:{account}",f"TGT {short}","ticket",source=source);add_timeline(state,"ticket",f"TGT obtained for {account}",source)
    return f"[*] Saving ticket in {filename}"



def _exec_getst(state: dict[str,Any], args: list[str], source: str) -> str:
    ident=_identity_arg(args);pwd=None
    if ':' in ident:
        left,pwd=ident.rsplit(':',1);ident=left
    spn=None
    if '-spn' in args:
        try:spn=args[args.index('-spn')+1]
        except:pass
    ok,short,account=authenticate(state,ident,pwd)
    if not ok:return "[-] Kerberos SessionError: KDC_ERR_PREAUTH_FAILED(Pre-authentication information was invalid)"
    delegation=next((d for d in state['definition']['directory']['delegations'] if d['principal'].lower()==(short or '').lower()),None)
    if not delegation:return "[-] No applicable delegation relationship exists for this lab principal."
    if spn and spn.lower()!=delegation['target'].lower():return f"[-] KDC_ERR_BADOPTION: delegated target is limited to {delegation['target']}"
    target=spn or delegation['target'];filename=f"{short}_{target.replace('/','_').replace(':','_')}.ccache"
    if not any(x.get('type')=='ST' and x.get('account')==account and x.get('spn')==target for x in state['tickets']):state['tickets'].append({'type':'ST','account':account,'spn':target,'file':filename,'valid':True})
    add_node(state,f"ticket:ST:{account}:{target}",f"ST {target}","ticket",meta={'spn':target},source=source);complete(state,'use_delegation');add_timeline(state,'ticket',f"Delegated service ticket obtained for {target}",source)
    return f"[*] Requesting delegated service ticket for {target}\n[*] Saving ticket in {filename}"

def _exec_klist(state: dict[str,Any], args: list[str], source: str) -> str:
    if not state["tickets"]:return "Ticket cache: FILE:/tmp/krb5cc_sim\nDefault principal: (none)\n\nNo credentials cache found."
    out=["Credentials cache: FILE:/tmp/ad-range.ccache","Default principal: simulated@LAB","","Valid starting       Expires              Service principal"]
    for t in state["tickets"]:out.append(f"09/27/26 04:30:00  09/27/26 14:30:00  {t['type']}:{t['account']}")
    return "\n".join(out)


def _exec_bloodhound(state: dict[str,Any], args: list[str], source: str) -> str:
    user,pwd=_parse_user_pass(args);ok,short,account=authenticate(state,user,pwd)
    if not ok:return "[!] Authentication failed. Supply a valid lab domain credential."
    d=state["definition"]["directory"]
    for sam in d["users"]:discover_user(state,sam,source)
    for g in d["groups"]:discover_group(state,g,source)
    for c in d["computers"]:discover_computer(state,c,source)
    for acl in d["acls"]:discover_acl(state,acl,source)
    for h in state["definition"]["hosts"].values():
        for sess in h.get("sessions",[]):
            sam=sess.split('\\')[-1];discover_user(state,sam,source);add_edge(state,f"user:{sam}",f"computer:{h['hostname']}","HasSession");state["knowledge"]["directory"]["sessions"].append({"user":sam,"computer":h["hostname"]})
    complete(state,"collect_bh")
    if d["acls"]:complete(state,"identify_path")
    return f"INFO: Found AD domain: {state['definition']['forest']}\nINFO: Done in 00M 04S\nINFO: Compressing output into 20260927043000_bloodhound.zip\nINFO: Users {len(d['users'])}, Groups {len(d['groups'])}, Computers {len(d['computers'])}, ACLs {len(d['acls'])}"


def _exec_trusts(state: dict[str,Any], args: list[str], source: str) -> str:
    out=[]
    for dname,d in state["definition"]["domains"].items():
        discover_domain(state,dname,source)
        for tr in d.get("trusts",[]):out.append(f"{dname} -> {tr['target']}  {tr['type']}  {tr['direction']}")
    if out:complete(state,"discover_trust")
    return "\n".join(out) or "No trusts discovered."


def _exec_help() -> str:
    return """AD Range Studio - simulated Kali commands

Recon: ip addr | ip route | ping <host> | nmap [-sn|-sV] [-p ports] <scope>
NetExec: nxc smb|ldap|winrm <target> -u USER -p PASS [--users|--groups|--computers|--find-delegation|-M daclread|-M maq|--gmsa]
LDAP: ldapsearch -H ldap://<dc> -D user@domain -w PASS -b <base> '(objectClass=user)'
Kerberos: impacket-GetNPUsers <domain>/ -dc-ip <dc> -no-pass | impacket-GetUserSPNs <domain>/<user>:<pass> -dc-ip <dc> [-request]
Tickets: impacket-getTGT <domain>/<user>:<pass> -dc-ip <dc> | impacket-getST <domain>/<user>:<pass> -spn <service> | klist | export KRB5CCNAME=<file>
Graph: bloodhound-ce-python -d <domain> -u USER -p PASS -ns <dc> -c All
Lab crack: lab-crack [account/hash]   (offline simulator only)
Trusts: ad-trusts
Files: ls | cat <file>

All execution is constrained to the generated training range; no command reaches external systems."""


def execute(state: dict[str,Any], command: str) -> dict[str,Any]:
    command=command.strip();prompt=f"┌──(kali㉿ad-range)-[{state['terminal']['cwd']}]\n└─$ "
    if not command:return {"output":"","prompt":prompt}
    state["terminal"]["history"].append(command)
    source=command
    try:args=shlex.split(command)
    except ValueError as e:return {"output":f"shell parse error: {e}","prompt":prompt}
    cmd=args[0]
    output=""
    if cmd in {"help","ad-help"}:output=_exec_help()
    elif cmd=="clear":output="__CLEAR__"
    elif cmd=="ip" and len(args)>1 and args[1] in {"addr","a"}:output=f"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP>\n    inet {state['definition']['kali_ip']}/24 brd {state['definition']['network'].replace('0/24','255')} scope global eth0"
    elif cmd=="ip" and len(args)>1 and args[1]=="route":output=f"{state['definition']['network']} dev eth0 proto kernel scope link src {state['definition']['kali_ip']}"
    elif cmd=="ping" and len(args)>1:
        ts=_targets(state,args[-1]);output="[LAB SECURITY] Target outside training range." if not ts else f"64 bytes from {ts[0]}: icmp_seq=1 ttl=128 time=0.74 ms";[discover_host(state,ip,source) for ip in ts]
    elif cmd=="nmap":output=_exec_nmap(state,args,source)
    elif cmd in {"nxc","netexec"}:output=_exec_nxc(state,args,source)
    elif cmd=="ldapsearch":output=_exec_ldapsearch(state,args,source)
    elif cmd.lower() in {"impacket-getnpusers","getnpusers.py","getnpusers"}:output=_exec_getnpusers(state,args,source)
    elif cmd.lower() in {"impacket-getuserspns","getuserspns.py","getuserspns"}:output=_exec_getuserspns(state,args,source)
    elif cmd.lower() in {"impacket-gettgt","gettgt.py","gettgt"}:output=_exec_gettgt(state,args,source)
    elif cmd.lower() in {"impacket-getst","getst.py","getst"}:output=_exec_getst(state,args,source)
    elif cmd in {"hashcat","john","lab-crack"}:output=_exec_crack(state,args,source)
    elif cmd=="klist":output=_exec_klist(state,args,source)
    elif cmd=="export" and len(args)>1 and "=" in args[1]:
        k,v=args[1].split('=',1);state["terminal"]["env"][k]=v;output=""
    elif cmd in {"bloodhound-ce-python","bloodhound-python"}:output=_exec_bloodhound(state,args,source)
    elif cmd=="ad-trusts":output=_exec_trusts(state,args,source)
    elif cmd=="ls":output="\n".join(sorted(list(state["downloads"].keys())+[t["file"] for t in state["tickets"]])) or ""
    elif cmd=="cat" and len(args)>1:
        name=args[1];output=state["downloads"].get(name,"cat: file not found")
    elif cmd in {"pwd"}:output=state["terminal"]["cwd"]
    elif cmd in {"evil-winrm"}:
        # Lightweight lab-only remote management check.
        target=None;user=None;pwd=None
        for f in ["-i","-u","-p"]:
            if f in args:
                try:
                    v=args[args.index(f)+1]
                    if f=="-i":target=v
                    elif f=="-u":user=v
                    else:pwd=v
                except:pass
        ts=_targets(state,target or "")
        if not ts:output="[LAB SECURITY] Target outside training range."
        else:
            ip=ts[0];h=state["definition"]["hosts"][ip];ok,short,account=authenticate(state,user,pwd);mark_cred(state,user,pwd,h["hostname"],ok,source)
            allowed=ok and (account in h.get("local_admins",[]) or short=="Administrator")
            if allowed:complete(state,"lateral_access");output=f"Evil-WinRM shell v3.x (simulated)\nInfo: Establishing connection to remote endpoint\n*Evil-WinRM* PS C:\\Users\\{short}\\Documents>"
            else:output="Error: WinRM authorization failed in the lab."
    else:output=f"Command '{cmd}' not found or not implemented in AD Range Studio. Try: ad-help"
    if output!="__CLEAR__":state["terminal"]["transcript"].append({"time":now_iso(),"prompt":prompt,"command":command,"output":output})
    return {"output":output,"prompt":prompt}


def public_state(record: dict[str,Any]) -> dict[str,Any]:
    state=record["state"];objectives=state.get("objectives",[]);done=sum(1 for o in objectives if o.get("completed"));progress=int(done/len(objectives)*100) if objectives else 0
    analysis=state.get("analysis",{});completed=progress==100
    post={"commands":len(state["terminal"].get("history",[])),"failures":sum(1 for t in state["terminal"].get("transcript",[]) if any(x in t.get("output","").lower() for x in ["failed","invalid credentials","not found","outside"])),"discoveries":sum(1 for t in state.get("timeline",[]) if t.get("kind")=="discovery"),"evidence":len(state.get("evidence",[])),"tool_usage":{},"reference_path":analysis.get("reference_path",[]) if completed else []}
    for cmd in state["terminal"].get("history",[]):
        tool=cmd.split()[0] if cmd.split() else "";post["tool_usage"][tool]=post["tool_usage"].get(tool,0)+1
    return {
        "id":record["id"],"name":record["name"],"difficulty":record["difficulty"],"seed":record["seed"],"created_at":record["created_at"],"updated_at":record["updated_at"],"completed":record["completed"],
        "scope":state["definition"]["network"],"forest":state["definition"]["forest"],"scenario_info":state["scenario_info"],"knowledge":state["knowledge"],"credentials":state["credentials"],"tickets":state["tickets"],"hashes":[{"type":h["type"],"account":h["account"],"hash":h["hash"]} for h in state["hashes"]],"findings":state["findings"],"terminal":state["terminal"],"notes":state["notes"],"timeline":state["timeline"],"evidence":state["evidence"],"objectives":objectives,"settings":state["settings"],"progress":progress,"post_lab":post,
    }
