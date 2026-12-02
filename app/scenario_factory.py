from __future__ import annotations

import hashlib
import random
from typing import Any

DIFFICULTIES = ("beginner", "intermediate", "advanced", "certification", "blind")
INTENTS = (
    "mixed", "enumeration", "asrep", "kerberoasting", "credential_reuse",
    "bloodhound", "acl_path", "gmsa", "delegation", "lateral_movement",
    "domain_admin_path", "trusts",
)


def _token(seed: str, label: str, n: int = 8) -> str:
    return hashlib.sha256(f"{seed}:{label}".encode()).hexdigest()[:n]


def _password(seed: str, label: str) -> str:
    words = ["Aster", "Nova", "Helix", "Atlas", "Orion", "Vega", "Titan", "Nimbus"]
    idx = int(_token(seed, label, 2), 16) % len(words)
    return f"{words[idx]}-{_token(seed, label, 4)}!"


def _difficulty_rank(d: str) -> int:
    return {"beginner": 0, "intermediate": 1, "advanced": 2, "certification": 3, "blind": 4}.get(d, 1)


def _sid(seed: str, label: str) -> str:
    a = int(_token(seed, label + "a", 7), 16) % 99999999
    b = int(_token(seed, label + "b", 7), 16) % 99999999
    c = int(_token(seed, label + "c", 7), 16) % 99999999
    return f"S-1-5-21-{a}-{b}-{c}"


def _domain_name(rng: random.Random) -> str:
    return f"{rng.choice(['asteria','northstar','blueharbor','orbital','cypher','helios'])}.local"


def _dc(ip: str, hostname: str, domain: str, difficulty: str) -> dict[str, Any]:
    return {
        "ip": ip, "hostname": hostname, "fqdn": f"{hostname.lower()}.{domain}", "role": "domain_controller",
        "os": "Windows Server 2025" if _difficulty_rank(difficulty) >= 2 else "Windows Server 2022",
        "domain": domain, "alive": True,
        "ports": {"53":"domain","88":"kerberos-sec","135":"msrpc","139":"netbios-ssn","389":"ldap","445":"microsoft-ds","464":"kpasswd5","593":"http-rpc-epmap","636":"ldaps","3268":"globalcatLDAP","3269":"globalcatLDAPssl","5985":"wsman"},
        "smb": {"signing":"required","smbv1":False}, "winrm": True,
        "local_admins": [f"{domain}\\Domain Admins"], "sessions": [], "difficulty": difficulty,
    }


def _server(ip: str, hostname: str, domain: str, difficulty: str, role: str="member_server") -> dict[str, Any]:
    ports = {"135":"msrpc","139":"netbios-ssn","445":"microsoft-ds","5985":"wsman"}
    if role == "sql_server": ports["1433"] = "ms-sql-s"
    return {
        "ip": ip, "hostname": hostname, "fqdn": f"{hostname.lower()}.{domain}", "role": role,
        "os": "Windows Server 2022", "domain": domain, "alive": True, "ports": ports,
        "smb": {"signing":"enabled_not_required","smbv1":False}, "winrm": True,
        "local_admins": [], "sessions": [], "difficulty": difficulty,
    }


def _workstation(ip: str, hostname: str, domain: str, difficulty: str) -> dict[str, Any]:
    return {
        "ip": ip, "hostname": hostname, "fqdn": f"{hostname.lower()}.{domain}", "role": "workstation",
        "os": "Windows 11 Enterprise", "domain": domain, "alive": True,
        "ports": {"135":"msrpc","139":"netbios-ssn","445":"microsoft-ds"},
        "smb": {"signing":"enabled_not_required","smbv1":False}, "winrm": False,
        "local_admins": [], "sessions": [], "difficulty": difficulty,
    }


def _user(sam: str, domain: str, password: str, *, display: str | None=None, groups: list[str] | None=None,
          enabled: bool=True, preauth: bool=True, spns: list[str] | None=None, description: str="") -> dict[str, Any]:
    return {
        "sam": sam, "upn": f"{sam}@{domain}", "display_name": display or sam, "domain": domain,
        "password": password, "enabled": enabled, "preauth_required": preauth, "spns": spns or [],
        "groups": groups or ["Domain Users"], "description": description, "admin_count": False,
    }


def _base_state(seed: str, difficulty: str, intent: str, config: dict[str, Any], definition: dict[str, Any], objectives: list[dict[str, Any]], reference_path: list[str]) -> dict[str, Any]:
    return {
        "scenario_info": {
            "intent": intent, "generation_mode": config.get("generation_mode", "custom"),
            "duration_minutes": config.get("duration_minutes", 60), "noise": config.get("noise", "normal"),
            "domain_count": len(definition["domains"]), "dc_count": sum(1 for h in definition["hosts"].values() if h["role"] == "domain_controller"),
            "server_count": sum(1 for h in definition["hosts"].values() if h["role"] not in {"domain_controller", "workstation"}),
            "workstation_count": sum(1 for h in definition["hosts"].values() if h["role"] == "workstation"),
            "user_count": len(definition["directory"]["users"]),
            "description": "Stateful Active Directory security assessment inside an isolated simulation.",
            "generator_config": config,
        },
        "definition": definition,
        "knowledge": {"nodes": [], "edges": [], "facts": {}, "layout": {}, "directory": {"domains":{},"users":{},"groups":{},"computers":{},"spns":{},"acls":[],"gmsa":{},"trusts":[],"sessions":[]}},
        "credentials": [], "tickets": [], "hashes": [], "findings": [], "downloads": {}, "evidence": [],
        "terminal": {"history": [], "transcript": [], "cwd": "/home/kali", "env": {}, "mode": "shell"},
        "notes": f"# AD Engagement Notes\n\nScope: {definition['network']}\nForest: {definition['forest']}\nFocus: {intent}\n\n",
        "timeline": [], "objectives": objectives, "hints_used": 0,
        "settings": {"difficulty": difficulty, "hints_enabled": config.get("hints_enabled", difficulty not in {"certification","blind"}), "exam_mode": config.get("exam_mode", difficulty in {"certification","blind"})},
        "analysis": {"reference_path": reference_path, "workflow": "ad_pentest"},
    }


def build_scenario(seed: str, difficulty: str="intermediate", config: dict[str, Any] | None=None) -> dict[str, Any]:
    config = dict(config or {})
    difficulty = difficulty if difficulty in DIFFICULTIES else "intermediate"
    intent = config.get("intent", "mixed") if config.get("intent", "mixed") in INTENTS else "mixed"
    rng = random.Random(f"AD:{seed}:{intent}:{difficulty}")
    domain_count = max(1, min(3, int(config.get("domain_count", 1))))
    dc_count = max(domain_count, min(6, int(config.get("dc_count", domain_count))))
    server_count = max(0, min(16, int(config.get("server_count", 3))))
    workstation_count = max(0, min(24, int(config.get("workstation_count", 4))))
    user_count = max(8, min(200, int(config.get("user_count", 25))))
    third = 30 + rng.randint(0, 150)
    network = f"10.20.{third}.0/24"
    kali_ip = f"10.20.{third}.250"
    root_domain = _domain_name(rng)
    domains = [root_domain]
    if domain_count >= 2: domains.append(f"emea.{root_domain}")
    if domain_count >= 3: domains.append(f"lab.{root_domain}")
    domain_defs = {}
    for i,d in enumerate(domains):
        domain_defs[d] = {"name":d,"netbios":d.split('.')[0].upper(),"sid":_sid(seed,d),"parent":None if i==0 else root_domain,"dcs":[],"trusts":[]}
    if domain_count > 1:
        for d in domains[1:]:
            domain_defs[root_domain]["trusts"].append({"target":d,"type":"parent_child","direction":"bidirectional"})
            domain_defs[d]["trusts"].append({"target":root_domain,"type":"parent_child","direction":"bidirectional"})

    hosts: dict[str, Any] = {}
    host_index = 10
    for i in range(dc_count):
        d = domains[i % len(domains)]
        ip = f"10.20.{third}.{host_index}"; host_index += 1
        name = f"DC{i+1:02d}"
        hosts[ip] = _dc(ip,name,d,difficulty); domain_defs[d]["dcs"].append(ip)
    server_roles = ["file_server","sql_server","app_server","member_server"]
    for i in range(server_count):
        d = domains[i % len(domains)]
        ip=f"10.20.{third}.{host_index}";host_index+=1
        role=server_roles[i%len(server_roles)]; name={"file_server":"FILE","sql_server":"SQL","app_server":"APP","member_server":"SRV"}[role]+f"{i+1:02d}"
        hosts[ip]=_server(ip,name,d,difficulty,role)
    for i in range(workstation_count):
        d=domains[i%len(domains)];ip=f"10.20.{third}.{host_index}";host_index+=1
        hosts[ip]=_workstation(ip,f"WS{i+1:02d}",d,difficulty)

    users: dict[str, Any] = {}
    groups: dict[str, Any] = {
        "Domain Users":{"members":[]}, "Domain Admins":{"members":["Administrator"]},
        "Enterprise Admins":{"members":["Administrator"]}, "IT Support":{"members":[]},
        "Server Operators":{"members":[]}, "Remote Management Users":{"members":[]},
    }
    admin_pwd=_password(seed,"Administrator")
    users["Administrator"]=_user("Administrator",root_domain,admin_pwd,groups=["Domain Users","Domain Admins","Enterprise Admins"])
    users["krbtgt"]=_user("krbtgt",root_domain,_password(seed,"krbtgt"),enabled=True)
    names=["a.martin","j.smith","m.rojas","l.garcia","s.ortiz","d.clark","e.navarro","r.miller","c.santos","p.wilson"]
    for i in range(max(user_count-6,2)):
        sam = names[i] if i < len(names) else f"user{i+1:03d}"
        users[sam] = _user(sam, domains[i%len(domains)], _password(seed,sam), display=sam.replace('.',' ').title())
        groups["Domain Users"]["members"].append(sam)
    # Purpose-built principals used by generated routes.
    users["svc_sql"]=_user("svc_sql",root_domain,_password(seed,"svc_sql"),groups=["Domain Users"],spns=[f"MSSQLSvc/sql01.{root_domain}:1433"],description="SQL service account")
    users["svc_backup"]=_user("svc_backup",root_domain,_password(seed,"svc_backup"),groups=["Domain Users"],description="Backup automation")
    users["helpdesk.ops"]=_user("helpdesk.ops",root_domain,_password(seed,"helpdesk.ops"),groups=["Domain Users","IT Support"])
    users["asrep.user"]=_user("asrep.user",root_domain,_password(seed,"asrep.user"),groups=["Domain Users"],preauth=False,description="Legacy application user")
    for sam in ["svc_sql","svc_backup","helpdesk.ops","asrep.user"]:
        groups["Domain Users"]["members"].append(sam)
    groups["IT Support"]["members"].append("helpdesk.ops")

    computers={h["hostname"]:{"hostname":h["hostname"],"fqdn":h["fqdn"],"ip":ip,"domain":h["domain"],"role":h["role"]} for ip,h in hosts.items()}
    acls: list[dict[str, str]] = []
    gmsa: dict[str, Any] = {}
    delegations: list[dict[str, str]] = []
    shares: dict[str, Any] = {}

    # Always provide a plausible initial foothold source in support of AD learning, but only some intents require it.
    file_host = next((h for h in hosts.values() if h["role"]=="file_server"), None)
    if file_host:
        shares[file_host["hostname"]] = {"Public":{"guest":False,"read":["Domain Users"],"files":{"domain-notes.txt":f"Forest migration inventory for {root_domain}.\n"}}}

    objectives=[{"id":"discover_dcs","text":"Discover the Active Directory domain controller(s) in scope","completed":False},
                {"id":"identify_domain","text":"Identify the forest/domain naming context","completed":False}]
    reference=["Identify scope and DNS/DCs","Confirm domain and core AD services","Enumerate directory objects","Map privilege relationships"]

    def add_obj(oid: str, text: str):
        if not any(o["id"]==oid for o in objectives): objectives.append({"id":oid,"text":text,"completed":False})

    # Route generation. Each intent produces a solvable lab path; mixed combines several.
    include = {intent}
    if intent == "mixed": include = {"asrep","kerberoasting","bloodhound","credential_reuse","acl_path","gmsa"}
    if "enumeration" in include:
        add_obj("enum_users","Enumerate domain users and groups through LDAP")
        add_obj("enum_computers","Enumerate domain computers and key services")
        reference += ["Enumerate users/groups/computers","Document SPNs and policies"]
    if "asrep" in include:
        add_obj("find_asrep","Identify an account that does not require Kerberos preauthentication")
        add_obj("recover_asrep","Recover the simulated credential from the AS-REP roast path")
        reference += ["Check preauthentication posture","Request AS-REP material","Perform offline lab crack"]
    if "kerberoasting" in include:
        add_obj("find_spn","Identify a user-backed SPN/service account")
        add_obj("recover_tgs","Request a service ticket suitable for offline lab analysis")
        add_obj("recover_service_cred","Recover the simulated service credential")
        reference += ["Enumerate SPNs","Request service ticket","Perform offline lab crack"]
    if "credential_reuse" in include or "lateral_movement" in include:
        # svc_backup is local admin on first member server and has WinRM.
        target = next((h for h in hosts.values() if h["role"] not in {"domain_controller","workstation"}), None)
        if target:
            target["local_admins"].append(f"{root_domain}\\svc_sql")
            target["sessions"].append(f"{root_domain}\\helpdesk.ops")
            add_obj("validate_cred","Validate a discovered domain credential against a member server")
            add_obj("lateral_access","Obtain simulated remote management access to a member server")
            reference += ["Validate credentials","Correlate local-admin/WinRM rights","Move laterally in the isolated range"]
    if "bloodhound" in include or "domain_admin_path" in include:
        add_obj("collect_bh","Collect directory relationships for BloodHound-style analysis")
        add_obj("identify_path","Identify a path from a controlled principal toward high privilege")
        reference += ["Collect graph data","Review group/ACL/session edges","Identify shortest practical path"]
    if "acl_path" in include or "domain_admin_path" in include:
        acls += [
            {"source":"helpdesk.ops","target":"Server Operators","right":"GenericAll"},
            {"source":"Server Operators","target":"Domain Admins","right":"AddMember"},
        ]
        groups["Server Operators"]["members"].append("svc_backup")
        add_obj("discover_acl","Discover a privilege-bearing ACL relationship")
        reference += ["Enumerate ACLs","Validate effective privilege edge"]
    if "gmsa" in include:
        gmsa["gMSA-Backup$"]={"spn":f"HOST/backup01.{root_domain}","readers":["IT Support"],"secret":_password(seed,"gMSA-Backup"),"managed":True}
        add_obj("discover_gmsa","Identify a gMSA and the principals allowed to retrieve its managed secret")
        add_obj("read_gmsa","Recover the simulated gMSA material using an authorized lab principal")
        reference += ["Enumerate gMSA objects","Check PrincipalsAllowedToRetrieveManagedPassword","Read managed secret if authorized"]
    if "delegation" in include:
        delegations.append({"principal":"svc_sql","type":"constrained","target":f"cifs/file01.{root_domain}"})
        add_obj("find_delegation","Enumerate configured Kerberos delegation")
        add_obj("use_delegation","Obtain a simulated delegated service ticket for the configured target")
        reference += ["Enumerate delegation settings","Assess reachable service target","Request delegated service ticket in the isolated lab"]
    if "trusts" in include:
        if domain_count == 1:
            child=f"lab.{root_domain}"; domains.append(child); domain_defs[child]={"name":child,"netbios":"LAB","sid":_sid(seed,child),"parent":root_domain,"dcs":[],"trusts":[{"target":root_domain,"type":"parent_child","direction":"bidirectional"}]};domain_defs[root_domain]["trusts"].append({"target":child,"type":"parent_child","direction":"bidirectional"})
        add_obj("discover_trust","Enumerate forest/domain trust relationships")
        reference += ["Enumerate trusts","Determine trust direction and scope"]

    # Supply a beginner/intermediate starting credential through a harmless local note when route needs authenticated LDAP.
    rank=_difficulty_rank(difficulty)
    starter=None
    if intent in {"credential_reuse","lateral_movement","delegation"}:
        starter={"account":f"{root_domain}\\svc_sql","secret":users["svc_sql"]["password"],"source":"Scenario briefing credential","type":"password"}
    elif rank <= 1 or intent in {"mixed","enumeration","kerberoasting","bloodhound","acl_path","gmsa","domain_admin_path"}:
        starter={"account":f"{root_domain}\\helpdesk.ops","secret":users["helpdesk.ops"]["password"],"source":"Scenario briefing credential","type":"password"}

    directory={
        "users":users,"groups":groups,"computers":computers,"ous":["Domain Controllers","Servers","Workstations","Users","Service Accounts"],
        "acls":acls,"gmsa":gmsa,"delegations":delegations,"shares":shares,
        "password_policy":{"min_length":12,"lockout_threshold":5 if rank>=2 else 0,"kerberos_preauth_default":True},
        "machine_account_quota":10 if rank<=1 else 0,
    }
    definition={"network":network,"kali_ip":kali_ip,"forest":root_domain,"domains":domain_defs,"hosts":hosts,"directory":directory}
    state=_base_state(seed,difficulty,intent,config,definition,objectives,reference)
    if starter: state["credentials"].append({**starter,"valid":[],"failed":[],"discovered":True})
    return state


def build_demo_scenario(seed: str, difficulty: str="intermediate", template: str="ad_mixed") -> dict[str, Any]:
    intent={"ad_mixed":"mixed","kerberos":"kerberoasting","bloodhound":"bloodhound","gmsa":"gmsa"}.get(template,"mixed")
    return build_scenario(seed,difficulty,{"intent":intent,"domain_count":1,"dc_count":1,"server_count":3,"workstation_count":4,"user_count":25,"duration_minutes":60,"noise":"normal","template":template})
