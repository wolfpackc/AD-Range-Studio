from app.engine import execute
from app.scenario_factory import build_scenario


def make(intent="mixed", difficulty="intermediate", **kwargs):
    cfg={"intent":intent,"domain_count":1,"dc_count":1,"server_count":3,"workstation_count":3,"user_count":24,**kwargs}
    return build_scenario("PYTEST-SEED", difficulty, cfg)


def dc_ip(s):
    return next(ip for ip,h in s["definition"]["hosts"].items() if h["role"]=="domain_controller")


def starter(s):
    return s["credentials"][0]


def test_external_target_blocked():
    s=make(); assert "LAB SECURITY" in execute(s,"nmap 8.8.8.8")["output"]


def test_dc_discovery_and_domain():
    s=make("enumeration");dc=dc_ip(s);execute(s,f"nmap -p 53,88,389,445 {dc}")
    assert s["knowledge"]["facts"][dc]["role"]=="domain_controller"
    assert s["definition"]["forest"] in s["knowledge"]["directory"]["domains"]


def test_asrep_route():
    s=make("asrep");dc=dc_ip(s);out=execute(s,f"impacket-GetNPUsers {s['definition']['forest']}/ -dc-ip {dc} -no-pass")["output"]
    assert "$krb5asrep$" in out
    out=execute(s,"lab-crack asrep.user")["output"]
    assert "asrep.user:" in out
    assert any(c["account"].endswith("\\asrep.user") for c in s["credentials"])


def test_kerberoast_route():
    s=make("kerberoasting");dc=dc_ip(s);u=s["definition"]["directory"]["users"]["helpdesk.ops"]
    out=execute(s,f"impacket-GetUserSPNs {s['definition']['forest']}/helpdesk.ops:{u['password']} -dc-ip {dc} -request")["output"]
    assert "MSSQLSvc/" in out and "$krb5tgs$" in out
    execute(s,"lab-crack svc_sql")
    assert any(c["account"].endswith("\\svc_sql") for c in s["credentials"])


def test_gettgt_and_klist():
    s=make();dc=dc_ip(s);u=s["definition"]["directory"]["users"]["helpdesk.ops"]
    out=execute(s,f"impacket-getTGT {s['definition']['forest']}/helpdesk.ops:{u['password']} -dc-ip {dc}")["output"]
    assert ".ccache" in out
    assert "TGT" in execute(s,"klist")["output"]


def test_bloodhound_populates_graph():
    s=make("bloodhound");dc=dc_ip(s);u=s["definition"]["directory"]["users"]["helpdesk.ops"]
    out=execute(s,f"bloodhound-ce-python -d {s['definition']['forest']} -u helpdesk.ops -p '{u['password']}' -ns {dc} -c All")["output"]
    assert "BloodHound" not in out or "Compressing" in out
    assert s["knowledge"]["directory"]["users"]
    assert s["knowledge"]["directory"]["computers"]


def test_acl_path_discoverable():
    s=make("acl_path");dc=dc_ip(s);u=s["definition"]["directory"]["users"]["helpdesk.ops"]
    out=execute(s,f"nxc ldap {dc} -u helpdesk.ops -p '{u['password']}' -M daclread")["output"]
    assert "GenericAll" in out
    assert s["knowledge"]["directory"]["acls"]


def test_gmsa_route():
    s=make("gmsa");dc=dc_ip(s);u=s["definition"]["directory"]["users"]["helpdesk.ops"]
    out=execute(s,f"nxc ldap {dc} -u helpdesk.ops -p '{u['password']}' --gmsa")["output"]
    assert "gMSA-Backup$" in out
    assert any(c["type"]=="gmsa" for c in s["credentials"])


def test_trusts_multi_domain():
    s=make("trusts",domain_count=2,dc_count=2)
    out=execute(s,"ad-trusts")["output"]
    assert "parent_child" in out


def test_exact_topology_counts():
    s=make("enumeration",domain_count=2,dc_count=3,server_count=7,workstation_count=11,user_count=50)
    hosts=s["definition"]["hosts"]
    assert sum(h["role"]=="domain_controller" for h in hosts.values())==3
    assert sum(h["role"]=="workstation" for h in hosts.values())==11
    assert sum(h["role"] not in {"domain_controller","workstation"} for h in hosts.values())==7
    assert len(s["definition"]["directory"]["users"])==50


def test_help_is_available():
    s=make();assert "AD Range Studio" in execute(s,"ad-help")["output"]

def test_delegation_ticket_route():
    s=make("delegation");dc=dc_ip(s);cred=starter(s)
    execute(s,f"nxc ldap {dc} -u svc_sql -p '{cred['secret']}' --find-delegation")
    target=s['definition']['directory']['delegations'][0]['target']
    out=execute(s,f"impacket-getST {s['definition']['forest']}/svc_sql:{cred['secret']} -spn {target}")["output"]
    assert ".ccache" in out
    assert any(t["type"]=="ST" for t in s["tickets"])


def test_lateral_movement_route_is_solvable():
    s=make("lateral_movement");cred=starter(s)
    target=next(h for h in s['definition']['hosts'].values() if h['role'] not in {'domain_controller','workstation'})
    out=execute(s,f"evil-winrm -i {target['ip']} -u svc_sql -p '{cred['secret']}'")["output"]
    assert "Evil-WinRM" in out
    assert any(o['id']=='lateral_access' and o['completed'] for o in s['objectives'])
