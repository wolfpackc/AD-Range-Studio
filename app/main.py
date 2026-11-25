from __future__ import annotations

import copy
import secrets
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .engine import execute, public_state
from .scenario_factory import DIFFICULTIES, INTENTS, build_demo_scenario, build_scenario
from .store import create_checkpoint, create_scenario_record, delete_scenario, get_scenario_record, init_db, list_checkpoints, list_scenarios, restore_checkpoint, save_state, update_meta

app=FastAPI(title="AD Range Studio",version="0.1.0")
STATIC_DIR=Path(__file__).resolve().parent/"static"
app.mount("/static",StaticFiles(directory=STATIC_DIR),name="static")

class ScenarioCreate(BaseModel):
    name:str=Field(default="New Active Directory Investigation",min_length=1,max_length=100)
    difficulty:str="intermediate";seed:str|None=None;intent:str="mixed";generation_mode:str="custom"
    domain_count:int=Field(default=1,ge=1,le=3);dc_count:int=Field(default=1,ge=1,le=6);server_count:int=Field(default=3,ge=0,le=16);workstation_count:int=Field(default=4,ge=0,le=24);user_count:int=Field(default=25,ge=8,le=200)
    duration_minutes:int=Field(default=60,ge=10,le=480);noise:str="normal";hints_enabled:bool=True;exam_mode:bool=False

class ScenarioImport(BaseModel):name:str;difficulty:str="intermediate";seed:str="IMPORTED";state:dict[str,Any]
class CommandRequest(BaseModel):command:str=Field(max_length=4000)
class NotesRequest(BaseModel):notes:str=Field(max_length=200_000)
class LayoutRequest(BaseModel):layout:dict[str,dict[str,float]]
class FindingRequest(BaseModel):title:str=Field(min_length=1,max_length=120);observation:str="";source:str="Manual finding";host:str|None=None
class CheckpointRequest(BaseModel):label:str="Manual checkpoint"
class RenameRequest(BaseModel):name:str=Field(min_length=1,max_length=100)

@app.on_event("startup")
def startup()->None:
    init_db()
    if not list_scenarios():
        seed="AD-DEMO-2026";state=build_demo_scenario(seed,"intermediate","ad_mixed");create_scenario_record("Operation Ticket Trail", "intermediate", seed, state)

@app.get("/")
def root()->FileResponse:return FileResponse(STATIC_DIR/"index.html")
@app.get("/guide.pdf")
def guide_pdf()->FileResponse:return FileResponse(Path(__file__).resolve().parent.parent/"AD_Range_Workflow_Guide.pdf",media_type="application/pdf",filename="AD_Range_Workflow_Guide.pdf")

@app.get("/api/health")
def health():return {"status":"ok","version":"0.1.0","product":"AD Range Studio"}
@app.get("/api/scenario-options")
def options():return {"difficulties":list(DIFFICULTIES),"intents":list(INTENTS),"max_domains":3,"max_dcs":6,"max_servers":16,"max_workstations":24,"max_users":200}
@app.get("/api/scenarios")
def scenarios():return list_scenarios()

@app.post("/api/scenarios")
def create(payload:ScenarioCreate):
    difficulty=payload.difficulty if payload.difficulty in DIFFICULTIES else "intermediate";intent=payload.intent if payload.intent in INTENTS else "mixed";seed=payload.seed or secrets.token_hex(4).upper();cfg=payload.model_dump();cfg["difficulty"]=difficulty;cfg["intent"]=intent
    return public_state(create_scenario_record(payload.name,difficulty,seed,build_scenario(seed,difficulty,cfg)))

@app.get("/api/scenarios/{scenario_id}")
def get_scenario(scenario_id:str):
    try:return public_state(get_scenario_record(scenario_id))
    except KeyError:raise HTTPException(404,"Scenario not found")
@app.post("/api/scenarios/{scenario_id}/command")
def command(scenario_id:str,payload:CommandRequest):
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    result=execute(r["state"],payload.command);completed=all(o.get("completed") for o in r["state"].get("objectives",[]));updated=save_state(scenario_id,r["state"],completed=completed);return {"result":result,"scenario":public_state(updated)}
@app.put("/api/scenarios/{scenario_id}/notes")
def notes(scenario_id:str,payload:NotesRequest):
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    r["state"]["notes"]=payload.notes;u=save_state(scenario_id,r["state"]);return {"updated_at":u["updated_at"]}
@app.put("/api/scenarios/{scenario_id}/layout")
def layout(scenario_id:str,payload:LayoutRequest):
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    r["state"]["knowledge"]["layout"]=payload.layout;u=save_state(scenario_id,r["state"]);return {"updated_at":u["updated_at"]}
@app.post("/api/scenarios/{scenario_id}/findings")
def finding(scenario_id:str,payload:FindingRequest):
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    f=payload.model_dump();r["state"].setdefault("findings",[]).append(f);u=save_state(scenario_id,r["state"]);return {"finding":f,"scenario":public_state(u)}
@app.post("/api/scenarios/{scenario_id}/reset")
def reset(scenario_id:str):
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    cfg=r["state"].get("scenario_info",{}).get("generator_config",{});u=save_state(scenario_id,build_scenario(r["seed"],r["difficulty"],cfg),completed=False);return public_state(u)
@app.post("/api/scenarios/{scenario_id}/duplicate")
def duplicate(scenario_id:str):
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    return public_state(create_scenario_record(r["name"]+" - Copy",r["difficulty"],r["seed"],copy.deepcopy(r["state"])))
@app.delete("/api/scenarios/{scenario_id}")
def delete(scenario_id:str):delete_scenario(scenario_id);return {"ok":True}
@app.put("/api/scenarios/{scenario_id}/rename")
def rename(scenario_id:str,payload:RenameRequest):update_meta(scenario_id,name=payload.name);return {"ok":True}
@app.get("/api/scenarios/{scenario_id}/checkpoints")
def cps(scenario_id:str):return list_checkpoints(scenario_id)
@app.post("/api/scenarios/{scenario_id}/checkpoints")
def cp(scenario_id:str,payload:CheckpointRequest):return create_checkpoint(scenario_id,payload.label)
@app.post("/api/scenarios/{scenario_id}/checkpoints/{checkpoint_id}/restore")
def restore(scenario_id:str,checkpoint_id:str):return public_state(restore_checkpoint(scenario_id,checkpoint_id))

@app.get("/api/scenarios/{scenario_id}/export")
def export(scenario_id:str):
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    return {"format":"ad-range-studio","version":1,"name":r["name"],"difficulty":r["difficulty"],"seed":r["seed"],"state":r["state"]}
@app.post("/api/scenarios/import")
def import_scenario(payload:ScenarioImport):
    state=copy.deepcopy(payload.state)
    if "forest" not in state.get("definition",{}):raise HTTPException(400,"Not an AD Range Studio scenario")
    return public_state(create_scenario_record(payload.name,payload.difficulty,payload.seed,state))

@app.get("/api/workflows")
def workflows():
    return {"flows":[
        {"id":"pentest","title":"AD Pentest Workflow","nodes":["Scope & network","Find DNS/DCs","Identify forest/domain","LDAP/SMB/RPC enumeration","Kerberos posture","Users, groups & SPNs","ACLs, sessions & trusts","Attack-path graph","Credentials & tickets","Lateral movement","Privilege path","Evidence & report"],"note":"A repeatable workflow; real engagements branch depending on access and authorization."},
        {"id":"kerberos","title":"Kerberos Authentication Flow","nodes":["User/host principal","AS-REQ","KDC / Authentication Service","TGT","TGS-REQ + SPN","KDC / Ticket Granting Service","Service ticket","Target service authorization"],"note":"A ticket proves authentication context; the target service still decides authorization."},
        {"id":"attackpath","title":"Attack-Path Reasoning","nodes":["Controlled principal","Group membership","ACL / delegation / session edge","Reachable computer or service","New credential/ticket context","Higher-privilege principal","Domain objective"],"note":"The graph represents relationships you have actually discovered, not the hidden scenario definition."},
        {"id":"decision","title":"Enumeration Decision Flow","nodes":["No credential?","Discover DC/domain","Enumerate usernames","Check preauth exposure","Obtain valid credential","Authenticated LDAP","SPNs / groups / ACLs / gMSA","BloodHound-style collection","Validate shortest path"],"note":"Use the least assumption-heavy enumeration path first and record evidence as knowledge changes."},
    ]}

@app.get("/api/docs")
def docs():
    return {"sections":[
        {"title":"Active Directory","body":"AD DS stores and publishes directory objects such as users, groups, computers and services. Domain controllers host the directory and commonly provide DNS, Kerberos and LDAP."},
        {"title":"Kerberos","body":"In a Windows domain, the KDC runs on domain controllers. A principal obtains a TGT, then requests service tickets for SPNs. Possessing a ticket does not automatically grant authorization to the target service."},
        {"title":"LDAP Enumeration","body":"Authenticated LDAP is central to mapping users, groups, computers, SPNs, ACLs, gMSAs, policies and trusts. NetExec and ldapsearch are represented as Kali-side clients in this simulator."},
        {"title":"AS-REP Training","body":"The range can include an account configured without Kerberos preauthentication. The simulator lets you identify it, request synthetic AS-REP material and perform a simulated offline crack."},
        {"title":"Kerberoasting Training","body":"User-backed SPNs can be enumerated and service tickets requested. The lab produces synthetic ticket material for offline training; no external systems are contacted."},
        {"title":"BloodHound-style Graph","body":"The AD Graph correlates membership, ACL, session, computer and service relationships so you can reason about privilege paths. Only discovered relationships are rendered."},
        {"title":"gMSA","body":"Group Managed Service Accounts can authorize selected principals to retrieve managed password material. The lab models the object, its SPN, authorized readers and a safe synthetic secret."},
        {"title":"Safe Scope","body":"The terminal is an emulator. Targets outside the generated 10.20.x.0/24 range are rejected and no arbitrary shell command is passed to the host operating system."},
    ]}

@app.get("/api/scenarios/{scenario_id}/report",response_class=PlainTextResponse)
def report(scenario_id:str)->str:
    try:r=get_scenario_record(scenario_id)
    except KeyError:raise HTTPException(404,"Scenario not found")
    s=r["state"];k=s["knowledge"]["directory"];lines=[f"# AD Range Studio Report - {r['name']}","",f"- Scope: `{s['definition']['network']}`",f"- Forest: `{s['definition']['forest']}`",f"- Difficulty: {r['difficulty']}","","## Objectives"]
    lines += [f"- [{'x' if o['completed'] else ' '}] {o['text']}" for o in s["objectives"]]
    lines += ["","## Directory knowledge",f"- Domains discovered: {len(k['domains'])}",f"- Users discovered: {len(k['users'])}",f"- Groups discovered: {len(k['groups'])}",f"- Computers discovered: {len(k['computers'])}",f"- SPNs discovered: {len(k['spns'])}",f"- ACL relationships: {len(k['acls'])}","","## Credentials / Tickets"]
    lines += [f"- `{c['account']}` ({c['type']}) - source: {c['source']}" for c in s["credentials"]] or ["- None"]
    lines += [f"- {t['type']} for `{t['account']}`" for t in s["tickets"]] or ["- No tickets recorded"]
    lines += ["","## Findings"]+[f"- **{f['title']}** - {f.get('observation','')}" for f in s["findings"]] or ["- None"]
    lines += ["","## Timeline"]+[f"- {t['time']} - {t['message']}" for t in s["timeline"]]
    return "\n".join(lines)
