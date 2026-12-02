from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, KeepTogether, Flowable
from reportlab.pdfbase.ttfonts import TTFont

OUT = Path(__file__).resolve().parent.parent / "AD_Range_Workflow_Guide.pdf"

NAVY = colors.HexColor("#0B1220")
PANEL = colors.HexColor("#132033")
BLUE = colors.HexColor("#4F8EDC")
GREEN = colors.HexColor("#45B36B")
PURPLE = colors.HexColor("#8C6BC0")
ORANGE = colors.HexColor("#D99A43")
TEXT = colors.HexColor("#162234")
MUTED = colors.HexColor("#5C6B7A")
LIGHT = colors.HexColor("#EEF3F8")
LINE = colors.HexColor("#CBD6E2")

class FlowChart(Flowable):
    def __init__(self, nodes, width=170*mm, height=62*mm, columns=4, accent=BLUE):
        super().__init__()
        self.nodes = nodes
        self.width = width
        rows = (len(nodes)+columns-1)//columns
        min_height = rows*20*mm + max(0, rows-1)*9*mm + 7*mm
        self.height = max(height, min_height)
        self.columns = columns
        self.accent = accent
    def wrap(self, availWidth, availHeight):
        return min(self.width, availWidth), self.height
    def draw(self):
        c = self.canv
        w = self._availWidth if hasattr(self, '_availWidth') else self.width
        w = self.width
        cols = self.columns
        rows = (len(self.nodes)+cols-1)//cols
        gapx, gapy = 6*mm, 9*mm
        boxw = (w - gapx*(cols-1))/cols
        boxh = 20*mm
        coords=[]
        for i,node in enumerate(self.nodes):
            r=i//cols; col=i%cols
            # snake layout for easier arrows
            if r%2==1:
                col=cols-1-col
            x=col*(boxw+gapx)
            y=self.height - (r+1)*boxh - r*gapy - 3*mm
            coords.append((x,y))
        # arrows first
        c.setStrokeColor(colors.HexColor("#8AA0B5")); c.setLineWidth(1.2)
        for i in range(len(coords)-1):
            x1,y1=coords[i];x2,y2=coords[i+1]
            if abs(y1-y2)<2*mm:
                sx=x1+boxw; sy=y1+boxh/2; ex=x2; ey=y2+boxh/2
                if ex<sx: sx=x1;ex=x2+boxw
            else:
                sx=x1+boxw/2;sy=y1;ex=x2+boxw/2;ey=y2+boxh
            c.line(sx,sy,ex,ey)
            # simple arrow head
            import math
            ang=math.atan2(ey-sy,ex-sx)
            ah=3.5
            for da in (2.55,-2.55):
                c.line(ex,ey,ex-ah*math.cos(ang+da),ey-ah*math.sin(ang+da))
        for i,(node,(x,y)) in enumerate(zip(self.nodes,coords)):
            fill = [colors.HexColor("#EAF3FF"), colors.HexColor("#ECF8F0"), colors.HexColor("#F5EEFB"), colors.HexColor("#FFF4E5")][i%4]
            border = [BLUE,GREEN,PURPLE,ORANGE][i%4]
            c.setFillColor(fill);c.setStrokeColor(border);c.roundRect(x,y,boxw,boxh,4*mm,fill=1,stroke=1)
            c.setFillColor(TEXT);c.setFont("Helvetica-Bold",8.5)
            words=node.split(); lines=[]; line=""
            for word in words:
                test=(line+" "+word).strip()
                if c.stringWidth(test,"Helvetica-Bold",8.5)>boxw-8*mm and line:
                    lines.append(line);line=word
                else: line=test
            if line:lines.append(line)
            total=len(lines)*10
            ty=y+boxh/2+total/2-8
            for line in lines[:3]:
                c.drawCentredString(x+boxw/2,ty,line);ty-=10


def header_footer(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(LINE);canvas.line(18*mm,14*mm,192*mm,14*mm)
    canvas.setFont("Helvetica",7.5);canvas.setFillColor(MUTED)
    canvas.drawString(18*mm,9*mm,"AD Range Studio - Workflow Guide - isolated training environment")
    canvas.drawRightString(192*mm,9*mm,f"Page {doc.page}")
    canvas.restoreState()

styles=getSampleStyleSheet()
styles.add(ParagraphStyle(name="TitleAD", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=28, leading=32, textColor=NAVY, spaceAfter=8))
styles.add(ParagraphStyle(name="SubAD", parent=styles["Normal"], fontSize=12, leading=17, textColor=MUTED, spaceAfter=12))
styles.add(ParagraphStyle(name="H1AD", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=NAVY, spaceBefore=2, spaceAfter=9))
styles.add(ParagraphStyle(name="H2AD", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=BLUE, spaceBefore=6, spaceAfter=4))
styles.add(ParagraphStyle(name="BodyAD", parent=styles["BodyText"], fontSize=9.6, leading=14, textColor=TEXT, spaceAfter=6))
styles.add(ParagraphStyle(name="SmallAD", parent=styles["BodyText"], fontSize=8.1, leading=11.5, textColor=MUTED, spaceAfter=4))
styles.add(ParagraphStyle(name="CalloutAD", parent=styles["BodyText"], fontSize=9.2, leading=13, textColor=TEXT, leftIndent=8*mm, rightIndent=8*mm, borderColor=LINE, borderWidth=.8, borderPadding=8, backColor=LIGHT, spaceBefore=5, spaceAfter=8))

story=[]
story += [Spacer(1,16*mm),Paragraph("Active Directory Pentest Workflows",styles["TitleAD"]),Paragraph("Quick visual guide for AD Range Studio",styles["SubAD"]),Spacer(1,8*mm),
          Paragraph("Purpose",styles["H1AD"]),Paragraph("This short guide explains the mental model used by the simulator: discover the environment, enumerate directory relationships, understand Kerberos, reason about privilege paths, validate access, and document evidence. The examples are designed for the isolated AD Range Studio lab, not for systems outside an authorized scope.",styles["BodyAD"]),
          Paragraph("Core rule",styles["H2AD"]),Paragraph("Authentication and authorization are separate. Discovering a credential or obtaining a Kerberos ticket changes your authentication context; the target resource still decides what that identity is allowed to do.",styles["CalloutAD"]),
          Paragraph("What the application tracks",styles["H2AD"]),Paragraph("Domains, DCs, users, groups, computers, SPNs, ACLs, gMSAs, trusts, sessions, credentials and tickets are stored as stateful objects. The graph shows only relationships you have actually discovered.",styles["BodyAD"]),
          Spacer(1,12*mm),Paragraph("Recommended use: keep the Workflows tab open when learning; switch to Blind or Certification mode once the sequence feels familiar.",styles["SmallAD"]),PageBreak()]

story += [Paragraph("1. Overall AD pentest workflow",styles["H1AD"]),
          FlowChart(["Confirm scope","Discover DNS and DCs","Identify forest/domain","Enumerate LDAP/SMB/RPC","Review Kerberos posture","Map users/groups/SPNs","Map ACLs/sessions/trusts","Build attack-path graph","Validate credentials/tickets","Lateral access checks","Privilege-path validation","Evidence and report"],columns=3,height=93*mm),Spacer(1,4*mm),
          Paragraph("Start broad and reduce uncertainty. Network discovery tells you where AD services are; directory enumeration tells you what the identity model looks like. Only after you understand principals, groups, services and relationships should you prioritize a path.",styles["BodyAD"]),
          Paragraph("A professional workflow is iterative: each new credential, ticket, session or ACL edge should send you back to the graph to ask what has become reachable now.",styles["CalloutAD"]),PageBreak()]

story += [Paragraph("2. Kerberos: ticket flow",styles["H1AD"]),
          FlowChart(["User or host principal","AS-REQ","KDC Authentication Service","TGT","TGS-REQ + target SPN","KDC Ticket Granting Service","Service ticket","Target service authorization"],columns=4,height=62*mm,accent=PURPLE),Spacer(1,5*mm),
          Paragraph("The domain controller hosts the KDC. After initial authentication, the client receives a Ticket Granting Ticket (TGT). The TGT is then used to request a service ticket for a Service Principal Name (SPN).",styles["BodyAD"]),
          Paragraph("Training connections",styles["H2AD"]),
          Paragraph("AS-REP training focuses on accounts for which Kerberos preauthentication is not required. Kerberoasting training focuses on user-backed service accounts with SPNs. In AD Range Studio, both produce synthetic material for an offline simulator so the workflow can be practiced without touching a real target.",styles["BodyAD"]),
          Paragraph("Remember: a TGT or service ticket is not the same thing as Domain Admin. It proves a particular identity/context and is useful only where that context is accepted and authorized.",styles["CalloutAD"]),PageBreak()]

story += [Paragraph("3. Attack-path reasoning",styles["H1AD"]),
          FlowChart(["Controlled principal","Group membership","ACL / delegation / session edge","Reachable computer or service","New credential or ticket context","Higher-privilege principal","Domain objective"],columns=4,height=62*mm,accent=GREEN),Spacer(1,4*mm),
          Paragraph("Think in edges, not in isolated vulnerabilities. A low-privilege account may be useful because it belongs to a group; that group may control another group; a session may exist on a computer; or an ACL may grant a specific modification right. BloodHound-style analysis turns those relationships into paths.",styles["BodyAD"]),
          Paragraph("For every edge, ask three questions: Is it actually discovered? Does my current identity satisfy the prerequisites? What new capability does it create if validated?",styles["CalloutAD"]),
          Paragraph("The simulator deliberately includes dead ends and incomplete information. The shortest-looking graph path is not automatically the most practical path.",styles["BodyAD"]),PageBreak()]

story += [Paragraph("4. Enumeration decision flow",styles["H1AD"]),
          FlowChart(["No credential yet","Find DC/domain","Enumerate account names","Check Kerberos exposure","Obtain valid low-priv credential","Authenticated LDAP","SPNs, groups, ACLs, gMSA, trusts","BloodHound-style collection","Validate the shortest practical path"],columns=3,height=75*mm,accent=ORANGE),Spacer(1,4*mm),
          Paragraph("Without credentials, focus on discovering the directory boundary and any intentionally exposed training condition. Once you have a valid domain identity, authenticated LDAP becomes the main source of structured information.",styles["BodyAD"]),
          Paragraph("Do not jump directly from 'I have a username/password' to lateral movement. First learn what the identity belongs to, where it is allowed to authenticate, which services it owns, which ACLs affect it, and whether it can retrieve special secrets such as a gMSA managed password.",styles["CalloutAD"]),PageBreak()]

story += [Paragraph("5. Kali-side tool map and quick checklist",styles["H1AD"])]
data=[
    ["Phase","Simulator tools","Question to answer"],
    ["Network/DC discovery","nmap, ping","Where are DNS, Kerberos, LDAP and SMB?"],
    ["Directory enumeration","nxc ldap, ldapsearch","What users, groups, computers and policies exist?"],
    ["Kerberos posture","GetNPUsers, GetUserSPNs, getTGT, klist","Which accounts/SPNs/tickets change my context?"],
    ["Relationship mapping","bloodhound-ce-python, nxc LDAP modules","Which memberships, ACLs, sessions and delegation edges matter?"],
    ["Access validation","nxc smb/winrm, evil-winrm simulator","Where is a discovered identity actually authorized?"],
    ["Documentation","Graph, Notes, Timeline, Findings","Can I prove how each conclusion was reached?"],
]
t=Table(data,colWidths=[38*mm,57*mm,78*mm],repeatRows=1)
t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),NAVY),('TEXTCOLOR',(0,0),(-1,0),colors.white),('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('FONTNAME',(0,1),(-1,-1),'Helvetica'),('FONTSIZE',(0,0),(-1,-1),8),('LEADING',(0,0),(-1,-1),11),('VALIGN',(0,0),(-1,-1),'TOP'),('GRID',(0,0),(-1,-1),.5,LINE),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,LIGHT]),('LEFTPADDING',(0,0),(-1,-1),5),('RIGHTPADDING',(0,0),(-1,-1),5),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
story += [t,Spacer(1,8*mm),Paragraph("Fast checklist",styles["H2AD"]),Paragraph("1) Scope recorded. 2) DC/domain confirmed. 3) Users/groups/computers enumerated. 4) SPNs and Kerberos posture reviewed. 5) ACLs, sessions, gMSAs, delegation and trusts considered. 6) Credentials/tickets validated only where needed. 7) Graph updated. 8) Evidence and findings recorded.",styles["BodyAD"]),
          Paragraph("References",styles["H2AD"]),Paragraph("Microsoft Learn: Active Directory Domain Services overview; Kerberos authentication overview. Kali Linux Tools: NetExec, Impacket, BloodHound CE. NetExec Wiki: LDAP queries, group enumeration, Kerberos authentication and DACL reading. These references inform the simulator's terminology and workflow; the application itself is a safe behavioral model.",styles["SmallAD"])]

doc=SimpleDocTemplate(str(OUT),pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,topMargin=18*mm,bottomMargin=18*mm,title="Active Directory Pentest Workflows - AD Range Studio")
doc.build(story,onFirstPage=header_footer,onLaterPages=header_footer)
print(OUT)
