from dataclasses import dataclass, field, asdict
# Version of the JSON report shape (summary()/recon output), independent of
# the tool version: bump only when fields are removed or change meaning.
SCHEMA_VERSION="1.0"
SEV_W={"critical":25,"high":15,"medium":8,"low":3,"info":1}
@dataclass
class Finding:
    id:str; title:str; severity:str; module:str; target:str; evidence:str=""; recommendation:str=""; poc:str=""
    def to_dict(self): return asdict(self)
@dataclass
class TargetContext:
    url:str; status:int=0; headers:dict=field(default_factory=dict); body:str=""; cookies:list=field(default_factory=list)
    forms:list=field(default_factory=list); links:list=field(default_factory=list); scripts:list=field(default_factory=list)
    js_bodies:dict=field(default_factory=dict); exposed:dict=field(default_factory=dict); tls:dict=field(default_factory=dict)
    tech:list=field(default_factory=list); resources:list=field(default_factory=list)
    security_txt:dict|None=None; robots:dict|None=None; cors_probes:list=field(default_factory=list)
    pages:list=field(default_factory=list); endpoints:list=field(default_factory=list)
    tech_details:list=field(default_factory=list); crawl:dict=field(default_factory=dict)
def score(findings):
    return max(0,100-sum(SEV_W.get(f.severity,1) for f in findings))
def grade(s): return "A" if s>=90 else "B" if s>=75 else "C" if s>=60 else "D" if s>=40 else "F"
