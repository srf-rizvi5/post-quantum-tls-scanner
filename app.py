from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import time
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from pq_tls_scanner import HYBRID_GROUPS, CLASSICAL_GROUPS, clean_domain, probe, resolve

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
PQ = "Post-quantum (hybrid negotiated)"
CLASSICAL = "TLS 1.3, classical only"
REJECTED = "Rejected the TLS 1.3 probe"
EXCLUDED = "Excluded (no valid test)"
ORDER = [PQ, CLASSICAL, REJECTED]
PALETTE = {PQ: "#16A394", CLASSICAL: "#E7B85B", REJECTED: "#9AA4B2", EXCLUDED: "#D8DEE8"}

st.set_page_config(page_title="PQ-TLS Observatory", page_icon="🔐", layout="wide", initial_sidebar_state="expanded")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Manrope:wght@500;600;700;800&display=swap');
:root { --ink:#17243A; --muted:#66758A; --line:#E7ECF2; --teal:#16A394; }
html, body, [class*="css"] { font-family:'DM Sans',sans-serif; }
.stApp { background:#F5F7FA; color:var(--ink); }
.block-container { padding-top:2rem; padding-bottom:3rem; max-width:1440px; }
[data-testid="stSidebar"] { background:#111D31; }
[data-testid="stSidebar"] * { color:#EAF0F7 !important; }
[data-testid="stSidebar"] [data-testid="stRadio"] label { padding: .35rem .2rem; }
h1,h2,h3 { font-family:'Manrope',sans-serif; letter-spacing:-.035em; color:#17243A; }
.hero { background:linear-gradient(115deg,#14233B 0%,#1D3C58 58%,#146F72 100%); padding:2rem 2.2rem; border-radius:18px; color:white; margin-bottom:1.25rem; box-shadow:0 12px 30px rgba(24,45,70,.12); }
.hero h1 { color:white; font-size:2.15rem; margin:0 0 .35rem 0; }
.hero p { color:#D7E5EF; margin:0; font-size:1rem; }
.eyebrow { color:#8FE2D6; font-size:.72rem; font-weight:700; letter-spacing:.14em; text-transform:uppercase; margin-bottom:.6rem; }
.metric-card { background:white; border:1px solid #E8EDF3; border-radius:14px; padding:1rem 1.15rem; min-height:112px; box-shadow:0 2px 8px rgba(20,40,65,.025); }
.metric-label { color:#718096; font-size:.78rem; font-weight:600; text-transform:uppercase; letter-spacing:.06em; }
.metric-value { color:#17243A; font-family:'Manrope',sans-serif; font-size:1.8rem; font-weight:800; margin-top:.2rem; }
.metric-note { color:#8491A2; font-size:.75rem; margin-top:.15rem; }
.panel { background:white; border:1px solid #E8EDF3; border-radius:15px; padding:1.1rem 1.25rem; }
.small-muted { color:#758397; font-size:.85rem; }
div[data-testid="stDataFrame"] { border:1px solid #E8EDF3; border-radius:12px; }
.stButton>button { border-radius:9px; font-weight:600; }
div[data-testid="stAlert"] { border-radius:12px; }
footer {visibility:hidden;}
</style>
""", unsafe_allow_html=True)

@st.cache_data(show_spinner=False)
def load_results():
    files = {
        "home": [DATA / "results_pk_final.csv", DATA / "results_global_home.csv"],
        "hotspot": [DATA / "results_pk_hotspot.csv", DATA / "results_global_hotspot.csv"],
    }
    frames=[]
    for vantage, paths in files.items():
        for path in paths:
            if path.exists():
                df=pd.read_csv(path, dtype=str).fillna("")
                df["source_file"]=path.name
                frames.append(df)
    if not frames:
        return pd.DataFrame()
    all_df=pd.concat(frames, ignore_index=True)
    all_df["timestamp_utc"] = pd.to_datetime(all_df["timestamp_utc"], errors="coerce", utc=True)
    all_df=all_df.sort_values("timestamp_utc").drop_duplicates(["vantage","domain","probe"], keep="last")
    return all_df


def category_for(row):
    err=str(row.get("error", "") or "").lower()
    ip=str(row.get("ip", "") or "")
    if err == "dns_failure" or ip.startswith("127.") or ip == "0.0.0.0":
        return EXCLUDED
    group=str(row.get("negotiated_group", "") or "")
    version=str(row.get("tls_version", "") or "")
    success=str(row.get("success", "")).lower() == "true"
    if success and group and group != "<NULL>":
        return PQ if "MLKEM" in group.upper() else CLASSICAL
    if "timeout" in err or "refused" in err or "unreachable" in err:
        return EXCLUDED
    return REJECTED


def build_domains(df):
    if df.empty: return pd.DataFrame()
    hyb=df[df.probe=="hybrid"].copy()
    cla=df[df.probe=="classical"].copy()
    if hyb.empty: return pd.DataFrame()
    cla=cla.set_index(["vantage","domain"])
    rows=[]
    for _, h in hyb.iterrows():
        key=(h.vantage,h.domain)
        c=cla.loc[key] if key in cla.index else None
        if isinstance(c, pd.DataFrame): c=c.iloc[-1]
        ip=str(h.get("ip",""))
        provider=str(h.get("asn_org", "")).strip() or provider_from_ip(ip)
        rows.append({
            "vantage":h.vantage,"domain":h.domain,"ip":ip,"asn":h.get("asn",""),
            "provider":provider,"region":"Pakistan (.pk)" if h.domain.lower().endswith(".pk") else "Global",
            "sector":sector_for(h.domain),"category":category_for(h),
            "hybrid_group":h.get("negotiated_group",""),
            "classical_group":c.get("negotiated_group","") if c is not None else "",
            "hybrid_clienthello":pd.to_numeric(h.get("clienthello_bytes",""),errors="coerce"),
            "classical_clienthello":pd.to_numeric(c.get("clienthello_bytes",""),errors="coerce") if c is not None else float('nan'),
            "hybrid_ms":pd.to_numeric(h.get("handshake_ms",""),errors="coerce"),
            "classical_ms":pd.to_numeric(c.get("handshake_ms",""),errors="coerce") if c is not None else float('nan'),
            "error":h.get("error","")
        })
    return pd.DataFrame(rows)


def sector_for(domain):
    d=domain.lower()
    if d.endswith((".gov.pk",".gop.pk",".gos.pk",".gob.pk",".gok.pk",".gog.pk")): return "Government"
    if d.endswith(".edu.pk"): return "Education"
    if d.endswith(".pk"): return "Commercial / other (.pk)"
    return "Global (non-.pk)"


def provider_from_ip(ip):
    ranges={
        "Cloudflare":["104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","162.159.0.0/16","188.114.96.0/20","103.21.244.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","197.234.240.0/22","198.41.128.0/17","131.0.72.0/22","173.245.48.0/20"],
        "Google":["142.250.0.0/15","172.217.0.0/16","216.58.192.0/19","142.251.0.0/16"],
        "Amazon / AWS":["108.138.0.0/15","52.0.0.0/10","34.192.0.0/10","13.32.0.0/15"],
        "Shopify":["23.227.32.0/19"],
    }
    try: addr=ipaddress.ip_address(ip)
    except ValueError: return "Unknown"
    for name, nets in ranges.items():
        if any(addr in ipaddress.ip_network(n) for n in nets): return name
    return "Other / local hosting"


def metric(label, value, note=""):
    st.markdown(f'<div class="metric-card"><div class="metric-label">{label}</div><div class="metric-value">{value}</div><div class="metric-note">{note}</div></div>', unsafe_allow_html=True)


def pct(n,d): return (100*n/d) if d else 0


def chart_adoption(data, by, title):
    valid=data[data.category!=EXCLUDED].copy()
    if valid.empty: return
    tab=valid.groupby([by,"category"]).size().reset_index(name="sites")
    totals=valid.groupby(by).size().rename("total").reset_index()
    tab=tab.merge(totals,on=by)
    tab["share"]=100*tab.sites/tab.total
    fig=px.bar(tab,x="share",y=by,color="category",orientation="h",barmode="stack",text=tab.apply(lambda r:f'{r.share:.0f}%' if r.share>=7 else '',axis=1),
        color_discrete_map=PALETTE,category_orders={"category":ORDER},hover_data={"sites":True,"total":True,"share":":.1f"},title=title)
    fig.update_layout(height=max(330, 65*valid[by].nunique()+100),paper_bgcolor="white",plot_bgcolor="white",font_color="#34445A",legend_title_text="Result",margin=dict(l=10,r=20,t=55,b=20),xaxis_title="Share of valid sites (%)",yaxis_title="",xaxis=dict(range=[0,100],gridcolor="#EEF1F5"))
    fig.update_traces(textposition="inside")
    st.plotly_chart(fig,use_container_width=True,config={"displayModeBar":False})


def render_dashboard(dom):
    st.markdown('<div class="hero"><div class="eyebrow">Research dashboard · TLS 1.3</div><h1>Post-Quantum TLS Observatory</h1><p>Measuring hybrid key-exchange adoption across global and Pakistani websites.</p></div>',unsafe_allow_html=True)
    vantage=st.segmented_control("Dataset / vantage point",["Home network","Mobile hotspot"],default="Home network",key="dash_vantage")
    v="home" if vantage=="Home network" else "hotspot"
    d=dom[dom.vantage==v].copy()
    valid=d[d.category!=EXCLUDED]
    tls=d[d.category.isin([PQ,CLASSICAL])]
    pq_count=(valid.category==PQ).sum(); total=len(valid)
    a,b,c,e=st.columns(4)
    with a: metric("Domains scanned",f"{len(d):,}","Saved research dataset")
    with b: metric("Valid results",f"{total:,}",f"{len(d)-total:,} excluded")
    with c: metric("Post-quantum adoption",f"{pct(pq_count,total):.1f}%",f"{pq_count:,} sites negotiated hybrid")
    with e: metric("PQ among TLS 1.3",f"{pct(pq_count,len(tls)):.1f}%",f"{len(tls):,} completed TLS 1.3")
    st.write("")
    left,right=st.columns([1.35,1])
    with left:
        chart_adoption(d.assign(scope="All sites"),"scope","Overall scan outcome")
    with right:
        st.markdown('<div class="panel">',unsafe_allow_html=True)
        st.subheader("Key findings")
        st.markdown(f"**{pct(pq_count,total):.1f}%** of valid sites negotiated the hybrid post-quantum group.")
        st.markdown(f"**{(valid.category==CLASSICAL).sum():,}** sites used TLS 1.3 with classical key exchange only.")
        st.markdown(f"**{(valid.category==REJECTED).sum():,}** sites rejected the TLS 1.3 probe.")
        st.caption("Excluded results (such as DNS failures and unreachable hosts) are not included in adoption percentages.")
        st.markdown('</div>',unsafe_allow_html=True)
    st.subheader("Adoption by region and sector")
    x,y=st.columns(2)
    with x: chart_adoption(d,"region","By region")
    with y: chart_adoption(d,"sector","By sector")
    st.subheader("Hosting provider")
    provider=d[d.category!=EXCLUDED].groupby("provider").agg(sites=("domain","count"),pq_sites=("category",lambda x:(x==PQ).sum())).reset_index()
    provider["pq_share"]=100*provider.pq_sites/provider.sites
    provider=provider.sort_values("sites",ascending=False).head(15)
    if not provider.empty:
        fig=px.bar(provider.sort_values("pq_share"),x="pq_share",y="provider",orientation="h",color="pq_share",color_continuous_scale=["#E7B85B","#16A394"],hover_data=["sites","pq_sites"],labels={"pq_share":"Post-quantum adoption (%)","provider":"Hosting provider"})
        fig.update_layout(height=470,paper_bgcolor="white",plot_bgcolor="white",margin=dict(l=10,r=10,t=20,b=20),coloraxis_showscale=False,xaxis=dict(range=[0,100],gridcolor="#EEF1F5"))
        st.plotly_chart(fig,use_container_width=True,config={"displayModeBar":False})
    st.subheader("Handshake size overhead")
    paired=d.dropna(subset=["hybrid_clienthello","classical_clienthello"])
    if not paired.empty:
        extra=paired.hybrid_clienthello-paired.classical_clienthello
        q1,q2,q3=st.columns(3)
        with q1: metric("Median hybrid ClientHello",f"{paired.hybrid_clienthello.median():,.0f} B")
        with q2: metric("Median classical ClientHello",f"{paired.classical_clienthello.median():,.0f} B")
        with q3: metric("Median added bytes",f"{extra.median():,.0f} B","Hybrid minus classical")
    st.caption("Source: the project's saved CSV scan results. Provider labels use recorded ASN organisation where available; otherwise the original analysis heuristic is used.")


def render_results(dom):
    st.title("Scan results explorer")
    st.caption("Explore the saved measurements from the completed research scans. No network scan is triggered on this page.")
    d=dom.copy()
    c1,c2,c3=st.columns(3)
    with c1: vantage=st.selectbox("Vantage point",["All","home","hotspot"])
    with c2: category=st.selectbox("Outcome",["All",PQ,CLASSICAL,REJECTED,EXCLUDED])
    with c3: search=st.text_input("Find a domain",placeholder="e.g. example.pk")
    if vantage!="All": d=d[d.vantage==vantage]
    if category!="All": d=d[d.category==category]
    if search: d=d[d.domain.str.contains(search.strip(),case=False,na=False)]
    st.write(f"**{len(d):,}** matching domain records")
    show=d[["vantage","domain","category","hybrid_group","classical_group","provider","hybrid_clienthello","classical_clienthello","error"]].rename(columns={"vantage":"Vantage","domain":"Domain","category":"Result","hybrid_group":"Hybrid group","classical_group":"Classical group","provider":"Hosting provider","hybrid_clienthello":"Hybrid ClientHello (B)","classical_clienthello":"Classical ClientHello (B)","error":"Probe note"})
    st.dataframe(show,use_container_width=True,hide_index=True,height=520)
    st.download_button("Download filtered CSV",d.to_csv(index=False).encode("utf-8"),file_name="pq_tls_filtered_results.csv",mime="text/csv")


def openssl_status():
    binary=shutil.which("openssl")
    if not binary: return None,"OpenSSL was not found on this server."
    try:
        p=subprocess.run([binary,"version"],capture_output=True,text=True,timeout=5)
        version=(p.stdout or p.stderr).strip()
    except Exception as exc: return None,f"Could not check OpenSSL: {exc}"
    m=re.search(r"OpenSSL\s+(\d+)\.(\d+)",version)
    if not m or (int(m.group(1)),int(m.group(2)))<(3,5):
        return binary,f"{version}. OpenSSL 3.5 or newer is required for the ML-KEM hybrid group."
    return binary,version


def render_live_scanner():
    st.title("Live TLS scanner")
    st.caption("Run a small, handshake-only check against domains you are authorised to test. This is separate from the saved research dataset.")
    st.warning("The full Tranco / .pk survey is never run from this page. Live scans are capped at 10 domains per run, use a delay between domains, and send TLS handshakes only—not HTTP requests or page content.")
    binary,version=openssl_status()
    if binary and "required" not in version:
        st.success(f"Scanner runtime: {version}")
    else:
        st.error(version or "OpenSSL is unavailable.")
        st.info("The dashboard and saved results work without live-scan support. To enable live scans on deployment, provide OpenSSL 3.5+ with ML-KEM support.")
    domains_text=st.text_area("Domains to scan (one per line)",placeholder="example.com\nexample.pk",height=130,disabled=not (binary and "required" not in version))
    col1,col2=st.columns([1,2])
    with col1: limit=st.selectbox("Maximum domains",[1,3,5,10],index=2,disabled=not (binary and "required" not in version))
    with col2: st.caption("Each domain receives one hybrid probe and one classical baseline probe. A short pause is applied between domains.")
    confirm=st.checkbox("I have permission to test these websites and understand this sends TLS handshake probes.",disabled=not (binary and "required" not in version))
    run=st.button("Run limited scan",type="primary",disabled=not (binary and "required" not in version) or not confirm)
    if run:
        raw=[]
        for line in domains_text.splitlines():
            if line.strip() and not line.strip().startswith("#"):
                d=clean_domain(line)
                if d and d not in raw: raw.append(d)
        valid=[]
        for d in raw:
            try:
                ascii_domain=d.encode("idna").decode("ascii")
                if len(ascii_domain)<=253 and re.fullmatch(r"(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*",ascii_domain): valid.append(ascii_domain)
            except UnicodeError: pass
        if not valid:
            st.error("Enter at least one valid domain name.")
            return
        if len(valid)>limit:
            st.error(f"You entered {len(valid)} domains. The selected limit is {limit}; reduce the list before scanning.")
            return
        results=[]
        progress=st.progress(0,text="Preparing probes…")
        status=st.empty()
        for i,domain in enumerate(valid,1):
            status.write(f"Checking **{domain}** ({i}/{len(valid)})")
            ip=resolve(domain)
            if ip:
                hybrid=probe(binary,domain,HYBRID_GROUPS,12)
                classical=probe(binary,domain,CLASSICAL_GROUPS,12)
            else:
                hybrid={"success":False,"tls_version":"","negotiated_group":"","clienthello_bytes":"","handshake_ms":"","error":"dns_failure"}
                classical=hybrid.copy()
            group=hybrid.get("negotiated_group","")
            if hybrid.get("success") and "MLKEM" in group.upper(): outcome=PQ
            elif hybrid.get("success"): outcome=CLASSICAL
            elif hybrid.get("error")=="dns_failure": outcome=EXCLUDED
            else: outcome=REJECTED
            results.append({"domain":domain,"ip":ip or "","result":outcome,"hybrid_group":group,"classical_group":classical.get("negotiated_group",""),"hybrid_clienthello_bytes":hybrid.get("clienthello_bytes",""),"classical_clienthello_bytes":classical.get("clienthello_bytes",""),"hybrid_process_time_ms":hybrid.get("handshake_ms",""),"classical_process_time_ms":classical.get("handshake_ms",""),"error":hybrid.get("error","")})
            progress.progress(i/len(valid),text=f"Completed {i} of {len(valid)}")
            if i<len(valid): time.sleep(1.0)
        status.success("Limited scan completed.")
        out=pd.DataFrame(results)
        st.dataframe(out,use_container_width=True,hide_index=True)
        st.download_button("Download live scan CSV",out.to_csv(index=False).encode("utf-8"),file_name="pq_tls_live_scan.csv",mime="text/csv")
        st.caption("Live probe process time includes OpenSSL process startup and is not directly comparable to the report's tshark ClientHello-to-ServerHello timing measurements.")


def render_methodology():
    st.title("Methodology & project notes")
    st.markdown("""
    ### What the scanner measures
    The project probes each website with TLS 1.3 in two modes: a hybrid offer (`X25519MLKEM768:X25519`) and a classical-only baseline (`X25519`). It records the selected key-exchange group, ClientHello size, connection / handshake measurements, and outcome.

    ### Result categories
    - **Post-quantum:** the server negotiated `X25519MLKEM768`.
    - **TLS 1.3, classical only:** the server negotiated `X25519`.
    - **Rejected the TLS 1.3 probe:** the TLS 1.3 probe did not complete successfully.
    - **Excluded:** DNS failure, unreachable host, or a local/loopback address.

    ### Scope and safety
    The research scanner completes TLS handshakes only. It does not request web pages, log in, or test vulnerabilities. The live scanner is a separate demonstration feature with a hard cap of 10 domains per run.

    ### Dataset provenance
    The dashboard reads the four CSV files generated by the completed home-network and mobile-hotspot scans. It does not re-run the 1,926-domain survey. Adoption percentages exclude records classified as excluded, matching the report's approach.
    """)
    st.info("Research summary: 1,786 valid home-network results; 68.5% negotiated the hybrid group. The report identifies a median ClientHello increase of 1,186 bytes and no reliable handshake-time slowdown in the small live-site timing sample.")


df=load_results()
if df.empty:
    st.error("No result CSV files were found in the data/ folder. Check that the four supplied datasets are included in the repository.")
    st.stop()
dom=build_domains(df)

with st.sidebar:
    st.markdown("<div style='padding:.5rem 0 1.2rem 0'><div style='font-size:.72rem;letter-spacing:.14em;color:#8FE2D6;font-weight:700'>PQ-TLS OBSERVATORY</div><div style='font-family:Manrope;font-size:1.25rem;font-weight:800;color:white'>Research Console</div><div style='color:#AAB8C9;font-size:.78rem;margin-top:.25rem'>Post-quantum adoption survey</div></div>",unsafe_allow_html=True)
    page=st.radio("NAVIGATION",["Dashboard","Results explorer","Live scanner","Methodology"],label_visibility="collapsed")
    st.divider()
    st.markdown("<div style='font-size:.75rem;color:#AAB8C9'>DATASET</div>",unsafe_allow_html=True)
    st.markdown(f"<div style='font-size:1.25rem;font-weight:700;color:white'>{len(dom):,} domain records</div><div style='font-size:.75rem;color:#AAB8C9'>Home + mobile hotspot</div>",unsafe_allow_html=True)
    st.markdown("<div style='font-size:.72rem;color:#7F91A8;margin-top:1.5rem'>Computer Networks Project<br/>Post-Quantum TLS Adoption Survey</div>",unsafe_allow_html=True)

if page=="Dashboard": render_dashboard(dom)
elif page=="Results explorer": render_results(dom)
elif page=="Live scanner": render_live_scanner()
else: render_methodology()
