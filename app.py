import os, time
from io import BytesIO
from datetime import datetime
import joblib
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from url_features import extract_features, explain_url

st.set_page_config(page_title="CyberShield AI", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');
.stApp{background:radial-gradient(ellipse at 15% 0%,#14294b 0%,#080e1d 42%,#060914 100%);color:#EAF3FF;font-family:Inter,sans-serif}
[data-testid="stSidebar"]{background:linear-gradient(180deg,#0C172B,#080E1B);border-right:1px solid #1C3454}
[data-testid="stSidebar"] *{color:#D9E9FF}
.block-container{padding-top:1.6rem;max-width:1440px}
h1,h2,h3{font-family:'Space Grotesk',sans-serif!important;letter-spacing:-.035em}
.hero{padding:30px 34px;border:1px solid #24496B;border-radius:22px;background:linear-gradient(115deg,rgba(17,42,76,.96),rgba(11,23,43,.94) 60%,rgba(15,43,68,.85));box-shadow:0 18px 70px #0005}
.eyebrow{color:#55DFF6;font-size:11px;font-weight:800;letter-spacing:.2em}
.hero h1{font-size:clamp(32px,4vw,50px);margin:10px 0;color:#F3F8FF}
.hero p{color:#AFC4E2;max-width:680px}
.pill{display:inline-block;border:1px solid #1B765F;background:#1b765f22;color:#67E7B8;padding:7px 12px;border-radius:99px;font-size:10px;font-weight:800;letter-spacing:.13em}
.metric{background:linear-gradient(145deg,#112038,#0A1323);border:1px solid #1C3556;border-radius:16px;padding:18px 20px;min-height:108px}
.metric-label{color:#8EA7C9;font-size:10px;font-weight:800;letter-spacing:.13em}
.metric-value{color:#F0F7FF;font-family:'Space Grotesk';font-size:30px;font-weight:700;margin-top:8px}
.kicker{color:#4DDCF4;font-size:10px;font-weight:800;letter-spacing:.17em;margin:22px 0 9px}
.scanbox{background:linear-gradient(140deg,#0e213bf2,#091222f2);border:1px solid #2A5577;border-radius:20px;padding:22px}
div.stButton>button,div.stDownloadButton>button{border-radius:10px;border:1px solid #2F9EBB;background:linear-gradient(100deg,#176CBA,#167F9B);color:white;font-weight:800;min-height:43px}
div.stButton>button:hover,div.stDownloadButton>button:hover{border-color:#5CEBFF;color:white;box-shadow:0 0 22px #35d9f533}
.stTextInput input{background:#091426!important;border:1px solid #294967!important;color:#EAF6FF!important;border-radius:10px!important}
[data-testid="stDataFrame"]{border:1px solid #1D3555;border-radius:12px}
footer{visibility:hidden}
</style>
""", unsafe_allow_html=True)

WORDS = {
"English": ["Overview","URL Scanner","Analytics","Scan History","About","Analyze URL","Paste a URL to analyze — do not open it","Total scans","High-risk flags","Lower-risk results","Average risk","No scans yet. Analyze a URL to populate your dashboard.","Download PDF report","Clear session history"],
"Hindi": ["अवलोकन","URL स्कैनर","विश्लेषण","स्कैन इतिहास","जानकारी","URL विश्लेषण करें","विश्लेषण के लिए URL डालें — इसे खोलें नहीं","कुल स्कैन","उच्च जोखिम","कम जोखिम","औसत जोखिम","अभी कोई स्कैन नहीं है।","PDF रिपोर्ट डाउनलोड करें","स्कैन इतिहास साफ़ करें"],
"Odia": ["ସାରାଂଶ","URL ସ୍କାନର୍","ବିଶ୍ଳେଷଣ","ସ୍କାନ୍ ଇତିହାସ","ପରିଚୟ","URL ବିଶ୍ଳେଷଣ","ବିଶ୍ଳେଷଣ ପାଇଁ URL ଦିଅନ୍ତୁ — ଖୋଲନ୍ତୁ ନାହିଁ","ମୋଟ ସ୍କାନ୍","ଉଚ୍ଚ ବିପଦ","କମ୍ ବିପଦ","ହାରାହାରି ବିପଦ","ଏପର୍ଯ୍ୟନ୍ତ କୌଣସି ସ୍କାନ୍ ନାହିଁ।","PDF ରିପୋର୍ଟ ଡାଉନଲୋଡ୍","ସ୍କାନ୍ ଇତିହାସ ସଫା କରନ୍ତୁ"]
}
if "history" not in st.session_state: st.session_state.history=[]
if "latest" not in st.session_state: st.session_state.latest=None

with st.sidebar:
    st.markdown("## 🛡️ CyberShield **AI**")
    st.caption("THREAT INTELLIGENCE PLATFORM")
    lang=st.selectbox("🌐 Language / भाषा / ଭାଷା",["English","Hindi","Odia"])
    w=WORDS[lang]
    st.markdown("---")
    page=st.radio("NAVIGATION",[w[0],w[1],w[2],w[3],w[4]])
    st.markdown("---")
    st.markdown("<span class='pill'>● SYSTEM READY</span>",unsafe_allow_html=True)
    st.caption("Local URL analysis • Submitted links are not opened")

model_path="model/phishing_model.pkl"
if not os.path.exists(model_path):
    st.error("Model not found. Run `python train_model.py` from your project folder.")
    st.stop()
model=joblib.load(model_path)

def classify(score):
    if score>=65: return "HIGH RISK","#FF5577"
    if score>=35: return "MODERATE RISK","#FFBD59"
    return "LOWER RISK","#48DDB0"

def gauge(score):
    label,color=classify(score)
    fig=go.Figure(go.Indicator(mode="gauge+number",value=score,
        number={"suffix":"/100","font":{"size":42,"color":"#EAF5FF"}},
        title={"text":label,"font":{"size":13,"color":color}},
        gauge={"axis":{"range":[0,100],"tickcolor":"#8298B8"},
        "bar":{"color":color,"thickness":.22},"bgcolor":"rgba(0,0,0,0)","borderwidth":0,
        "steps":[{"range":[0,35],"color":"#123B3B"},{"range":[35,65],"color":"#46371F"},{"range":[65,100],"color":"#482333"}]}))
    fig.update_layout(height=260,margin=dict(l=20,r=20,t=55,b=10),paper_bgcolor="rgba(0,0,0,0)",font_color="#EAF5FF")
    return fig

def pdf_report(rec):
    out=BytesIO()
    doc=SimpleDocTemplate(out,pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,topMargin=18*mm,bottomMargin=18*mm)
    styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CS",parent=styles["Title"],textColor=colors.HexColor("#12365A"),fontSize=22))
    styles.add(ParagraphStyle(name="CSBody",parent=styles["BodyText"],fontSize=9,leading=14))
    safe_url=rec["url"].replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
    story=[Paragraph("CYBERSHIELD AI",styles["CS"]),Paragraph("URL SECURITY ANALYSIS REPORT • Educational prototype",styles["Normal"]),Spacer(1,12),
    Paragraph("<b>Scanned:</b> "+rec["time"],styles["CSBody"]),Spacer(1,8),
    Paragraph("<b>Submitted URL</b><br/>"+safe_url,styles["CSBody"]),Spacer(1,10),
    Paragraph(f"<b>Model-estimated risk: {rec['risk']}/100 — {rec['label']}</b>",styles["CSBody"]),Spacer(1,12),
    Paragraph("Analysis signals",styles["Heading3"])]
    rows=[["Signal / observation"]]+[[x] for x in rec["reasons"]]
    table=Table(rows,colWidths=[170*mm])
    table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#DCEBFA")),("TEXTCOLOR",(0,0),(-1,0),colors.HexColor("#12365A")),("GRID",(0,0),(-1,-1),.4,colors.HexColor("#CBD6E2")),("PADDING",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"TOP")]))
    story += [table,Spacer(1,14),Paragraph("Important limitation",styles["Heading3"]),
    Paragraph("This score is a model estimate, not a guarantee. The starter model uses synthetic demonstration data unless replaced with a properly sourced and evaluated dataset. A low score does not prove a website is safe. Verify important links through the organisation's official website or app.",styles["CSBody"])]
    doc.build(story)
    return out.getvalue()

def run_analysis(url):
    feats=extract_features(url)
    probability=float(model.predict_proba(pd.DataFrame([feats]))[0][1])
    score=round(probability*100)
    label,_=classify(score)
    rec={"time":datetime.now().strftime("%Y-%m-%d %H:%M:%S"),"url":url,"risk":score,"label":label,"reasons":explain_url(url,feats)}
    st.session_state.history.insert(0,rec)
    st.session_state.history=st.session_state.history[:100]
    st.session_state.latest=rec
    return rec

def show_result(rec):
    a,b=st.columns([.9,1.1])
    with a: st.plotly_chart(gauge(rec["risk"]),use_container_width=True,config={"displayModeBar":False})
    with b:
        st.markdown("<div class='kicker'>WHY THIS URL WAS FLAGGED</div>",unsafe_allow_html=True)
        st.markdown("**"+rec["label"]+"**")
        for reason in rec["reasons"]: st.markdown("- "+reason)
        st.markdown("<div class='kicker'>SECURITY RECOMMENDATION</div>",unsafe_allow_html=True)
        st.info("Check the exact domain spelling. Avoid unexpected login or payment links. Verify through the organisation's official website or app.")
    st.download_button("📄  "+w[12],pdf_report(rec),f"CyberShield_Report_{datetime.now():%Y%m%d_%H%M%S}.pdf","application/pdf",use_container_width=True)

def scanner():
    st.markdown("<div class='kicker'>INTELLIGENT URL SCANNER</div>",unsafe_allow_html=True)
    st.markdown("<div class='scanbox'>",unsafe_allow_html=True)
    url=st.text_input("URL",placeholder=w[6],label_visibility="collapsed")
    clicked=st.button("⚡  "+w[5],use_container_width=True)
    st.markdown("<p style='color:#8EA4C5;font-size:11px'>🔒 This app analyzes the text of the URL and does not visit or open it.</p></div>",unsafe_allow_html=True)
    if clicked:
        if not url.strip(): st.warning("Please enter a URL.")
        elif len(url.strip())>2048: st.warning("URL is too long.")
        else:
            bar=st.progress(0,text="Initializing analysis...")
            status=st.empty()
            for n,msg in [(20,"Extracting URL features..."),(45,"Inspecting domain and path signals..."),(72,"Running machine-learning model..."),(92,"Preparing risk assessment...")]:
                status.caption("◈ "+msg); bar.progress(n,text=msg); time.sleep(.18)
            rec=run_analysis(url.strip())
            bar.progress(100,text="Analysis complete"); status.empty()
            st.success("Analysis complete.")
            show_result(rec)

if page==w[0]:
    st.markdown(f"""<div class="hero"><div class="eyebrow">AI-POWERED • URL THREAT ANALYSIS</div>
    <h1>Cyber defense,<br><span style="color:#43DDF5">made intelligent.</span></h1>
    <p>Analyze suspicious links with machine learning and understandable risk signals.</p>
    <span class="pill">● SYSTEM ONLINE</span></div>""",unsafe_allow_html=True)
    hist=st.session_state.history
    total=len(hist); high=sum(x["risk"]>=65 for x in hist); low=sum(x["risk"]<35 for x in hist)
    avg=round(sum(x["risk"] for x in hist)/total) if total else 0
    st.markdown("<div class='kicker'>SESSION INTELLIGENCE</div>",unsafe_allow_html=True)
    cols=st.columns(4)
    for c,l,v in zip(cols,[w[7],w[8],w[9],w[10]],[total,high,low,f"{avg}/100"]):
        c.markdown(f"<div class='metric'><div class='metric-label'>{l}</div><div class='metric-value'>{v}</div></div>",unsafe_allow_html=True)
    st.markdown("<div class='kicker'>QUICK SCAN</div>",unsafe_allow_html=True)
    url=st.text_input("Quick scan URL",placeholder=w[6],key="quick_url")
    if st.button("⚡  "+w[5],use_container_width=True):
        if url.strip():
            with st.spinner("Analyzing URL signals..."):
                time.sleep(.3); rec=run_analysis(url.strip())
            st.rerun()
        else: st.warning("Please enter a URL.")
    if st.session_state.latest:
        st.markdown("<div class='kicker'>LATEST ANALYSIS</div>",unsafe_allow_html=True); show_result(st.session_state.latest)
    if hist:
        st.markdown("<div class='kicker'>RECENT SCANS</div>",unsafe_allow_html=True)
        st.dataframe(pd.DataFrame([{"Time":x["time"],"URL":x["url"],"Risk":x["risk"],"Classification":x["label"]} for x in hist[:6]]),use_container_width=True,hide_index=True)
    else: st.info(w[11])

elif page==w[1]:
    st.title("🔎 "+w[1]); st.caption("Inspect URL characteristics without visiting the submitted website."); scanner()

elif page==w[2]:
    st.title("📊 "+w[2]); hist=st.session_state.history
    if not hist: st.info(w[11])
    else:
        df=pd.DataFrame(hist); c1,c2=st.columns(2)
        with c1:
            counts=df["label"].value_counts().reset_index(); counts.columns=["Classification","Scans"]
            fig=px.pie(counts,names="Classification",values="Scans",hole=.65,title="Risk classification distribution",color_discrete_sequence=["#FF5577","#FFBD59","#48DDB0"])
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)",font_color="#DCEBFF"); st.plotly_chart(fig,use_container_width=True)
        with c2:
            fig=px.histogram(df,x="risk",nbins=10,title="Model-estimated risk score distribution",labels={"risk":"Risk score"})
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)",plot_bgcolor="rgba(0,0,0,0)",font_color="#DCEBFF"); fig.update_traces(marker_color="#35D9F5"); st.plotly_chart(fig,use_container_width=True)
        st.caption("Charts summarize this browser session only; they are not global threat statistics.")

elif page==w[3]:
    st.title("🕘 "+w[3]); hist=st.session_state.history
    if hist:
        df=pd.DataFrame([{"Time":x["time"],"URL":x["url"],"Risk":x["risk"],"Classification":x["label"]} for x in hist])
        st.dataframe(df,use_container_width=True,hide_index=True)
        st.download_button("⬇️ Export CSV",df.to_csv(index=False).encode("utf-8"),"cybershield_history.csv","text/csv")
        if st.session_state.latest: st.download_button("📄 Download latest PDF",pdf_report(st.session_state.latest),"CyberShield_latest_report.pdf","application/pdf")
        if st.button("🗑️ "+w[13]):
            st.session_state.history=[]; st.session_state.latest=None; st.rerun()
    else: st.info(w[11])

else:
    st.title("🛡️ About CyberShield AI")
    st.markdown("""<div class='hero'><div class='eyebrow'>STUDENT CYBERSECURITY PROJECT</div>
    <h2>Detect the Threat Before You Trust.</h2>
    <p>CyberShield AI extracts URL characteristics and uses a Random Forest model to estimate phishing risk.</p>
    <h3>Capabilities</h3><ul><li>Machine-learning URL classification</li><li>Explainable caution signals</li><li>Session analytics and scan history</li><li>PDF reports and multilingual interface labels</li></ul>
    <h3>Limitations</h3><p>The starter model uses synthetic demonstration examples unless replaced with a properly sourced, labelled dataset. A low score does not prove a site is safe. This prototype is not a production security product.</p></div>""",unsafe_allow_html=True)

st.markdown("<hr><div style='text-align:center;color:#647D9E;font-size:10px;letter-spacing:.12em'>CYBERSHIELD AI • STUDENT PROJECT • STAY ALERT. STAY SECURE.</div>",unsafe_allow_html=True)
