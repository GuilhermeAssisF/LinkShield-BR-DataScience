from pathlib import Path
import io
import hashlib
import json
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from src.predicao import NOMES, NOMES_ANALISE, MAX_LOTE, MAX_URL, carregar_modelo, predizer, csv_seguro

ROOT=Path(__file__).resolve().parent
PUBLIC=ROOT/"results/publico"
st.set_page_config(page_title="LinkShield BR | Ciência de Dados",page_icon=str(ROOT/"assets/icon128.png"),layout="wide")
st.markdown("""<style>
[data-testid="stAppViewContainer"] {background:#0f131b;}
[data-testid="stSidebar"] {background:#171d29;}
[data-testid="stMetric"] {background:#171d29;border:1px solid #2b3444;border-radius:12px;padding:16px;}
h1,h2,h3 {letter-spacing:-0.025em;}
[data-testid="stMainBlockContainer"] {padding-top:2rem;}
[data-testid="stSidebar"] [role="radiogroup"] {gap:.35rem;}
</style>""",unsafe_allow_html=True)

@st.cache_data
def dados(nome):
    return pd.read_csv(PUBLIC/nome)

@st.cache_data
def resumo(fase):
    return json.loads((PUBLIC/f"resumo_etapa_{fase:02d}.json").read_text(encoding="utf-8"))

@st.cache_resource
def modelo(nome):
    return carregar_modelo(ROOT,nome)

def grafico(fig):
    fig.update_layout(template="plotly_dark",paper_bgcolor="#171d29",plot_bgcolor="#171d29",
                      margin=dict(l=12,r=16,t=35,b=12),legend_title_text="")
    st.plotly_chart(fig,use_container_width=True)

def nomes(df):
    d=df.copy()
    if "modelo" in d: d["Método"]=d["modelo"].map(NOMES)
    return d

def inteiro(x): return f"{x:,}".replace(",",".")

def porcento(x): return f"{100*x:.2f}%".replace(".",",")

def kpis(pares):
    for c,(label,value) in zip(st.columns(len(pares)),pares): c.metric(label,value)

def tabela(d):
    st.dataframe(d,hide_index=True,use_container_width=True)

def aviso():
    st.info("Protótipo acadêmico. Escores não calibrados; a classificação textual não comprova segurança ou fraude. A reserva externa tem rótulos institucionais presumidos e não representa toda a web.")

@st.cache_data
def final_json(nome):
    return json.loads((PUBLIC/"final"/nome).read_text(encoding="utf-8"))

@st.cache_data
def final_csv(nome):
    return pd.read_csv(PUBLIC/"final"/nome)

def nomes_final(df):
    d=df.copy()
    d["Método"]=[NOMES_ANALISE.get(("v2:" if v=="V2" else "")+n,n) for v,n in zip(d.versao,d.modelo)]
    return d

BASES={"uci_teste":"PhiUSIIL — teste original", "externo_reserva":"Reserva externa"}
METRICAS={"acuracia":"Acurácia","precisao":"Precisão","recall":"Recall","f1":"F1","fpr":"Falsos positivos","roc_auc":"ROC AUC","acuracia_balanceada":"Acurácia balanceada","average_precision":"Average Precision"}


def metrics_chart(d,cols):
    d=nomes(d)
    labels={"acuracia":"Acurácia","precisao":"Precisão","recall":"Recall","f1":"F1","fpr":"Falsos positivos","roc_auc":"ROC-AUC","average_precision":"Average Precision"}
    d=d.melt(id_vars=["Método"],value_vars=cols,var_name="Métrica",value_name="Valor")
    d["Métrica"]=d["Métrica"].map(labels)
    fig=px.bar(d,x="Método",y="Valor",color="Métrica",barmode="group",color_discrete_sequence=["#7398d4","#3ba66a","#d99521","#e05257"])
    fig.update_yaxes(tickformat=".0%",range=[0,1.03])
    grafico(fig)

st.sidebar.image(str(ROOT/"assets/icon128.png"),width=72)
st.sidebar.title("LinkShield BR")
st.sidebar.caption("Ciência de Dados • Inteligência e segurança")
pag=st.sidebar.radio("Navegação",["Visão geral","Exploração dos dados","Limpeza","Transformações","Modelagem","Resultados","Interpretabilidade","Analisador de URLs","Análise em lote","Sobre o projeto"])
st.sidebar.divider()
st.sidebar.caption("Resultados científicos • Modelo experimental • Sem acesso aos destinos das URLs")
s2,s3,s5,s6=[resumo(i) for i in (2,3,5,6)]
met=dados("metricas_teste.csv")
final=final_json("resumo_etapa_062d.json")
treino=final_json("resumo_etapa_062c.json")
met_final=nomes_final(pd.DataFrame(final["metricas"]))
if pag=="Visão geral":
    st.title("LinkShield BR | Intelligence")
    st.caption("Da heurística original à detecção de phishing por aprendizado de máquina")
    kpis([("URLs PhiUSIIL",inteiro(s3["registros_limpos"])),("URLs de teste",inteiro(sum(x["n"] for x in final["particoes"].values()))),("Métodos avaliados","12"),("Modelos ML","10")])
    st.subheader("Da V1 à V2: o desafio da generalização")
    d=met_final.query("base == 'externo_reserva' and modelo not in ['heuristica','hibrido_exploratorio']")
    fig=px.bar(d,x="modelo",y="acuracia_balanceada",color="versao",barmode="group",color_discrete_map={"V1":"#7398d4","V2":"#3ba66a"},labels={"modelo":"Algoritmo","acuracia_balanceada":"Acurácia balanceada"})
    fig.update_yaxes(tickformat=".0%",range=[0,1]); grafico(fig)
    st.write("Todos os cinco modelos V2 melhoraram a acurácia balanceada na reserva externa; a redução de falsos positivos veio acompanhada de menor recall. XGBoost V2 foi pré-selecionado no desenvolvimento; Random Forest V2 teve a maior acurácia balanceada observada na reserva, sem nova seleção.")
    st.caption("V1: PhiUSIIL. V2: desenvolvimento PhiUSIIL + diagnóstico externo + ampliação, com ponderação por origem, classe e domínio.")
    aviso()
elif pag=="Exploração dos dados":
    st.title("Exploração da base")
    kpis([("Original",inteiro(s2["dimensoes_bruto"][0])),("Limpa",inteiro(s3["registros_limpos"])),("Atributos",str(s3["dimensoes_atributos"][1]))])
    a=s3["particoes"]
    dist=pd.DataFrame([{"Partição":k,"Classe":cl,"URLs":v[key]} for k,v in a.items() for cl,key in [("Legítimas","legitimas"),("Phishing","phishing")]])
    grafico(px.bar(dist,x="Partição",y="URLs",color="Classe",barmode="stack",color_discrete_map={"Legítimas":"#3ba66a","Phishing":"#e05257"}))
    perfil=dados("perfil_atributos_desenvolvimento.csv")
    escolha=st.multiselect("Atributos (médias no desenvolvimento)",perfil.atributo.tolist(),default=["URLLength","DomainLength","comprimento_caminho"])
    d=perfil[perfil.atributo.isin(escolha)]
    if len(d):
        grafico(px.bar(d.melt(id_vars="atributo",var_name="Classe",value_name="Média"),x="atributo",y="Média",color="Classe",barmode="group"))
    tabela(d)
    st.caption("Médias agregadas; a base individual não é publicada. Atributos têm unidades e escalas diferentes.")
elif pag=="Limpeza":
    st.title("Qualidade e limpeza dos dados")
    kpis([("Duplicatas removidas",inteiro(s2["manifesto"]["duplicatas"])),("Alterações",inteiro(s2["alteracoes_registradas"])),("Outliers preservados",inteiro(s2["outliers_preservados"]))])
    q=dados("qualidade_antes_depois.csv").rename(columns={"Unnamed: 0":"Indicador"})
    tabela(q)
    st.subheader("Inconsistências corrigidas")
    d=q[(q["Indicador"]!="registros") & (q["antes"]>0)]
    grafico(px.bar(d.melt(id_vars="Indicador",value_vars=["antes","depois"],var_name="Etapa",value_name="Quantidade"),x="Quantidade",y="Indicador",color="Etapa",orientation="h",barmode="group"))
    st.write("Os valores extremos foram preservados porque podem conter sinais de fraude.")
elif pag=="Transformações":
    st.title("Transformação e engenharia de atributos")
    kpis([("A — Básico","4"),("B — Transformado","15"),("C — Expandido","43")])
    st.markdown("**Técnicas:** log1p para reduzir assimetria; padronização dentro dos folds quando aplicável; engenharia lexical; discretização e codificação binária.")
    schema=json.loads((ROOT/"src/feature_schema.json").read_text(encoding="utf-8"))
    grupo=st.selectbox("Conjunto",list(schema["sets"]))
    st.write("Atributos do conjunto selecionado")
    tabela(pd.DataFrame({"Atributo":schema["sets"][grupo]}))
    d=nomes(dados("baseline_cv.csv"))
    grafico(px.line(d,x="conjunto",y="ap_cv_media",color="Método",markers=True,labels={"conjunto":"Conjunto","ap_cv_media":"AP média CV"}))
    st.caption("Comparação das configurações iniciais por validação cruzada, não teste final.")
elif pag=="Modelagem":
    st.title("Modelagem e otimização")
    tab1,tab2=st.tabs(["V2 — treinamento final","V1 — otimização original"])
    with tab1:
        kpis([("Desenvolvimento",inteiro(treino["n_desenvolvimento"])),("Configurações",str(treino["configuracoes"])),("Folds avaliados",str(treino["folds_avaliados"]))])
        d=final_csv("configuracoes_v2_oof.csv")
        agg=d.groupby(["configuracao","origem"],as_index=False).acuracia_balanceada.mean()
        fig=px.bar(agg,x="configuracao",y="acuracia_balanceada",color="origem",barmode="group",labels={"acuracia_balanceada":"Acurácia balanceada média OOF","configuracao":"Abordagem"})
        fig.update_yaxes(tickformat=".0%",range=[0,1]); grafico(fig)
        n2=st.selectbox("Algoritmo V2",list(treino["modelos"]),format_func=NOMES.get)
        info2=treino["modelos"][n2]
        st.write("Configuração selecionada:",info2["configuracao"],"| Limiar:",f"{info2['limiar']:.6f}")
        tabela(d.query("modelo == @n2")[["configuracao","origem","recall","fpr","acuracia_balanceada","roc_auc","limiar"]])
        st.caption("OOF de desenvolvimento, usado para seleção e limiar; não é teste independente. Nenhum modelo atingiu as metas conjuntas nas duas origens.")
    with tab2:
        kpis([("Configurações",str(s5["configuracoes_avaliadas"])),("Folds avaliados",str(s5["folds_avaliados"])),("Modelos","5")])
        modelos=list(s5["modelos"])
        nome=st.selectbox("Modelo",modelos,format_func=NOMES.get)
        info=s5["modelos"][nome]
        kpis([("AP média CV",f"{info['ap_cv_media']:.5f}"),("Recall OOF",porcento(info["metricas_oof"]["recall"])),("Limiar congelado",f"{info['limiar']:.6f}")])
        st.json(info["parametros"])
        d=dados("configuracoes_cv.csv").query("modelo == @nome").sort_values("ap_cv_media",ascending=False)
        grafico(px.bar(d,x="config_id",y="ap_cv_media",color="etapa",hover_data=["conjunto","ap_cv_dp"]))
        tabela(d[["conjunto","etapa","ap_cv_media","ap_cv_dp","parametros"]])
        st.caption("OOF e busca de hiperparâmetros usam apenas o desenvolvimento. O teste não define os limiares.")
elif pag=="Resultados":
    st.title("Avaliação científica final")
    base=st.selectbox("Conjunto de teste",list(BASES),index=1,format_func=BASES.get)
    part=final["particoes"][base]
    kpis([("URLs",inteiro(part["n"])),("Legítimas presumidas" if base=="externo_reserva" else "Legítimas",inteiro(part["legitimas"])),("Phishing",inteiro(part["phishing"]))])
    base_df=met_final.query("base == @base")
    opcoes=base_df["Método"].tolist()
    selecao=st.multiselect("Métodos",opcoes,default=opcoes)
    d=base_df[base_df["Método"].isin(selecao)]
    medidas=st.multiselect("Métricas",list(METRICAS),default=["acuracia_balanceada","recall","fpr"],format_func=METRICAS.get)
    if d.empty: st.info("Selecione ao menos um método.")
    else:
        if medidas:
            graf=d.melt(id_vars="Método",value_vars=medidas,var_name="Métrica",value_name="Valor")
            graf["Métrica"]=graf["Métrica"].map(METRICAS)
            fig=px.bar(graf,x="Método",y="Valor",color="Métrica",barmode="group",color_discrete_sequence=["#7398d4","#3ba66a","#e05257"])
            fig.update_yaxes(tickformat=".0%",range=[0,1.03]); grafico(fig)
        tabela(d[["Método",*METRICAS]].rename(columns=METRICAS))
        n=st.selectbox("Matriz de confusão",selecao)
        r=d.set_index("Método").loc[n]
        fig=px.imshow([[int(r.vn),int(r.fp)],[int(r.fn),int(r.vp)]],x=["Legítima","Phishing"],y=["Legítima","Phishing"],text_auto=True,color_continuous_scale="Blues",labels={"x":"Predita","y":"Referência","color":"URLs"})
        grafico(fig)
        for arquivo,t,xlabel,ylabel in [("curvas_roc_final.csv","Curva ROC","FPR","Recall"),("curvas_pr_final.csv","Curva Precision–Recall","Recall","Precisão")]:
            with st.expander(t):
                c=nomes_final(final_csv(arquivo).query("base == @base")); c=c[c["Método"].isin(selecao)]
                fig=px.line(c,x="x",y="y",color="Método",labels={"x":xlabel,"y":ylabel})
                fig.update_xaxes(range=[0,1]); fig.update_yaxes(range=[0,1.02]); grafico(fig)
        st.download_button("Baixar métricas agregadas",d.to_csv(index=False).encode("utf-8-sig"),f"metricas_{base}.csv","text/csv")
    st.subheader("Comparação pareada V1 × V2")
    tabela(final_csv("comparacao_pareada_v1_v2.csv").query("base == @base").drop(columns="base"))
    st.caption("Falsos positivos evitados e fraudes perdidas são transições individuais, não diferenças de taxas.")
    with st.expander("Latência histórica — V1"):
        grafico(px.bar(nomes(dados("latencia_modelos.csv")),x="Método",y="media_ms",hover_data=["p95_ms"]))
        st.caption("Inclui extração e inferência. Não há medição equivalente para V2.")
    for lim in final["limitacoes"]: st.caption("• "+lim)
    aviso()
elif pag=="Interpretabilidade":
    st.title("Interpretabilidade e erros")
    audit=final_json("resumo_etapa_062b.json")
    st.subheader("Mudança de distribuição dos atributos")
    au=pd.DataFrame(audit["mudancas_maiores"])
    fig=px.bar(au.melt(id_vars="atributo",value_vars=["auc_uci","auc_externo"],var_name="Base",value_name="AUC"),x="AUC",y="atributo",color="Base",barmode="group",orientation="h")
    fig.add_vline(x=.5,line_dash="dash"); grafico(fig)
    st.caption("AUC univariada no desenvolvimento: associação, não causalidade. A direção pode inverter entre origens.")
    st.subheader("Erros segmentados no teste final")
    b=st.selectbox("Base",list(BASES),format_func=BASES.get)
    sg=nomes_final(pd.DataFrame(final["segmentos"]).query("base == @b"))
    f=st.selectbox("Método final",sg["Método"].unique())
    tabela(sg[sg["Método"]==f][["classe","segmento","n","erros","taxa_erro"]])
    st.caption("Classe 0: legítima presumida na reserva externa; classe 1: phishing.")
    st.subheader("Importância dos atributos — V1")
    n=st.selectbox("Modelo V1",list(s5["modelos"]),format_func=NOMES.get)
    qtd=st.slider("Quantidade de atributos",5,43,10)
    d=dados("importancia_atributos.csv").query("modelo == @n").nlargest(qtd,"importancia_media").sort_values("importancia_media")
    grafico(px.bar(d,x="importancia_media",y="atributo",orientation="h",error_x="importancia_dp"))
    st.caption("Importância por permutação descritiva no desenvolvimento; não é explicação causal nem contribuição individual.")
    st.subheader("Erros em comparação com a heurística")
    tabela(nomes(dados("comparacao_pareada.csv")).drop(columns="modelo"))
    seg=dados("erros_segmentados.csv")
    filtro=st.selectbox("Método para análise segmentada",list(NOMES),format_func=NOMES.get)
    tabela(seg.query("modelo == @filtro").drop(columns="modelo"))
    st.subheader("Fatores heurísticos mais frequentes")
    f=dados("heuristica_fatores_agregados.csv").nlargest(10,"ocorrencias").sort_values("ocorrencias")
    grafico(px.bar(f,x="ocorrencias",y="fator",orientation="h"))
    st.warning("Viés da base: URLs legítimas apresentam estruturas mais simples. Não generalizar os resultados para toda a internet.")
elif pag in ("Analisador de URLs","Análise em lote"):
    st.title(pag)
    st.caption("Análise textual offline: nenhum destino é aberto. No Streamlit hospedado, a entrada é processada no servidor; não envie URLs com senhas, tokens ou dados pessoais.")
    metodo=st.selectbox("Método de classificação",list(NOMES_ANALISE),index=list(NOMES_ANALISE).index("v2:xgboost"),format_func=NOMES_ANALISE.get)
    st.caption("XGBoost V2 foi pré-selecionado no desenvolvimento. A V1 e a heurística permanecem disponíveis como referências; nenhuma classificação garante segurança.")
    if pag=="Analisador de URLs":
        with st.form("url_form"):
            url=st.text_input("URL HTTP(S) completa",placeholder="https://example.test",max_chars=MAX_URL)
            go_=st.form_submit_button("Analisar URL",type="primary")
        if go_:
            try:
                r,a=predizer(ROOT,[url],metodo,modelo)
                row=r.iloc[0]
                if row.status!="ok": st.warning(row.motivo or "Classificação indisponível.")
                else:
                    st.metric("Classificação experimental",row.classificacao)
                    kpis([("Escore",f"{row.escore:.6f}"),("Limiar",f"{row.limiar:.6f}")])
                    st.caption("Escore heurístico: 0–100; modelos e híbrido: 0–1. Não é probabilidade calibrada.")
                if len(a):
                    with st.expander("Características extraídas"): tabela(a.T.reset_index().rename(columns={"index":"Atributo",0:"Valor"}))
            except Exception: st.error("Falha na análise. Verifique dependências e integridade do modelo.")
    else:
        st.write(f"CSV de até {MAX_LOTE} linhas e 2 MB, com coluna de URLs.")
        upload=st.file_uploader("Arquivo CSV",type=["csv"])
        if upload is not None:
            try:
                if upload.size>2*1024*1024: raise ValueError("Arquivo excede 2 MB.")
                raw=upload.getvalue()
                sep=st.selectbox("Separador",[",",";","\t"],format_func=lambda x:{"\t":"Tabulação",",":"Vírgula",";":"Ponto e vírgula"}[x])
                data=pd.read_csv(io.BytesIO(raw),sep=sep,dtype=str,keep_default_na=False,nrows=MAX_LOTE+1,encoding="utf-8-sig")
                if len(data)>MAX_LOTE or not len(data): raise ValueError("Quantidade de linhas inválida.")
                col=st.selectbox("Coluna com URLs",list(data.columns))
                chave=(hashlib.sha256(raw).hexdigest(),sep,col,metodo)
                if st.button("Processar lote",type="primary"):
                    r,_=predizer(ROOT,data[col].tolist(),metodo,modelo)
                    st.session_state["lote_resultado"]=(chave,r)
                if st.session_state.get("lote_resultado", (None,None))[0]==chave:
                    _,r=st.session_state["lote_resultado"]
                    st.caption(f"Lote processado — {NOMES_ANALISE[metodo]}")
                    kpis([("Total",str(len(r))),("Phishing",str((r.classificacao=="Phishing").sum())),("Indeterminadas",str((r.status!="ok").sum()))])
                    tabela(r)
                    st.download_button("Exportar resultados (sem URLs)",csv_seguro(r),"linkshield_resultados.csv","text/csv")
            except (ValueError,UnicodeError,pd.errors.ParserError) as exc: st.error("CSV inválido, vazio ou acima do limite. Verifique formato e tamanho.")
            except Exception: st.error("Não foi possível processar o lote.")
        else: st.session_state.pop("lote_resultado",None)
    aviso()
else:
    st.title("Sobre o projeto")
    st.write("LinkShield BR — análise comparativa de métodos heurísticos e Machine Learning na detecção de phishing.")
    st.markdown("**IFSULDEMINAS — Campus Machado** · Ciência de Dados · Prof. Dr. Emerson A. Carvalho")
    st.write("Esaú Paiva, Gabriel Marcelini, Guilherme Assis e Pierre Cauê.")
    st.markdown("[Dataset PhiUSIIL — UCI](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) · CC BY 4.0")
    st.write("Heurística original reutilizada sob licença MIT, com avisos de autoria preservados.")
    st.write("V1: 188.296 URLs de desenvolvimento. V2: 192.822 URLs de desenvolvimento. Avaliação final: 47.074 URLs PhiUSIIL e 2.400 URLs externas reservadas. O híbrido V1 é exploratório.")
    st.markdown("[PhishTank](https://phishtank.org/) · [Get.gov](https://get.gov/about/data/) · links e sitemaps institucionais (rótulos presumidos). Dados externos brutos não são publicados.")
    st.caption("V2: "+final["fingerprint_v2"])
    st.caption("Fingerprint dos experimentos: "+s5["fingerprint"])
    aviso()
