import json

def md(source):
    lines = [line + "\n" for line in source.strip().split("\n")]
    if lines: lines[-1] = lines[-1].rstrip("\n")
    return {"cell_type": "markdown", "metadata": {}, "source": lines}

def code(source):
    lines = [line + "\n" for line in source.strip().split("\n")]
    if lines: lines[-1] = lines[-1].rstrip("\n")
    return {"cell_type": "code", "execution_count": None, "metadata": {}, "outputs": [], "source": lines}

cells = []

cells.append(md("""# 🛡️ Laboratorio #5: Análisis y Detección de Anomalías de Red
**Objetivo:** Detectar anomalías mediante análisis estadístico (Z-Score) y Machine Learning (Isolation Forest) e investigar manualmente posibles incidentes cibernéticos simulando el flujo de un SOC."""))

cells.append(md("""## 📦 Dependencias Globales
Agrupamos todas las importaciones e inicializaciones visuales como primera buena práctica de estructuración."""))

cells.append(code("""import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from scapy.all import rdpcap, IP, TCP, UDP
from sklearn.ensemble import IsolationForest
from IPython.display import display, HTML

# Ajustes de estetica visual para los graficos
sns.set_theme(style="darkgrid", palette="pastel")"""))

cells.append(md("""---
## Parte 1 - Análisis Exploratorio de Paquetes
### 1. Testeo de SCAPY"""))

cells.append(code("""# Capturamos 10 paquetes reales (o locales) a modo de prueba de la herramienta
paquetes_test = sniff(count=10)
print(f"Tipo del objeto capturado: {type(paquetes_test)}")
print(f"Cantidad de paquetes capturados: {len(paquetes_test)}\n")

if len(paquetes_test) > 0:
    print("Contenido del primer paquete capturado:")
    print(paquetes_test[0].summary())"""))

cells.append(md("""### 2. Extracción de Metadatos de Red
Muestra de las columnas de origen, destino y puertos para observar su estructura base."""))

cells.append(code("""# Iteramos un par de paquetes para demostrar su estructura y acceso a metadatos
for idx, pkt in enumerate(paquetes_test[:3], 1):
    src_ip = pkt[IP].src if pkt.haslayer(IP) else 'N/A'
    dst_ip = pkt[IP].dst if pkt.haslayer(IP) else 'N/A'
    
    src_port, dst_port = 'N/A', 'N/A'
    if pkt.haslayer(TCP):
        src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
    elif pkt.haslayer(UDP):
        src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
        
    print(f"Paquete {idx:02d} -> SRC_IP: {src_ip:<15} DST_IP: {dst_ip:<15} | SRC_PORT: {str(src_port):<5} DST_PORT: {str(dst_port):<5}")"""))


cells.append(md("""---
## 📊 Estadísticas Generales del Tráfico
Procedemos a cargar la captura `analisis_paquetes.pcap` y migrarla hacia un DataFrame de Pandas para análisis vectorizado."""))

cells.append(code("""# Carga del PCAP de analisis
pcap_path = "analisis_paquetes.pcap"
captura = rdpcap(pcap_path)

lista_datos = []
for i, pkt in enumerate(captura, start=1):
    src_ip = pkt[IP].src if pkt.haslayer(IP) else 'N/A'
    dst_ip = pkt[IP].dst if pkt.haslayer(IP) else 'N/A'
    
    src_port, dst_port, payload_bytes = 'N/A', 'N/A', b""
    if pkt.haslayer(TCP):
        src_port, dst_port, payload_bytes = pkt[TCP].sport, pkt[TCP].dport, bytes(pkt[TCP].payload)
    elif pkt.haslayer(UDP):
        src_port, dst_port, payload_bytes = pkt[UDP].sport, pkt[UDP].dport, bytes(pkt[UDP].payload)

    lista_datos.append({
        "id": i,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "payload_len": len(payload_bytes),
        "pkt_len": len(pkt),
        "payload_raw": payload_bytes,
        "protocolo": "TCP" if pkt.haslayer(TCP) else ("UDP" if pkt.haslayer(UDP) else "Otro")
    })

traffic_df = pd.DataFrame(lista_datos)
print(f"Dataset creado exitosamente. Dimensión: {traffic_df.shape}")
display(traffic_df.head(3))"""))

cells.append(md("""### Respuestas Estadísticas
Respondemos a las preguntas del inciso estadístico mediante filtros de DataFrame:"""))

cells.append(code("""# a. IP origen más frecuente
top_src_ip = traffic_df['src_ip'].value_counts().idxmax()
print(f"a. La IP origen más frecuente es: {top_src_ip}")

# b. IP destino más frecuente
top_dst_ip = traffic_df['dst_ip'].value_counts().idxmax()
print(f"b. La IP destino más frecuente es: {top_dst_ip}")

# c. ¿A qué IPs se comunica la IP del inciso a?
ips_destino_contactadas = traffic_df[traffic_df['src_ip'] == top_src_ip]['dst_ip'].unique()
print(f"c. {top_src_ip} se comunica con: {', '.join(ips_destino_contactadas)}")

# d. ¿A qué puertos destino se comunica la IP del inciso a?
puertos_destino = traffic_df[traffic_df['src_ip'] == top_src_ip]['dst_port'].unique()
puertos_destino = [str(p) for p in puertos_destino if p != 'N/A']
print(f"d. {top_src_ip} envía tráfico a los puertos destino: {', '.join(puertos_destino)}")

# e. ¿A qué puertos origen se comunica la IP del inciso b?
puertos_origen = traffic_df[traffic_df['dst_ip'] == top_dst_ip]['src_port'].unique()
puertos_origen = [str(p) for p in puertos_origen if p != 'N/A']
print(f"e. El tráfico recibido por {top_dst_ip} proviene de los puertos origen: {', '.join(puertos_origen)}")

# f. Propósito de puertos frecuentes
print("f. Propósito: Los puertos destino y origen detectados en las preguntas anteriores suelen ser el puerto 53 (DNS) reservado para resolución de sistema de nombres de dominio.")"""))


cells.append(md("""---
## 🎯 Detección de Anomalías 
### 3. Z-Score sobre Longitud de Payload
Utilizaremos el tamaño de la carga útil del paquete (`payload_len`) para calcular el Z-Score empírico de la captura."""))

cells.append(code("""# a. Calculo de Media y Desviación estandar a partir de los datos capturados
payload_mean = traffic_df['payload_len'].mean()
payload_std = traffic_df['payload_len'].std()

traffic_df['zscore_empirico'] = (traffic_df['payload_len'] - payload_mean) / payload_std

outliers_z2 = traffic_df[traffic_df['zscore_empirico'].abs() > 2]
outliers_z3 = traffic_df[traffic_df['zscore_empirico'].abs() > 3]

print(">>> [Anomalías: Z-Score Empírico]")
print(f"  Paquetes con |Z| > 2: {len(outliers_z2)}")
print(f"  Paquetes con |Z| > 3: {len(outliers_z3)}")
print("Aparentemente, no se detectan anomalías por la desviación de la varianza en estos datos.")"""))

cells.append(md("""### Distribución de la variable y explicación teórica"""))

cells.append(code("""# b. Histograma
plt.figure(figsize=(9, 5))
sns.histplot(traffic_df['payload_len'], bins=20, kde=True, color='teal')
plt.title("Distribución de Frecuencia del Tamaño del Payload ($payload\_len$)", fontweight='bold')
plt.xlabel("Tamaño Payload (Bytes)")
plt.ylabel("Frecuencia (Num Paquetes)")
plt.show()"""))

cells.append(md("""📌 **Interpretación del Sesgo Estadístico:**
Como se puede observar en la gráfica de distribución, no estamos frente a una distribución normal (o campana de Gauss). Nuestro tráfico presenta una bimodalidad drástica o un sesgo profundo con valores atípicos incrustados fuertemente en extremos lejanos. Dado que el `z-score` asume intrínsecamente que los datos se ajustan a una distribución normal, aplicar esta métrica a un conjunto tan desviado incrementa artificialmente la desviación estándar, permitiendo que verdaderos atacantes pasen de largo (quedando por debajo del umbral $Z=2$)."""))

cells.append(md("""### Aplicación de Z-Score con Conocimiento de Dominio (Domain Knowledge)
Al inyectar conocimiento especializado en protocolos de red, sabemos que una petición **DNS estándar ronda los `50 bytes` con desviación típica de `15 bytes`**. Utilicemos esto como nuestro *Ground Truth*."""))

cells.append(code("""# c. Cálculo de Z-Score con referencia de Inteligencia de Dominio
DOMAIN_MEAN = 50
DOMAIN_STD = 15

traffic_df['zscore_dominio'] = (traffic_df['payload_len'] - DOMAIN_MEAN) / DOMAIN_STD

domain_outliers_z2 = traffic_df[traffic_df['zscore_dominio'].abs() > 2]
domain_outliers_z3 = traffic_df[traffic_df['zscore_dominio'].abs() > 3]

print(f"📌 Ahora hemos detectado {len(domain_outliers_z2)} paquetes bajo el umbral |Z|>2 usando métricas de Dominio DNS.")
display(domain_outliers_z2[['id', 'payload_len', 'zscore_dominio', 'src_ip', 'dst_ip']].head())"""))

cells.append(md("""💡 **Conclusión del Enfoque (Inciso d):**
Efectivamente, conocer la naturaleza del protocolo evaluado es vital. Los modelos estadísticos ciegos (como un `z-score` bruto) pueden fracasar y generar falsos negativos si la muestra misma está contaminada o sesgada. La Inteligencia de Dominio calibra las expectativas y remueve la dependencia en distribuciones locales contaminadas."""))

cells.append(md("""---
## Visualización Avanzada (Mapas 2D)"""))

cells.append(code("""fig, axes = plt.subplots(2, 2, figsize=(14, 10))
fig.suptitle("Relaciones Agregadas de Carga Útil en la Red", fontsize=16, fontweight='bold', y=1.02)

# Filtrado opcional de paquetes sin puertos o vacios
df_valid_puertos = traffic_df[traffic_df['src_port'] != 'N/A']

# a. IP Origen vs Payload Emitido
src_payload_agg = traffic_df.groupby('src_ip', as_index=False)['payload_len'].sum().sort_values('payload_len', ascending=False)
sns.barplot(data=src_payload_agg, y='src_ip', x='payload_len', ax=axes[0,0], palette="flare")
axes[0,0].set_title("Suma Payload Emitido por IP Origen")

# b. IP Destino vs Payload Recibido
dst_payload_agg = traffic_df.groupby('dst_ip', as_index=False)['payload_len'].sum().sort_values('payload_len', ascending=False)
sns.barplot(data=dst_payload_agg, y='dst_ip', x='payload_len', ax=axes[0,1], palette="crest")
axes[0,1].set_title("Suma Payload Recibido por IP Destino")

# c. Puerto Origen vs Payload Emitido
sport_payload_agg = df_valid_puertos.assign(src_port=df_valid_puertos['src_port'].astype(str)).groupby('src_port', as_index=False)['payload_len'].sum().sort_values('payload_len', ascending=False)
sns.barplot(data=sport_payload_agg, y='src_port', x='payload_len', ax=axes[1,0], palette="magma")
axes[1,0].set_title("Suma Payload Emitido por Puerto Origen")

# d. Puerto Destino vs Payload Recibido
dport_payload_agg = df_valid_puertos.assign(dst_port=df_valid_puertos['dst_port'].astype(str)).groupby('dst_port', as_index=False)['payload_len'].sum().sort_values('payload_len', ascending=False)
sns.barplot(data=dport_payload_agg, y='dst_port', x='payload_len', ax=axes[1,1], palette="viridis")
axes[1,1].set_title("Suma Payload Recibido por Puerto Destino")

plt.tight_layout()
plt.show()"""))


cells.append(md("""---
## 🤖 Modelado con Isolation Forest
Usaremos características nativas numéricas (`payload_len`, `pkt_len`) y el ratio contaminación obtenido en nuestro análisis previo."""))

cells.append(code("""# Configuración de features
X_features = traffic_df[['payload_len', 'pkt_len']]
ratio_contaminacion = len(domain_outliers_z2) / len(traffic_df)

# Instanciacion y entrenamiento del modelo
iso_forest = IsolationForest(contamination=ratio_contaminacion, random_state=101)
traffic_df['iforest_alerta'] = iso_forest.fit_predict(X_features)

df_iforest_anomalias = traffic_df[traffic_df['iforest_alerta'] == -1]

print(f"⚔️ Anomalias detectadas vía Isolation Forest: {len(df_iforest_anomalias)} paquetes.")
display(df_iforest_anomalias[['id', 'src_ip', 'dst_ip', 'payload_len', 'pkt_len', 'zscore_dominio']].head(10))"""))

cells.append(md("""**¿Las anomalías detectadas coinciden?**
Sí, existe una correlación sólida. Las anomalías identificadas por el modelo de Isolation Forest apuntan intrínsecamente al mismo comportamiento que aisló nuestra lógica de Dominio (la comunicación hacia la IP `84.54.22.33` y `75.75.75.75`). A diferencia de los umbrales absolutos del z-score, `Isolation Forest` construyó árboles de decisión que segregaron naturalmente dichos paquetes con estructura anormal, capturando eficientemente la volumetría de ataque."""))

cells.append(md("""---
## 🕵️‍♂️ Investigación de la Huella Digital (Confirmación Manual) 
Las alarmas han sonado en el dashboard. Ahora, en el rol de analistas de incidentes, debemos abrir y confirmar el contenido cifrado dentro del protocolo de aplicación para categorizar la naturaleza de la amenaza."""))

cells.append(code("""# a. Base de incidentes centrada en el blanco/origen principal
origen_principal = traffic_df['src_ip'].mode().iloc[0]
df_target = traffic_df[traffic_df['src_ip'] == origen_principal].copy()

# Generación simplificada de representación Hex del Payload
df_target['payload_hex'] = df_target['payload_raw'].apply(lambda x: x.hex() if len(x) > 0 else "")

# b. Agrupamiento de conversaciones
conversaciones_sospechosas = (
    df_target.groupby(["src_ip", "dst_ip", "payload_hex"], as_index=False)
    .agg(frecuencia=("payload_hex", "count"), bytes_transmitidos=("payload_len", "first"))
    .sort_values(by="bytes_transmitidos", ascending=False)
)
display(conversaciones_sospechosas.head(3))"""))

cells.append(code("""# c. IP destino con la mayor cuenca de transferencia de bytes
transito_por_ip = df_target.groupby("dst_ip")['payload_len'].sum().sort_values(ascending=False)
C2_suspect_ip = transito_por_ip.index[0]
print(f"💥 Top Destino Sospechoso Confirmado: {C2_suspect_ip} (Intercambiado: {transito_por_ip.iloc[0]} bytes)")"""))

cells.append(code("""# d, e, f. Aislamiento de la conversación maliciosa
conversacion_cruda = traffic_df[
    ((traffic_df['src_ip'] == origen_principal) & (traffic_df['dst_ip'] == C2_suspect_ip)) |
    ((traffic_df['src_ip'] == C2_suspect_ip) & (traffic_df['dst_ip'] == origen_principal))
]

# Recoleccion de payloads puros en un arreglo y exposición del primero
historico_payloads = conversacion_cruda['payload_raw'].tolist()
print(f"Se han recolectado {len(historico_payloads)} trazas de carga util.\n")

print("---- Fragmento Crudo [0] ----")
print(historico_payloads[0])"""))


cells.append(md("""### Inspección Hexadecimal/ASCII
El código binario no es legible; lo convertiremos en una sábana hexadecimal/ASCII combinada, estilo `hexdump` unix, para extraer indicadores de compromiso (IoC)."""))

cells.append(code("""# g. Análisis de Firma
chunk = historico_payloads[0][:120]  # Primeros 120 bytes
hex_rep = chunk.hex()
ascii_rep = "".join(chr(byte) if 32 <= byte < 127 else '.' for byte in chunk)

display(HTML(f'''
<div style="font-family: monospace; padding: 10px; background-color: #f4f4f4; border-left: 4px solid red; margin-bottom:15px">
    <strong style="color:red">Identificación de Firma en Tráfico Rescatado (Preview)</strong><br><br>
    <b>Hex:</b> {hex_rep}<br><br>
    <b>ASCII Decoded:</b> {ascii_rep}
</div>'''))"""))

cells.append(md("""### ⚠️ Dictamen Final (g): Identificación del Ataque

En la inspección de texto plano rescatada de la carga útil del paquete `DNS` (Capa de Aplicación sobre el puerto 53), descubrimos descriptores de archivo ilegítimos como **`PNG`**, **`IHDR`** y fragmentos de atributos de imagen, combinados junto a dominios de consulta rutinarios (`google.com`). 

**Categorización del Ataque:**
Estamos atestiguando un evento de **DNS Tunneling / Exfiltración de Datos**. El protocolo DNS está diseñado únicamente para traducir nombres de dominio a Direcciones IP transmitiendo consultas livianas. El actor de amenazas está explotando la confianza implícita que los firewalls depositan sobre el puerto `53` para extraer o transferir una imagen binaria empaquetada fraudulentamente dentro de campos DNS de texto.

**Por qué la inspección manual complementa a los Modelos de IA:**
Sistemas automatizados como `Isolation Forest` logran levantar alertas y acotar la red reduciendo miles de paquetes a tan sólo una docena de eventos verdaderamente anormales, mitigando fatiga de incidentes. Sin embargo, carecen de entendimiento cognitivo del problema subyacente. La inmersión manual en el paquete interceptado es innegociable; confirma si es un falso positivo, un mal funcionamiento del servicio o un inminente ataque de exfiltración de propiedad intelectual."""))

notebook = {
    "cells": cells,
    "metadata": {
        "kernelspec": {
            "display_name": "Python 3",
            "language": "python",
            "name": "python3"
        },
        "language_info": {
            "codemirror_mode": {"name": "ipython", "version": 3},
            "file_extension": ".py",
            "mimetype": "text/x-python",
            "name": "python",
            "nbconvert_exporter": "python",
            "pygments_lexer": "ipython3",
            "version": "3.9.6"
        }
    },
    "nbformat": 4,
    "nbformat_minor": 5
}

with open("lab5_anomalias_v2.ipynb", "w", encoding="utf-8") as f:
    json.dump(notebook, f, indent=2, ensure_ascii=False)

print("Notebook generado exitosamente en lab5_anomalias_v2.ipynb")
