import streamlit as st
import time
import pandas as pd
from core.collector import WindowsCollector
from core.engine import CorrelationEngine

# --- SAYFA AYARLARI ---
st.set_page_config(
    page_title="PySIEM | Canlı SOC Monitörü",
    page_icon="🛡️",
    layout="wide" # Tam ekran SOC paneli
)

# --- TASARIM VE BAŞLIK ---
st.title("🛡️ PySIEM - Gerçek Zamanlı Güvenlik Monitörü")
st.markdown("Windows İşletim Sistemi olayları, anlık çalışan işlemler ve tespit edilen anomaliler.")
st.markdown("---")

# --- ARKA PLAN MOTORUNU BAŞLAT ---
# Streamlit her saniye yenilendiği için motoru hafızada (cache) tutmamız lazım
@st.cache_resource
def init_engine():
    return CorrelationEngine()

engine = init_engine()

# --- GÖRSEL PANELLERİ OLUŞTUR ---
col1, col2 = st.columns([1, 1])

# --- CANLI AKIŞ DÖNGÜSÜ ---
# Sayfanın kendini sürekli yenilemesi için Streamlit'in boş kutularını (placeholder) kullanıyoruz
with col1:
    st.subheader("🚨 Tespit Edilen Güvenlik Alarmları")
    alarm_box = st.empty() # Alarmlar buraya akacak

with col2:
    st.subheader("⚙️ Anlık Çalışan Şüpheli İşlemler")
    process_box = st.empty() # Processler buraya akacak
    
st.markdown("---")
st.subheader("📜 Son Sistem Logları (Event Feed)")
log_box = st.empty() # Ham loglar buraya akacak


# --- 7/24 TARAMA DÖNGÜSÜ (Burası sürekli dönecek) ---
while True:
    # 1. Verileri Topla
    active_procs = engine.collector.get_active_processes()
    recent_logs = engine.collector.get_recent_logs(count=15)
    
    # 2. Alarmları Kontrol Et
    alarms = []
    
    # A) Zararlı İşlem (Process) Kontrolü
    for proc in active_procs:
        if proc['name'] and proc['name'].lower() in engine.known_bad_processes:
            alarms.append(f"**ZARARLI İŞLEM:** `{proc['name']}` sistemde çalışıyor! (PID: {proc['pid']})")
            
    # B) Şüpheli Log (Event) Kontrolü
    for log in recent_logs:
        if log['event_id'] in engine.suspicious_event_ids:
            desc = engine.suspicious_event_ids[log['event_id']]
            alarms.append(f"**Event {log['event_id']}:** {desc} *(Zaman: {log['time_generated']})*")  

            
    # --- EKRANI GÜNCELLE ---
    
    # Alarmları Yazdır (Eğer alarm varsa kırmızı kutuda, yoksa yeşil kutuda)
    with alarm_box.container():
        if alarms:
            for alarm in alarms:
                st.error(f"⚠️ {alarm}")
        else:
            st.success("✅ Şu an için sistemde şüpheli bir anomali tespit edilmedi.")
            
    # Processleri Yazdır (Sadece listeyi göstermek için DataFrame kullanıyoruz)
    with process_box.container():
        # RAM'i şişirmemek için sadece ilk 10 işlemi göster
        df_procs = pd.DataFrame(active_procs[:10])
        st.dataframe(df_procs, hide_index=True, use_container_width=True)
        
    # Logları Yazdır
    with log_box.container():
        df_logs = pd.DataFrame(recent_logs)
        st.dataframe(df_logs[['time_generated', 'event_id', 'source', 'type']], hide_index=True, use_container_width=True)
    
    # 2 Saniye Bekle ve Ekranı Yenile
    time.sleep(2)