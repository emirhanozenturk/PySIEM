# 🛡️ PySIEM - Real-Time SOC Monitor & Active EDR Engine

Siber güvenlik operasyonlarında (SOC) ve Olay Müdahale (Incident Response) süreçlerinde Windows işletim sistemi hareketlerini, bellek (RAM) üzerindeki süreçleri ve güvenlik günlüklerini (Event Logs) gerçek zamanlı analiz eden, Python tabanlı hafif siklet bir SIEM ve EDR motorudur. 

Bu araç, sadece logları izlemekle kalmaz, aynı zamanda tespit edilen tehditlere karşı "Aktif Müdahale" (Active Response) yeteneğine sahiptir.

### 🌐 Gerçek Zamanlı SOC Paneli
Aşağıda, sistem loglarının ve çalışan işlemlerin canlı olarak takip edildiği, anomali durumlarında analisti uyaran Streamlit tabanlı web arayüzümüz yer almaktadır.

![PySIEM Dashboard](arayuz_fotografinin_adi.png)

---

## ✨ Öne Çıkan Özellikler

* **Real-Time Monitoring (Canlı İzleme):** Streamlit entegrasyonu sayesinde saniyede bir güncellenen dinamik SOC paneli.
* **Event Log Correlation:** Windows Olay Günlüklerine (Event Logs) sızarak kritik Event ID'leri anında tespit eder.
  * *Örn: Event ID 7045 (Yeni Servis Kurulumu/Arka Kapı)*
  * *Örn: Event ID 1102 (Güvenlik Loglarının Silinmesi/İz Kaybettirme)*
* **Process Anomaly Detection:** RAM üzerinde çalışan tüm işlemleri (CPU scheduling) donanıma yük bindirmeden tarar ve zararlı imzalarıyla (Blacklist) karşılaştırır.
* **Modüler Adli Bilişim Mimarisi:** Veri toplayıcı (`collector.py`) ve korelasyon motoru (`engine.py`) birbirinden izole çalışarak enterprise (kurumsal) düzeyde genişletilebilir bir yapı sunar.

---

## ⚔️ Active Response (EDR Katmanı) - Otomatik Tehdit Engelleme

PySIEM, sadece pasif bir izleme aracı değildir. İçerisindeki **EDR (Endpoint Detection and Response)** katmanı sayesinde, sistemde `nc.exe`, `mimikatz.exe` gibi zararlı olduğu bilinen bir süreç başlatıldığında bunu milisaniyeler içinde fark eder. 

Araç, analistin manuel müdahalesini beklemeden `psutil` kütüphanesini kullanarak işletim sistemi çekirdeğine talimat gönderir ve zararlı süreci **otomatik olarak sonlandırır (Force Process Kill)**.

![EDR Aktif Müdahale ve Process Kill](terminal_fotografinin_adi.png)

---

## 🛠️ Kurulum ve Kullanım

Sistemi kendi bilgisayarınızda bir SOC analisti gibi test etmek için aşağıdaki adımları izleyebilirsiniz. EDR katmanının işlemleri başarıyla sonlandırabilmesi için terminalin **Yönetici (Administrator)** yetkileriyle çalıştırılması tavsiye edilir.

```bash
# 1. Repoyu klonlayın
git clone [https://github.com/kullaniciadiniz/PySIEM.git](https://github.com/kullaniciadiniz/PySIEM.git)
cd PySIEM

# 2. Gerekli kütüphaneleri kurun
pip install -r requirements.txt

# 3. İzleme Panelini ve Motoru Başlatın
python -m streamlit run dashboard.py