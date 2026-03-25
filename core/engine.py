import time
import logging
import sys
import psutil # ÖNEMLİ: İşlemleri öldürmek için bu kütüphane şart!
from core.collector import WindowsCollector

# EDR standartlarında profesyonel loglama (Alarmlar kırmızı, EDR yanıtları yeşil)
logging.basicConfig(
    level=logging.WARNING, 
    format="%(asctime)s - [%(levelname)s] - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)

# Terminal renk kodları
RED = "\033[1;31m"
GREEN = "\033[1;32m"
BLUE = "\033[1;34m"
RESET = "\033[0m"

class CorrelationEngine:
    def __init__(self):
        self.collector = WindowsCollector(log_type="System")
        
        # SIEM KURALLARI 1: Zararlı İşlem İsimleri (Blacklist)
        # TEST İÇİN: Yine Paint'i (mspaint.exe) kullanacağız.
        self.known_bad_processes = ["nc.exe", "mimikatz.exe", "nmap.exe", "wireshark.exe"] 
        
        # SIEM KURALLARI 2: Şüpheli Windows Olay Kimlikleri (Event IDs)
        self.suspicious_event_ids = {
            7045: "Yeni bir Windows Servisi kuruldu (Kalıcılık/Arka Kapı şüphesi!)",
            1102: "Güvenlik logları silindi (Hacker iz kaybettirme şüphesi!)",
            104:  "Sistem logları temizlendi!",
            4625: "Başarısız oturum açma (Brute-force şüphesi!)"
        }
        
        # Aynı logu tekrar tekrar alarm vermemek için hafıza
        self.analyzed_records = set()

    def analyze_processes(self):
        """Aktif işlemleri tarar, zararlıları bulur ve OTOKMATİK ÖLDÜRÜR."""
        active_procs = self.collector.get_active_processes()
        for proc_dict in active_procs:
            if proc_dict['name'] and proc_dict['name'].lower() in self.known_bad_processes:
                pid = proc_dict['pid']
                name = proc_dict['name']
                user = proc_dict['username']
                
                # 1. ÖNCE ALARMI PATLAT (SIEM Görevi)
                logging.warning(f"{RED}🚨 SIEM: ZARARLI İŞLEM TESPİT EDİLDİ: {name} (PID: {pid} | Kullanıcı: {user}){RESET}")

                # 2. ŞİMDİ MÜDAHALE ET (EDR Görevi - Otomatik Sonlandırma)
                try:
                    # PID'den gerçek bir işlem objesi oluştur
                    p_to_kill = psutil.Process(pid)
                    # İşlemi zorla öldür (Force Kill)
                    p_to_kill.kill() 
                    
                    # Başarılı müdahale logu (Yeşil)
                    logging.warning(f"{GREEN}⚔️ EDR: Aktif Müdahale Başarılı. {name} (PID: {pid}) otomatik olarak sonlandırıldı.{RESET}")
                    
                except psutil.NoSuchProcess:
                    logging.warning(f"{BLUE}ℹ️ EDR: Müdahale iptal. {name} (PID: {pid}) zaten kapanmış.{RESET}")
                except psutil.AccessDenied:
                    logging.warning(f"{RED}❌ EDR: MÜDAHALE BAŞARISIZ (ERİŞİM ENGELLEDİ)! PySIEM'i 'Yönetici' olarak çalıştırmalısınız.{RESET}")
                except Exception as e:
                    logging.error(f"{RED}❌ EDR: {name} (PID: {pid}) sonlandırılırken kritik hata: {e}{RESET}")

    def analyze_logs(self):
        """Son logları çeker ve şüpheli Event ID'leri arar."""
        recent_logs = self.collector.get_recent_logs(count=50)
        for log in recent_logs:
            # Her log için benzersiz bir kimlik oluştur
            record_hash = f"{log['event_id']}_{log['time_generated']}"
            
            if record_hash not in self.analyzed_records:
                self.analyzed_records.add(record_hash)
                
                # Eğer Event ID şüpheli listemizdeyse alarm ver!
                if log['event_id'] in self.suspicious_event_ids:
                    desc = self.suspicious_event_ids[log['event_id']]
                    logging.warning(f"{RED}🚨 SIEM: ŞÜPHELİ SİSTEM HAREKETİ: {desc} | Event ID: {log['event_id']}{RESET}")

    def start(self):
        print(f"{GREEN}[+] PySIEM (EDR Modu) Başlatıldı. Otomatik müdahale 7/24 aktif.{RESET}")
        print("Durdurmak için: Ctrl + C")
        print("-" * 60)
        try:
            while True:
                self.analyze_processes()
                self.analyze_logs()
                time.sleep(3) # 3 saniyede bir sistemi tara (Daha hızlı yanıt için)
        except KeyboardInterrupt:
            print("\n[!] SIEM/EDR İzleme Motoru manuel olarak durduruldu.")

if __name__ == "__main__":
    engine = CorrelationEngine()
    engine.start()