import win32evtlog
import datetime
import logging
import sys
import psutil

# SIEM standartlarında profesyonel loglama
logging.basicConfig(
    level=logging.INFO, 
    format="%(asctime)s - [SIEM-COLLECTOR] - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)

class WindowsCollector:
    def __init__(self, log_type="System"):
        """
        log_type: 'System', 'Application' veya 'Security' olabilir.
        Not: 'Security' logları için CMD'nin Yönetici olarak çalıştırılması gerekir.
        """
        self.server = "localhost"
        self.log_type = log_type
        logging.info(f"{self.log_type} log toplayıcısı başlatıldı.")

    def get_recent_logs(self, count=10):
        """İşletim sisteminden en son üretilen logları çeker."""
        logs = []
        try:
            # Windows Event Log API'sine bağlan
            hand = win32evtlog.OpenEventLog(self.server, self.log_type)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            
            for event in events[:count]:
                log_entry = {
                    "event_id": event.EventID & 0xFFFF,
                    "source": event.SourceName,
                    "time_generated": event.TimeGenerated.Format(),
                    "category": event.EventCategory,
                    "type": event.EventType
                }
                logs.append(log_entry)
                
            win32evtlog.CloseEventLog(hand)
            return logs
            
        except Exception as e:
            logging.error(f"Loglar okunurken kritik OS hatası: {e}")
            return []

    def get_active_processes(self):
        """Anlık çalışan şüpheli işlemleri (CPU scheduling) yakalar."""
        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'username']):
            try:
                processes.append(proc.info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        return processes

if __name__ == "__main__":
    logging.info("PySIEM Collector Modülü Test Ediliyor...")
    
    # Sistem loglarını test et
    collector = WindowsCollector(log_type="System")
    recent_events = collector.get_recent_logs(count=5)
    
    print("\n--- SON 5 İŞLETİM SİSTEMİ OLAYI ---")
    for event in recent_events:
        print(f"[{event['time_generated']}] Kaynak: {event['source']} | Event ID: {event['event_id']}")
        
    print("\n--- SİSTEMDE ÇALIŞAN BAZI AKTİF İŞLEMLER ---")
    active_procs = collector.get_active_processes()
    for proc in active_procs[:5]:
        print(f"PID: {proc['pid']} | İsim: {proc['name']} | Kullanıcı: {proc['username']}")