import time
import random
from scapy.all import IP, TCP, UDP, ICMP, send, RandShort, RandIP

# -------------------------------------------------------------------------
# SALDIRI SİMÜLASYONU (PDF Madde 7)
# Bu betik IDS'i test etmek için yapay saldırı trafiği üretir.
# -------------------------------------------------------------------------

TARGET_IP = "127.0.0.1"  # Yerel test için localhost, ağda test için hedef IP

def syn_flood():
    """
    PDF Madde 7-A: SYN Flood Saldırısı
    Hedef sisteme çok sayıda SYN paketi gönderir.
    Karakteristik: Rastgele kaynak IP, Sabit Hedef Port, Küçük Paket Boyutu
    """
    print(f"\n[>>>] SYN Flood Saldırısı Başlatılıyor -> {TARGET_IP}")
    for i in range(50): # 50 Paket gönder
        # IP(src=Rastgele, dst=Hedef) / TCP(sport=Rastgele, dport=80, flags="S")
        pkt = IP(src=RandIP(), dst=TARGET_IP) / TCP(sport=RandShort(), dport=80, flags="S")
        send(pkt, verbose=0)
        time.sleep(0.05) # Çok hızlı gönderim
    print("[OK] SYN Flood tamamlandı.")

def port_scan():
    """
    PDF Madde 7-B: Port Tarama Saldırısı
    Hedef sistemin farklı portlarına bağlanmaya çalışır.
    Karakteristik: Sabit Hedef IP, Değişken Hedef Portlar
    """
    print(f"\n[>>>] Port Tarama Saldırısı Başlatılıyor -> {TARGET_IP}")
    common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 8080]
    
    for port in common_ports:
        # IP / TCP (syn flag ile tarama)
        pkt = IP(dst=TARGET_IP) / TCP(sport=RandShort(), dport=port, flags="S")
        send(pkt, verbose=0)
        print(f"    Port {port} tarandı...")
        time.sleep(0.1)
    print("[OK] Port tarama tamamlandı.")

def icmp_flood():
    """
    PDF Madde 7-C: ICMP Flood (Ping Flood)
    Hedefe büyük boyutlu ICMP paketleri gönderir.
    Karakteristik: ICMP Protokolü, Normalden büyük veri yükü
    """
    print(f"\n[>>>] ICMP Flood Saldırısı Başlatılıyor -> {TARGET_IP}")
    # Normal ping paketinden daha büyük veri (Raw payload)
    payload = "X" * 1000 
    for i in range(20):
        pkt = IP(dst=TARGET_IP) / ICMP() / payload
        send(pkt, verbose=0)
        time.sleep(0.1)
    print("[OK] ICMP Flood tamamlandı.")

if __name__ == "__main__":
    print("--- Saldırı Simülatörü ---")
    print("Not: Bu araç sadece eğitim amaçlıdır ve kendi sisteminizde test edilmelidir.")
    print("Test için IDS scriptinin (ids_system.py) çalışır durumda olduğundan emin olun.")
    
    input("Başlamak için ENTER'a basın...")
    
    try:
        syn_flood()
        time.sleep(2)
        
        port_scan()
        time.sleep(2)
        
        icmp_flood()
        
        print("\n[BİTTİ] Tüm saldırı senaryoları uygulandı.")
    except PermissionError:
        print("[HATA] Paket göndermek için yönetici (root/admin) yetkisi gereklidir.")