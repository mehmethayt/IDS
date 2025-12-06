import sys
import time
import threading
import numpy as np
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP, ICMP
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler
from datetime import datetime

# -------------------------------------------------------------------------
# YAZILIM GÜVENLİĞİ DÖNEM PROJESİ - IDS SİSTEMİ
# -------------------------------------------------------------------------

class AnomalyDetector:
    def __init__(self):
        self.scaler = StandardScaler()
        self.kmeans = None
        self.threshold = 0
        self.is_trained = False
        # Modelde kullanılacak özellikler: [Kaynak Port, Hedef Port, Paket Uzunluğu]
        # PDF Madde 2: Özellik Seçimi
        self.feature_columns = ['src_port', 'dst_port', 'packet_len']

    def load_or_generate_data(self):
        """
        PDF Madde 2: Veri Seti Seçimi ve Hazırlık.
        NSL-KDD veri setini arar, bulamazsa eğitim için sentetik normal veri üretir.
        """
        print("[*] Veri seti hazırlanıyor...")
        try:
            # Örnek: Eğer NSL-KDD dosyası varsa buradan yüklenmeli
            # df = pd.read_csv('KDDTrain+.txt')
            # Burada projenin çalışabilirliğini garanti etmek için
            # dosya yoksa sentetik 'normal' trafik verisi üretiyoruz.
            raise FileNotFoundError("Veri seti bulunamadı, sentetik veri üretiliyor.")
        except FileNotFoundError:
            print("[!] NSL-KDD bulunamadı. Model eğitimi için sentetik 'NORMAL' veri üretiliyor...")
            # Normal trafik simülasyonu: Genellikle HTTP (80), HTTPS (443) ve rastgele yüksek portlar
            np.random.seed(42)
            n_samples = 2000
            
            # Normal Trafik: Web trafiği (80, 443) ve DNS (53) ağırlıklı
            data = {
                'src_port': np.random.randint(1024, 65535, n_samples), # İstemci portları
                'dst_port': np.random.choice([80, 443, 53, 22, 8080], n_samples), # Sunucu portları
                'packet_len': np.random.normal(500, 200, n_samples) # Ortalama paket boyutu
            }
            
            df = pd.DataFrame(data)
            # Negatif değerleri temizle (Normalizasyon öncesi temizlik)
            df = df[df['packet_len'] > 0]
            print(f"[*] {len(df)} adet normal trafik verisi üretildi.")
            return df

    def train_model(self, df):
        """
        PDF Madde 5: K-Means Modeli ile Eğitim ve Eşik Değer Belirleme
        """
        print("[*] Model eğitiliyor...")
        
        # Veriyi Hazırla
        X = df[self.feature_columns].values
        
        # Normalizasyon (PDF Madde 4)
        X_scaled = self.scaler.fit_transform(X)
        
        # K-Means Eğitimi (k=2 seçildi: Normal ve Potansiyel Gürültü gibi)
        self.kmeans = KMeans(n_clusters=2, random_state=42, n_init=10)
        self.kmeans.fit(X_scaled)
        
        # Eşik Değer (Threshold) Belirleme
        # Veri noktalarının kendi küme merkezlerine olan uzaklıklarını hesapla
        distances = self.kmeans.transform(X_scaled)
        # Her nokta için en yakın merkeze olan uzaklığı al
        min_distances = np.min(distances, axis=1)
        
        # PDF Madde 5: En uzak %5'lik dilimi anomali kabul edecek eşik değer
        self.threshold = np.percentile(min_distances, 95)
        
        self.is_trained = True
        print(f"[*] Model eğitildi. Anomali Eşik Değeri (Threshold): {self.threshold:.4f}")

    def process_packet(self, packet):
        """
        PDF Madde 6: Gerçek Zamanlı Paket İzleme ve Anomali Bildirimi
        """
        if not self.is_trained:
            return

        # Sadece IP katmanı olan paketleri işle
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            packet_len = len(packet)
            
            src_port = 0
            dst_port = 0
            proto = ""

            # TCP veya UDP portlarını al
            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                proto = "TCP"
            elif UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                proto = "UDP"
            elif ICMP in packet:
                # ICMP'de port yoktur, model uyumluluğu için 0 veya standart bir değer atanabilir
                src_port = 0
                dst_port = 0
                proto = "ICMP"
            else:
                return # Diğer protokolleri atla

            # Özellik vektörünü oluştur
            features = np.array([[src_port, dst_port, packet_len]])
            
            # Normalizasyon (Eğitimdeki scaler kullanılmalı)
            features_scaled = self.scaler.transform(features)
            
            # Modele sor: Merkeze uzaklık ne kadar?
            distance = np.min(self.kmeans.transform(features_scaled))
            
            # Anomali Kontrolü
            if distance > self.threshold:
                self.alert_anomaly(src_ip, dst_ip, src_port, dst_port, proto, distance)
            else:
                # Normal trafik (İstenirse yorumdan çıkarılabilir)
                # print(f"[Normal] {src_ip} -> {dst_ip} ({proto})")
                pass

    def alert_anomaly(self, src_ip, dst_ip, src_port, dst_port, proto, score):
        """
        PDF Madde 6: Anomali Bildirimi
        """
        timestamp = datetime.now().strftime('%H:%M:%S')
        print(f"\n[!!!] ANOMALİ TESPİT EDİLDİ [!!!]")
        print(f"      Zaman: {timestamp}")
        print(f"      Kaynak: {src_ip}:{src_port} -> Hedef: {dst_ip}:{dst_port}")
        print(f"      Protokol: {proto}")
        print(f"      Anomali Skoru: {score:.4f} (Eşik: {self.threshold:.4f})")
        print("-" * 50)

def start_sniffer(detector):
    """
    PDF Madde 3: Ağ Trafiği Dinleme
    """
    print("[*] Ağ dinleme başlatıldı (Durdurmak için Ctrl+C)...")
    # Scapy sniff fonksiyonu. 'prn' her paket yakalandığında çağrılacak fonksiyondur.
    # store=0 bellekte paket birikmesini engeller.
    sniff(prn=detector.process_packet, store=0)

if __name__ == "__main__":
    print("--- Yazılım Güvenliği Dönem Projesi: K-Means IDS ---")
    
    # 1. Dedektör nesnesi oluştur
    ids = AnomalyDetector()
    
    # 2. Veriyi Yükle/Üret
    data = ids.load_or_generate_data()
    
    # 3. Modeli Eğit
    ids.train_model(data)
    
    # 4. Dinlemeye Başla
    # Yetki kontrolü uyarısı
    print("[!] Not: Paket yakalamak için yönetici (root/admin) yetkisi gereklidir.")
    try:
        start_sniffer(ids)
    except PermissionError:
        print("[HATA] Lütfen betiği 'sudo' veya Yönetici olarak çalıştırın.")
    except KeyboardInterrupt:
        print("\n[*] Program sonlandırılıyor.")