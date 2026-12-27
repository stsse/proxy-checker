"""Pencereli proxy checker. Sadece Python standart kütüphanesi."""
import base64, csv, ipaddress, json, queue, socket, ssl, struct, threading, time
import tkinter as tk
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, ttk
from urllib.parse import unquote, urlsplit

SURE_SINIRI = 8
HTTPS_HEDEF = ("api.ipify.org", 443, "/")
HAKEM = ("httpbin.org", 80, "/get?show_env=1")  # gelen başlıkları geri yazar
SUTUNLAR = ("Proxy", "Durum", "Protokol", "HTTPS", "Gecikme (ms)", "Anonimlik", "Çıkış IP", "Ülke", "Sağlayıcı", "Sinyal")


def ayristir(satir):
    """ip:port, user:pass@ip:port, ip:port:user:pass, user:pass:ip:port; başında protokol:// olabilir."""
    proto = None
    if "://" in satir:
        proto, satir = satir.split("://", 1)
        proto = proto.lower()
        if proto not in ("http", "socks4", "socks5"):
            raise ValueError("desteklenmeyen protokol")
    kullanici = parola = ""
    if "@" in satir:
        kimlik, adres = satir.rsplit("@", 1)
        kullanici, _, parola = kimlik.partition(":")
        host, port = adres.rsplit(":", 1)
    else:
        p = satir.split(":")
        if len(p) == 2:
            host, port = p
        elif len(p) == 4 and p[1].isdigit():
            host, port, kullanici, parola = p
        elif len(p) == 4:
            kullanici, parola, host, port = p
        else:
            raise ValueError("format tanınmadı")
    port = int(port)
    if not host or not 0 < port < 65536:
        raise ValueError("adres veya port hatalı")
    return proto, host, port, unquote(kullanici), unquote(parola)


def oku(s, n):
    veri = b""
    while len(veri) < n:
        parca = s.recv(n - len(veri))
        if not parca:
            raise OSError("bağlantı kapandı")
        veri += parca
    return veri


def yetki(kullanici, parola):
    if not kullanici:
        return ""
    kod = base64.b64encode(f"{kullanici}:{parola}".encode()).decode()
    return f"Proxy-Authorization: Basic {kod}\r\n"


def tunel(proto, host, port, kullanici, parola, hedef, hedef_port):
    """Proxy üzerinden hedefe bağlı bir soket döndürür."""
    s = socket.create_connection((host, port), timeout=SURE_SINIRI)
    try:
        ad = hedef.encode()
        if proto == "http":
            s.sendall(f"CONNECT {hedef}:{hedef_port} HTTP/1.1\r\nHost: {hedef}:{hedef_port}\r\n{yetki(kullanici, parola)}\r\n".encode())
            cevap = b""
            while b"\r\n\r\n" not in cevap and len(cevap) < 8192:
                cevap += oku(s, 1)
            if cevap.split()[1] != b"200":
                raise OSError("CONNECT reddedildi")
        elif proto == "socks4":  # SOCKS4a: alan adını proxy çözer
            s.sendall(struct.pack(">BBH", 4, 1, hedef_port) + b"\x00\x00\x00\x01" + kullanici.encode() + b"\x00" + ad + b"\x00")
            if oku(s, 8)[1] != 0x5A:
                raise OSError("SOCKS4 reddetti")
        else:
            s.sendall(b"\x05\x02\x00\x02" if kullanici else b"\x05\x01\x00")
            surum, yontem = oku(s, 2)
            if surum != 5 or yontem not in (0, 2):
                raise OSError("SOCKS5 değil")
            if yontem == 2:
                u, p = kullanici.encode(), parola.encode()
                s.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
                if oku(s, 2)[1] != 0:
                    raise OSError("parola yanlış")
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(ad)]) + ad + struct.pack(">H", hedef_port))
            yanit = oku(s, 4)
            if yanit[1] != 0:
                raise OSError("SOCKS5 bağlanamadı")
            uzunluk = {1: 4, 4: 16}.get(yanit[3]) or oku(s, 1)[0]
            oku(s, uzunluk + 2)
        return s
    except Exception:
        s.close()
        raise


def http_al(s, host, yol, ek=""):
    s.sendall(f"GET {yol} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: proxy-checker\r\n{ek}\r\n".encode())
    veri = b""
    while len(veri) < 100_000:
        parca = s.recv(4096)
        if not parca:
            break
        veri += parca
    bas, _, govde = veri.partition(b"\r\n\r\n")
    if bas.split()[1] != b"200":
        raise OSError("sayfa alınamadı")
    return govde.decode("utf-8", "replace")


def https_testi(proto, host, port, k, p):
    hedef, hport, yol = HTTPS_HEDEF
    with tunel(proto, host, port, k, p, hedef, hport) as s:
        with ssl.create_default_context().wrap_socket(s, server_hostname=hedef) as t:
            ip = http_al(t, hedef, yol).strip()
    ipaddress.ip_address(ip)
    return ip


def hakem_testi(proto, host, port, k, p):
    hedef, hport, yol = HAKEM
    if proto == "http":  # HTTP proxy'ye tam adresle istek; eklediği başlıklar görünür
        with socket.create_connection((host, port), timeout=SURE_SINIRI) as s:
            return json.loads(http_al(s, hedef, f"http://{hedef}:{hport}{yol}", yetki(k, p)))
    with tunel(proto, host, port, k, p, hedef, hport) as s:
        return json.loads(http_al(s, hedef, yol))


def anonimlik(cevap, gercek_ip):
    basliklar = {a.lower(): d for a, d in cevap["headers"].items()}
    degerler = list(basliklar.values()) + [cevap.get("origin", "")]
    if gercek_ip and any(gercek_ip in [x.strip(' "') for x in d.replace("for=", "").replace(";", ",").split(",")] for d in degerler):
        return "Şeffaf"
    izler = {"via", "forwarded", "x-real-ip", "x-proxy-id", "proxy-connection"}
    if izler & basliklar.keys() or "," in basliklar.get("x-forwarded-for", ""):
        return "Anonim"
    return "Elit" if gercek_ip else "Bilinmiyor"


def kontrol(satir, gercek_ip):
    sonuc = dict.fromkeys(SUTUNLAR, "-")
    sonuc.update(Proxy=satir.split("@")[-1], Durum="Çalışmıyor")  # parolayı gösterme
    try:
        proto, host, port, k, p = ayristir(satir)
    except ValueError:
        sonuc.update(Proxy="(okunamayan satır)", Durum="Hatalı format")
        return sonuc
    sonuc["Proxy"] = f"{host}:{port}"
    for aday in ([proto] if proto else ["http", "socks5", "socks4"]):
        basla = time.time()
        ip = cevap = None
        try:
            ip = https_testi(aday, host, port, k, p)
            sonuc["HTTPS"] = "Evet"
        except Exception:
            sonuc["HTTPS"] = "Hayır"
        gecikme = time.time() - basla
        try:
            basla = time.time()
            cevap = hakem_testi(aday, host, port, k, p)
            if not ip:
                gecikme = time.time() - basla
                ip = cevap["origin"].split(",")[-1].strip()
            sonuc["Anonimlik"] = anonimlik(cevap, gercek_ip)
        except Exception:
            sonuc["Anonimlik"] = "Bilinmiyor"
        if ip:
            sonuc.update({"Durum": "Çalışıyor", "Protokol": aday.upper(), "Çıkış IP": ip, "Gecikme (ms)": round(gecikme * 1000)})
            return sonuc
    sonuc.update(HTTPS="-", Anonimlik="-")
    return sonuc


def konum_ekle(sonuclar):
    """ip-api.com'dan ülke ve sağlayıcı (ücretsiz, ticari olmayan kullanım)."""
    ipler = list({s["Çıkış IP"] for s in sonuclar if s["Çıkış IP"] != "-"})
    bilgi = {}
    for i in range(0, len(ipler), 100):
        istek = urllib.request.Request("http://ip-api.com/batch?fields=query,country,isp,proxy,hosting",
                                       data=json.dumps(ipler[i:i + 100]).encode())
        with urllib.request.urlopen(istek, timeout=SURE_SINIRI) as c:
            bilgi.update({b["query"]: b for b in json.load(c)})
        if i + 100 < len(ipler):
            time.sleep(4)  # hız sınırı
    for s in sonuclar:
        b = bilgi.get(s["Çıkış IP"])
        if b:
            sinyal = [ad for alan, ad in (("proxy", "Proxy/VPN"), ("hosting", "Hosting")) if b.get(alan)]
            s.update({"Ülke": b.get("country", "-"), "Sağlayıcı": b.get("isp", "-"), "Sinyal": ", ".join(sinyal) or "-"})


class Uygulama:
    def __init__(self, kok):
        self.kok, self.kuyruk, self.sonuclar = kok, queue.Queue(), []
        kok.title("Proxy Checker")
        kok.geometry("1150x600")
        ttk.Label(kok, text="Her satıra bir proxy: ip:port, user:pass@ip:port, ip:port:user:pass, socks5://ip:port").pack(anchor="w", padx=8, pady=4)
        self.metin = tk.Text(kok, height=8)
        self.metin.pack(fill="x", padx=8)
        cubuk = ttk.Frame(kok)
        cubuk.pack(fill="x", padx=8, pady=6)
        ttk.Button(cubuk, text="Dosyadan yükle", command=self.yukle).pack(side="left")
        self.dugme = ttk.Button(cubuk, text="Testi başlat", command=self.baslat)
        self.dugme.pack(side="left", padx=6)
        ttk.Button(cubuk, text="CSV kaydet", command=self.kaydet).pack(side="left")
        self.durum = ttk.Label(cubuk, text="Hazır")
        self.durum.pack(side="left", padx=12)
        self.tablo = ttk.Treeview(kok, columns=SUTUNLAR, show="headings")
        for ad in SUTUNLAR:
            self.tablo.heading(ad, text=ad)
            self.tablo.column(ad, width=110)
        self.tablo.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def yukle(self):
        yol = filedialog.askopenfilename(filetypes=[("Metin", "*.txt"), ("Tümü", "*.*")])
        if yol:
            with open(yol, encoding="utf-8-sig", errors="replace") as d:
                self.metin.delete("1.0", "end")
                self.metin.insert("1.0", d.read())

    def baslat(self):
        satirlar = [s.strip() for s in self.metin.get("1.0", "end").splitlines() if s.strip() and not s.startswith("#")]
        if not satirlar:
            messagebox.showinfo("Liste boş", "Önce proxy yapıştır.")
            return
        self.dugme.config(state="disabled")
        self.tablo.delete(*self.tablo.get_children())
        self.sonuclar = []
        self.durum.config(text="Test ediliyor...")
        threading.Thread(target=self.calis, args=(satirlar,), daemon=True).start()
        self.izle(len(satirlar))

    def calis(self, satirlar):
        try:
            with urllib.request.urlopen("https://api.ipify.org", timeout=SURE_SINIRI) as c:
                gercek = c.read().decode().strip()
        except Exception:
            gercek = None
        with ThreadPoolExecutor(max_workers=20) as havuz:
            sonuclar = []
            for s in havuz.map(lambda x: kontrol(x, gercek), satirlar):
                sonuclar.append(s)
                self.kuyruk.put(("satir", s))
        try:
            konum_ekle(sonuclar)
            not_ = ""
        except Exception:
            not_ = " (ülke bilgisi alınamadı)"
        self.kuyruk.put(("bitti", (sonuclar, not_)))

    def izle(self, toplam):
        while not self.kuyruk.empty():
            tur, veri = self.kuyruk.get()
            if tur == "satir":
                self.sonuclar.append(veri)
                self.tablo.insert("", "end", values=[veri[a] for a in SUTUNLAR])
                self.durum.config(text=f"{len(self.sonuclar)}/{toplam}")
            else:
                sonuclar, not_ = veri
                sonuclar.sort(key=lambda s: (s["Durum"] != "Çalışıyor", s["Gecikme (ms)"] if s["Gecikme (ms)"] != "-" else 0))
                self.tablo.delete(*self.tablo.get_children())
                for s in sonuclar:
                    self.tablo.insert("", "end", values=[s[a] for a in SUTUNLAR])
                calisan = sum(s["Durum"] == "Çalışıyor" for s in sonuclar)
                self.durum.config(text=f"Bitti: {calisan}/{toplam} çalışıyor{not_}")
                self.dugme.config(state="normal")
                return
        self.kok.after(200, self.izle, toplam)

    def kaydet(self):
        yol = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if yol:
            with open(yol, "w", newline="", encoding="utf-8-sig") as d:
                y = csv.DictWriter(d, SUTUNLAR)
                y.writeheader()
                y.writerows(self.sonuclar)


if __name__ == "__main__":
    pencere = tk.Tk()
    Uygulama(pencere)
    pencere.mainloop()
