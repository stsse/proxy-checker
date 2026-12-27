# proxy-checker

Proxy listesini test eden pencereli Python aracı. Ek paket kurulumu gerektirmez.

## Kullanım
1. `python proxy_checker.py` komutuyla açın.
2. Listeyi yapıştırın veya **Dosyadan yükle** ile `.txt` dosyası seçin.
3. **Testi başlat** düğmesine basın.

Desteklenen biçimler: `ip:port`, `user:pass@ip:port`, `ip:port:user:pass`, `socks5://ip:port`

## Ne gösterir?
HTTP, SOCKS4 ve SOCKS5 durumu, HTTPS desteği, gecikme, anonimlik, çıkış IP, ülke, sağlayıcı ve proxy/hosting sinyali. Sonuçlar CSV olarak kaydedilebilir.

## Notlar
- Anonimlik tahmini httpbin.org'un gördüğü başlıklara dayanır, kesin değildir.
- Ülke bilgisi ip-api.com'dan alınır (ticari olmayan kullanım, HTTP).
- Arch Linux'ta pencere için `tk` paketi gerekir.
- Bilinmeyen ücretsiz proxy'ler üzerinden hiçbir hesaba giriş yapmayın.
