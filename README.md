# proxy-checker

`proxies.txt` içindeki HTTP proxy'lerin çalışıp çalışmadığını, çıkış IP'sini ve yanıt süresini gösteren Python aracı. Ek kütüphane gerektirmez.

## Kullanım
1. `proxies.txt` dosyasına her satıra bir `ip:port` yazın.
2. Aynı klasörde `python proxy_checker.py` çalıştırın.

## Sınırları
`proxy_checker.py` yalnızca HTTP proxy dener; diğerleri için pencereli sürümü kullanın.

## Uyarı
Kime ait olduğu bilinmeyen ücretsiz proxy'ler trafiğinizi izleyebilir. Bunlar üzerinden hiçbir hesaba giriş yapmayın.

## Pencereli sürüm: proxy_checker_pro.py
`python proxy_checker_pro.py` ile açılır. Toplu listeyi HTTP, SOCKS4 ve SOCKS5 olarak dener; HTTPS desteği, gecikme, anonimlik, çıkış IP, ülke, sağlayıcı ve proxy/hosting sinyali gösterir, CSV kaydeder.

- Anonimlik tahmini httpbin.org'un gördüğü başlıklara dayanır, kesin değildir.
- Ülke bilgisi ip-api.com'dan alınır (ticari olmayan kullanım, HTTP).
- Arch Linux'ta pencere için `tk` paketi gerekir.
