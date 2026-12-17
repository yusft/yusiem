# yusiem

Küçük bir SIEM. Linux ve Windows loglarını okur, tespit kurallarını çalıştırır ve alarm listesi çıkarır.

## Özellikler

- Linux `auth.log`: SSH girişleri ve sudo komutları
- Windows olayları (JSON): giriş denemeleri, süreç başlatma, log temizleme
- Sigma benzeri JSON kurallar
- Eşik kuralı: "5 dakikada aynı IP'den 5 başarısız giriş" gibi
- 6 hazır kural: SSH ve Windows kaba kuvvet, log temizleme, mimikatz/psexec, gizlenmiş PowerShell, `curl | bash`

## Kurulum

Python 3.10 veya üstü gerekir. Harici paket kullanmaz.

```bash
git clone https://github.com/yusft/yusiem.git
cd yusiem
```

## Kullanım

```bash
python -m yusiem samples/auth.log
python -m yusiem samples/windows.jsonl --json
python -m yusiem /var/log/auth.log --rules kurallarim/
```

Windows olaylarını JSON'a çevirmek için (yönetici PowerShell):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4624,4688,1102} | ForEach-Object {
  $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
  [pscustomobject]@{ Time=$_.TimeCreated.ToString('s'); EventID=$_.Id; Computer=$_.MachineName;
    User=$d['TargetUserName']; IpAddress=$d['IpAddress']; Process=$d['NewProcessName']; CommandLine=$d['CommandLine'] }
} | ConvertTo-Json | Out-File -Encoding utf8 windows.json
```

## Kural yazmak

`rules/` klasörüne bir `.json` dosyası ekle:

```json
{
  "id": "ssh-bruteforce",
  "title": "SSH kaba kuvvet denemesi",
  "level": "high",
  "detection": {
    "sel": {"event": "ssh_auth_fail"},
    "timeframe": "5m",
    "threshold": {"group_by": "src_ip", "count": 5}
  }
}
```

Alan eşleşmesi için `alan|contains`, `alan|startswith`, `alan|endswith`, `alan|re`, `alan|in` kullanılabilir.

## Test

```bash
pip install pytest
python -m pytest
```

## Sorumluluk Reddi

Bu araç eğitim ve savunma amaçlı geliştirilmiştir. Yalnızca sahibi olduğun ya da test etmek için açık izin aldığın sistemlerde kullan. Aracın kullanımından doğan tüm sorumluluk kullanıcıya aittir; geliştirici, yanlış kullanım veya ortaya çıkabilecek herhangi bir zarardan sorumlu tutulamaz.

## Lisans

MIT
