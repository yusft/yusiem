# yusiem

Küçük bir SIEM: log dosyalarını ortak bir olay biçimine çevirir, üzerinde tespit kurallarını çalıştırır ve zaman sıralı bir alarm listesi çıkarır. Kaba kuvvet gibi "kısa sürede çok olay" durumları için eşik (threshold) korelasyonu yapar.

Yalnızca Python 3.10+ standart kütüphanesini kullanır; bağımlılık yok.

## Desteklenen loglar

- **Linux** `auth.log` / syslog (`.log`): SSH başarılı/başarısız giriş, sudo komutları.
- **Windows / Sysmon** (`.json` / `.jsonl`): aşağıdaki PowerShell ile dışa aktarılan temiz kayıtlar. EventID → olay eşlemesi: 4625 başarısız giriş, 4624 başarılı giriş, 4688 süreç, 1102 log temizleme, Sysmon 1 süreç, 3 ağ.

Windows olaylarını dışa aktarma:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4624,4688,1102} | ForEach-Object {
  $x=[xml]$_.ToXml(); $d=@{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name]=$_.'#text' }
  [pscustomobject]@{ Time=$_.TimeCreated.ToString('s'); EventID=$_.Id; Computer=$_.MachineName;
    User=$d['TargetUserName']; IpAddress=$d['IpAddress']; Process=$d['NewProcessName']; CommandLine=$d['CommandLine'] }
} | ConvertTo-Json | Out-File -Encoding utf8 windows.json
```

## Kullanım

```bash
python -m yusiem samples/auth.log          # okunur zaman çizelgesi
python -m yusiem samples/windows.jsonl
python -m yusiem samples/windows.jsonl --json
python -m yusiem app.log --rules kurallarim/   # kendi kural klasörün
```

## Kurallar

Her kural tek bir `.json` dosyasıdır. Sigma'nın mantığını (seçim + koşul) sade bir biçimde uygular:

```json
{
  "id": "ssh-bruteforce",
  "title": "SSH kaba kuvvet denemesi",
  "level": "high",
  "mitre": "T1110",
  "detection": {
    "sel": {"event": "ssh_auth_fail"},
    "timeframe": "5m",
    "threshold": {"group_by": "src_ip", "count": 5}
  }
}
```

`sel` anahtarlarının hepsi VE'lenir. Anahtar `alan|op` biçimindedir; `op` yoksa tam eşitlik. Operatörler: `contains`, `startswith`, `endswith`, `re` (regex), `in`. İsteğe bağlı `filter` eşleşen olayı eler (NOT). `threshold` verilirse kural, `timeframe` penceresinde `group_by` alanına göre `count` olay görünce tetiklenir.

Hazır kurallar `rules/` altında: SSH ve Windows kaba kuvvet, log temizleme, saldırı aracı (mimikatz/psexec), gizlenmiş PowerShell, indirip kabuğa boru.

## Test

```bash
pip install pytest
python -m pytest
```

## Yapı

```
yusiem/
  event.py     ortak olay modeli
  parsers.py   Linux syslog + Windows/Sysmon JSON -> Event
  rules.py     kural yükleme ve eşleştirme (alan|op, eşik)
  engine.py    kuralları çalıştır, kayan pencere ile korelasyon, alarm üret
  cli.py       komut satırı
rules/         hazır tespit kuralları (.json)
samples/       örnek Linux ve Windows logları
tests/         pytest
```

## Sınırlar

EVTX dosyasını doğrudan okumaz; Windows olaylarını yukarıdaki JSON biçiminde bekler. Logları gerçek zamanlı izlemez, dosya bazlı çalışır. Alarmlar birer ipucudur; her eşleşme gerçek saldırı anlamına gelmez.

## Lisans

MIT
