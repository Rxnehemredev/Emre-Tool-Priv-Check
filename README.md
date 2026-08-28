# Emre Tool PrivCheck — Local Privilege Escalation Audit Tool

**Designed and developed by Emre Tool**

Emre Tool PrivCheck is a **read-only, defensive** local system auditor. It looks for the same misconfigurations a red-team enumeration script (like LinPEAS) checks for during the post-exploitation phase — SUID/SGID binaries, weak file permissions, dangerous sudo rules, hijackable PATH entries, insecure cron jobs — but instead of using them to escalate privileges, it reports them so **you** can fix them before an attacker finds them.

> This is a **blue-team / audit tool with a red-team enumeration mindset** — it thinks like an attacker enumerating a foothold, but it never attempts to gain, escalate, or abuse any privilege. It only reads local system state.

---

## Table of Contents

1. [How It Works](#how-it-works)
2. [What This Tool Does NOT Do](#what-this-tool-does-not-do)
3. [Features](#features)
4. [Legal & Ethical Use](#legal--ethical-use)
5. [Installation](#installation)
6. [Usage](#usage)
7. [Understanding the Output](#understanding-the-output)
8. [Project Structure](#project-structure)
9. [Roadmap](#roadmap)
10. [License](#license)
11. [Disclaimer](#disclaimer)

---

## How It Works

Emre Tool PrivCheck runs a series of **local, read-only checks** on the machine it is executed on:

1. **User & group context** — reports the current user, UID, and group memberships (some groups like `docker`, `disk`, or `lxd` are themselves privilege-escalation paths if misused).
2. **OS/kernel fingerprint** — reports the OS and kernel version so you can cross-reference it against public CVE databases yourself.
3. **SUID/SGID binary scan** — walks standard binary directories (`/usr/bin`, `/bin`, `/sbin`, etc.) looking for binaries with the SUID or SGID bit set, and flags any that appear on well-known privilege-escalation binary lists (e.g. GTFOBins categories) for manual review.
4. **Sudo configuration check** — runs `sudo -n -l` (non-interactive, no password prompt) to see what the current user can run via sudo, flagging `NOPASSWD` and blanket `ALL:ALL` rules.
5. **PATH environment check** — inspects the `PATH` variable for empty/relative entries or world-writable directories, both classic "PATH hijacking" vectors.
6. **Cron job audit** — checks `/etc/crontab`, `/etc/cron.d/*`, and the current user's crontab for scheduled jobs stored in world-writable files.
7. **Sensitive file permissions** — checks well-known sensitive paths (`/etc/shadow`, `/etc/sudoers`, SSH private keys) for permissions that are broader than they should be.
8. **World-writable file scan** — looks for world-writable files inside sensitive system directories (`/etc`, `/opt`, `/usr/local/bin`) that a privileged process might read or execute.

Every check is implemented using standard library filesystem calls (`os.stat`, `os.scandir`) or the exact same read-only commands a system administrator would run by hand (`sudo -l`, `crontab -l`). **Nothing is modified, exploited, or escalated** — the tool's entire output is a findings report.

---

## What This Tool Does NOT Do

- ❌ Does not exploit any vulnerability it finds
- ❌ Does not attempt to gain root or any elevated privilege
- ❌ Does not modify any file, permission, or configuration
- ❌ Does not touch any system other than the one it is run on — there is no network/target argument at all
- ❌ Does not generate or suggest ready-to-run exploit commands

It is an **enumeration and reporting tool only** — the same category as LinPEAS/WinPEAS's *reporting* function, without any of the exploitation tooling some red-team frameworks bundle alongside it.

---

## Features

- **8 categories of local security checks** covering the most common Linux privilege-escalation vectors
- **Severity ratings** (HIGH / MEDIUM / LOW / INFO) so you know what to fix first
- **Zero network activity** — purely local filesystem and command inspection
- **Structured export** — JSON or CSV for tracking findings over time or feeding into a report
- **Zero external dependencies** — pure Python 3 standard library
- **Safe to run repeatedly** — read-only, no side effects, no state changes

---

## Legal & Ethical Use

Because this tool only inspects the machine it runs on, the legal bar is simpler than for network scanners — but it's still worth stating clearly:

### ✅ Use it on:
- **Your own computer or servers.**
- **Machines you administer** as part of your job.
- Any system where you have **explicit authorization** to perform a local security audit (e.g. as part of an authorized penetration test, once you already have legitimate access to a host in scope).

### ❌ Do not use it to:
- Run this tool via unauthorized access on a system you don't control — running a "harmless" audit tool on a system you broke into is still unauthorized access, and the tool being read-only doesn't change that.
- Use its findings to actually escalate privileges on a system without authorization — this tool tells you *what* is misconfigured, not how to abuse it; using that information without permission is illegal.

**Rule of thumb**: If you're authorized to be logged into the box, you're authorized to run this on it. If you're not authorized to be logged in, running any tool — including a read-only one — doesn't make that access legal.

---

## Installation

### Requirements
- Python 3.8+ (no external packages required)
- Best supported on Linux; macOS is partially supported; Windows-specific checks are not yet implemented (see Roadmap)

### Option 1 — Run directly
```bash
git clone https://github.com/<your-username>/emre-tool-privcheck.git
cd emre-tool-privcheck
python3 emre_tool_privcheck/privcheck.py
```

### Option 2 — Install as a CLI command
```bash
git clone https://github.com/<your-username>/emre-tool-privcheck.git
cd emre-tool-privcheck
pip install .
emre-tool-privcheck
```

---

## Usage

```bash
emre-tool-privcheck [-o output.json] [--format json|csv] [--no-banner-art]
```

| Flag | Description | Default |
|---|---|---|
| `-o`, `--output` | Output file path | none |
| `--format` | `json` or `csv` | `json` |
| `--no-banner-art` | Hide startup ASCII banner | off |

### Examples
```bash
# Run a full audit and print to terminal
emre-tool-privcheck

# Run and export as JSON for later comparison
emre-tool-privcheck -o audit-2026-08-27.json

# Export as CSV for a spreadsheet
emre-tool-privcheck -o audit.csv --format csv
```

---

## Understanding the Output

```
🔴 [HIGH] Sensitive File Permissions: /etc/shadow is readable by non-root users
    Current permissions: 0o644. This file should only be readable by root.

ℹ️  [INFO] SUID/SGID Binaries: SUID bit set: /usr/bin/passwd
    Standard elevated-privilege binary; verify it matches your OS package baseline.
```

- **HIGH** — a real misconfiguration that a local attacker or malicious process could plausibly use for privilege escalation. Fix these first.
- **MEDIUM** — a weaker but still meaningful weakness (e.g. a readable SSH private key).
- **LOW** — minor hardening opportunities.
- **INFO** — informational context (OS version, user context, standard SUID binaries) — not necessarily a problem, but useful for manual review.

---

## Project Structure

```
emre-tool-privcheck/
├── emre_tool_privcheck/
│   ├── __init__.py
│   └── privcheck.py
├── setup.py
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Roadmap

- [ ] Windows-specific checks (unquoted service paths, AlwaysInstallElevated, weak service permissions)
- [ ] macOS-specific checks (LaunchDaemon permissions, TCC misconfigurations)
- [ ] Baseline comparison mode (diff findings between two scans)
- [ ] HTML report export

---

## License

Released under the **MIT License** — free to use, modify, and distribute, including commercially, provided the original copyright notice is kept. See [LICENSE](LICENSE).

---

## Disclaimer

Emre Tool PrivCheck is provided for educational purposes and authorized system auditing only. It performs read-only local checks and does not exploit, modify, or escalate anything. The developer, Emre Tool, assumes no liability for any misuse of this software or of the information it reports. Users are responsible for ensuring they are authorized to audit any system they run this tool on, and for how they act on its findings.

---
---

# Emre Tool PrivCheck — Yerel Yetki Yükseltme Denetim Aracı (Türkçe)

**Emre Tool tarafından tasarlandı ve geliştirildi**

Emre Tool PrivCheck, **salt-okunur ve savunma amaçlı** bir yerel sistem denetim aracıdır. Bir red team enumeration script'inin (LinPEAS gibi) post-exploitation aşamasında aradığı aynı yanlış yapılandırmaları — SUID/SGID binary'leri, zayıf dosya izinleri, tehlikeli sudo kuralları, ele geçirilebilir PATH girdileri, güvensiz cron job'ları — arar; ancak bunları yetki yükseltmek için kullanmak yerine, **siz** bir saldırgan bulmadan önce düzeltebilesiniz diye raporlar.

> Bu araç **red team enumeration zihniyetine sahip bir blue-team/denetim aracıdır** — bir saldırganın bir sistemde tutunma noktası ararken düşündüğü gibi düşünür, ancak hiçbir yetkiyi elde etmeye, yükseltmeye veya kötüye kullanmaya çalışmaz. Yalnızca yerel sistem durumunu okur.

---

## İçindekiler

1. [Sistem Nasıl Çalışır](#sistem-nasıl-çalışır)
2. [Bu Araç NELERİ YAPMAZ](#bu-araç-neleri-yapmaz)
3. [Özellikler](#özellikler)
4. [Yasal ve Etik Kullanım](#yasal-ve-etik-kullanım)
5. [Kurulum](#kurulum)
6. [Kullanım](#kullanım)
7. [Çıktıyı Anlamak](#çıktıyı-anlamak)
8. [Proje Yapısı](#proje-yapısı)
9. [Yol Haritası](#yol-haritası)
10. [Lisans](#lisans)
11. [Sorumluluk Reddi](#sorumluluk-reddi)

---

## Sistem Nasıl Çalışır

Emre Tool PrivCheck, çalıştığı makine üzerinde bir dizi **yerel, salt-okunur kontrol** gerçekleştirir:

1. **Kullanıcı ve grup bağlamı** — mevcut kullanıcıyı, UID'yi ve grup üyeliklerini raporlar (`docker`, `disk`, `lxd` gibi bazı gruplar kötüye kullanıldığında kendileri birer yetki yükseltme yolu olabilir).
2. **OS/kernel parmak izi** — OS ve kernel versiyonunu raporlar, böylece kendiniz genel CVE veritabanlarıyla karşılaştırabilirsiniz.
3. **SUID/SGID binary taraması** — standart binary dizinlerini (`/usr/bin`, `/bin`, `/sbin` vb.) gezerek SUID veya SGID biti ayarlanmış binary'leri arar ve bilinen yetki yükseltme binary listelerinde (örn. GTFOBins kategorileri) yer alanları manuel inceleme için işaretler.
4. **Sudo yapılandırma kontrolü** — mevcut kullanıcının sudo ile neler çalıştırabildiğini görmek için `sudo -n -l` (etkileşimsiz, şifre sormadan) çalıştırır; `NOPASSWD` ve genel `ALL:ALL` kurallarını işaretler.
5. **PATH ortam değişkeni kontrolü** — `PATH` değişkenini boş/göreli girdiler veya herkes tarafından yazılabilir dizinler için inceler; ikisi de klasik "PATH hijacking" vektörleridir.
6. **Cron job denetimi** — `/etc/crontab`, `/etc/cron.d/*` ve mevcut kullanıcının crontab'ını, herkes tarafından yazılabilir dosyalarda saklanan zamanlanmış görevler için kontrol eder.
7. **Hassas dosya izinleri** — bilinen hassas yolları (`/etc/shadow`, `/etc/sudoers`, SSH özel anahtarları) olması gerekenden geniş izinler için kontrol eder.
8. **Herkes tarafından yazılabilir dosya taraması** — hassas sistem dizinlerinde (`/etc`, `/opt`, `/usr/local/bin`) ayrıcalıklı bir sürecin okuyabileceği/çalıştırabileceği, herkes tarafından yazılabilir dosyaları arar.

Her kontrol, standart kütüphane dosya sistemi çağrıları (`os.stat`, `os.scandir`) veya bir sistem yöneticisinin elle çalıştıracağı aynı salt-okunur komutlar (`sudo -l`, `crontab -l`) kullanılarak uygulanmıştır. **Hiçbir şey değiştirilmez, istismar edilmez veya yükseltilmez** — aracın tüm çıktısı bir bulgu raporudur.

---

## Bu Araç NELERİ YAPMAZ

- ❌ Bulduğu hiçbir zafiyeti istismar etmez
- ❌ Root veya herhangi bir yükseltilmiş yetki elde etmeye çalışmaz
- ❌ Hiçbir dosyayı, izni veya yapılandırmayı değiştirmez
- ❌ Çalıştığı sistem dışında hiçbir sisteme dokunmaz — herhangi bir ağ/hedef parametresi bile yoktur
- ❌ Hazır çalıştırılabilir istismar komutları üretmez veya önermez

Bu, yalnızca bir **enumeration ve raporlama aracıdır** — bazı red-team framework'lerinin yanında paketlediği istismar araçları olmadan, LinPEAS/WinPEAS'ın *raporlama* fonksiyonuyla aynı kategoride.

---

## Özellikler

- En yaygın Linux yetki yükseltme vektörlerini kapsayan **8 kategori yerel güvenlik kontrolü**
- Neyi önce düzelteceğinizi bilmeniz için **önem derecesi** (HIGH / MEDIUM / LOW / INFO)
- **Sıfır ağ etkinliği** — tamamen yerel dosya sistemi ve komut incelemesi
- **Yapılandırılmış dışa aktarma** — zaman içindeki bulguları takip etmek veya bir rapora eklemek için JSON veya CSV
- **Harici bağımlılık yok** — saf Python 3 standart kütüphanesi
- **Tekrar tekrar çalıştırmak güvenli** — salt-okunur, yan etkisi yok, durum değişikliği yok

---

## Yasal ve Etik Kullanım

Bu araç yalnızca çalıştığı makineyi incelediği için yasal eşik, ağ tarayıcılarına göre daha basittir — ama yine de açıkça belirtmekte fayda var:

### ✅ Şunlarda kullanın:
- **Kendi bilgisayarınız veya sunucularınız.**
- İşiniz gereği **yönettiğiniz makineler**.
- Yerel bir güvenlik denetimi yapmak için **açık yetkilendirmeye** sahip olduğunuz herhangi bir sistem (örn. kapsam dahilindeki bir host'a zaten meşru erişiminiz olan, yetkilendirilmiş bir sızma testinin parçası olarak).

### ❌ Şunlar için kullanmayın:
- Kontrolünüzde olmayan bir sistemde yetkisiz erişim yoluyla bu aracı çalıştırmak — girdiğiniz bir sistemde "zararsız" bir denetim aracı çalıştırmak yine de yetkisiz erişimdir; aracın salt-okunur olması bunu değiştirmez.
- Bulgularını, yetkilendirme olmadan bir sistemde gerçekten yetki yükseltmek için kullanmak — bu araç size *neyin* yanlış yapılandırıldığını söyler, nasıl kötüye kullanılacağını değil; bu bilgiyi izinsiz kullanmak yasa dışıdır.

**Genel kural**: Kutuya giriş yapmaya yetkiliyseniz, üzerinde bunu çalıştırmaya da yetkilisiniz demektir. Giriş yapmaya yetkili değilseniz, herhangi bir aracı — salt-okunur olsa bile — çalıştırmak o erişimi yasal hale getirmez.

---

## Kurulum

### Gereksinimler
- Python 3.8+ (harici paket gerekmez)
- En iyi Linux'ta desteklenir; macOS kısmen desteklenir; Windows'a özgü kontroller henüz uygulanmadı (bkz. Yol Haritası)

### Seçenek 1 — Doğrudan çalıştırma
```bash
git clone https://github.com/<kullanici-adiniz>/emre-tool-privcheck.git
cd emre-tool-privcheck
python3 emre_tool_privcheck/privcheck.py
```

### Seçenek 2 — CLI komutu olarak kurma
```bash
git clone https://github.com/<kullanici-adiniz>/emre-tool-privcheck.git
cd emre-tool-privcheck
pip install .
emre-tool-privcheck
```

---

## Kullanım

```bash
emre-tool-privcheck [-o cikti.json] [--format json|csv] [--no-banner-art]
```

| Bayrak | Açıklama | Varsayılan |
|---|---|---|
| `-o`, `--output` | Çıktı dosya yolu | yok |
| `--format` | `json` veya `csv` | `json` |
| `--no-banner-art` | Başlangıç ASCII banner'ını gizle | kapalı |

### Örnekler
```bash
# Tam denetim çalıştır ve terminale yazdır
emre-tool-privcheck

# Çalıştır ve daha sonra karşılaştırmak için JSON'a aktar
emre-tool-privcheck -o audit-2026-08-27.json

# Excel için CSV olarak dışa aktar
emre-tool-privcheck -o audit.csv --format csv
```

---

## Çıktıyı Anlamak

```
🔴 [HIGH] Sensitive File Permissions: /etc/shadow is readable by non-root users
    Current permissions: 0o644. This file should only be readable by root.

ℹ️  [INFO] SUID/SGID Binaries: SUID bit set: /usr/bin/passwd
    Standard elevated-privilege binary; verify it matches your OS package baseline.
```

- **HIGH** — yerel bir saldırganın veya kötü niyetli bir sürecin yetki yükseltmek için makul şekilde kullanabileceği gerçek bir yanlış yapılandırma. Önce bunları düzeltin.
- **MEDIUM** — daha zayıf ama yine de anlamlı bir zafiyet (örn. okunabilir bir SSH özel anahtarı).
- **LOW** — küçük sertleştirme (hardening) fırsatları.
- **INFO** — bilgilendirici bağlam (OS versiyonu, kullanıcı bağlamı, standart SUID binary'leri) — mutlaka bir sorun değil, ama manuel inceleme için faydalı.

---

## Proje Yapısı

```
emre-tool-privcheck/
├── emre_tool_privcheck/
│   ├── __init__.py
│   └── privcheck.py
├── setup.py
├── requirements.txt
├── LICENSE
└── README.md
```

---

## Yol Haritası

- [ ] Windows'a özgü kontroller (tırnaksız servis yolları, AlwaysInstallElevated, zayıf servis izinleri)
- [ ] macOS'a özgü kontroller (LaunchDaemon izinleri, TCC yanlış yapılandırmaları)
- [ ] Temel karşılaştırma modu (iki tarama arasındaki farkı gösterme)
- [ ] HTML rapor dışa aktarma

---

## Lisans

**MIT Lisansı** altında yayınlanmıştır — orijinal telif bildirimi korunduğu sürece ticari kullanım dahil serbestçe kullanılabilir, değiştirilebilir ve dağıtılabilir. Bkz. [LICENSE](LICENSE).

---

## Sorumluluk Reddi

Emre Tool PrivCheck yalnızca eğitim amaçlı ve yetkili sistem denetimi için sunulmaktadır. Yalnızca salt-okunur yerel kontroller gerçekleştirir; hiçbir şeyi istismar etmez, değiştirmez veya yükseltmez. Geliştirici Emre Tool, bu yazılımın veya raporladığı bilgilerin kötüye kullanılmasından sorumlu tutulamaz. Bu aracı çalıştırdığınız herhangi bir sistemi denetlemeye yetkili olduğunuzdan emin olmak ve bulgulara nasıl davranacağınız tamamen kullanıcının sorumluluğundadır.
