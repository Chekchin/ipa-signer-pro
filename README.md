# CHEK SIGNER v2 (កំណែសុវត្ថិភាព)

## ឯកសារ
- `server.py` និង `templates/index.html` ជំនួសឯកសារចាស់ (កុំប៉ះ `zsign`, `static`, `preloaded`, `templates/key_generator.html`)
- `requirements.txt` (មាន waitress), `Dockerfile` (Build zsign សម្រាប់ Linux), `.dockerignore`, `.gitignore`

## ដំណើរការលើ Mac (សាកល្បង)
```
cd ~/Downloads/ipa-signer-pro
pip3 install -r requirements.txt
python3 server.py
```
បើក http://127.0.0.1:8889  (ចង់ឱ្យឧបករណ៍ផ្សេងក្នុង Wi-Fi ចូល៖ `HOST=0.0.0.0 python3 server.py`)

## អថេរ (Environment Variables)
| អថេរ | តម្លៃលំនាំដើម | ន័យ |
|---|---|---|
| `CHEK_ADMIN_KEY` | (ទទេ) | Key របស់ Admin (ត្រូវការសម្រាប់ Sync Key និងលុបទាំងអស់) |
| `CHEK_DATA_DIR` | ថត app | ថតរក្សាទុកជាប់ជានិច្ច (Volume) សម្រាប់ keys_vault.json, permanent_output |
| `CHEK_MAX_IPA_MB` | 800 | ទំហំ IPA អតិបរមា (MB) |
| `CHEK_MAX_UNZIPPED_MB` | 3 × ទំហំ IPA | ទំហំពន្លាអតិបរមា (ការពារ zip bomb) |
| `CHEK_MAX_STORAGE_MB` | 8000 | Disk សរុបអតិបរមាសម្រាប់ IPA ដែល Sign |
| `CHEK_MAX_PARALLEL_SIGNS` | 2 | Sign ក្នុងពេលតែមួយ (កាត់បន្ថយ RAM/CPU) |
| `CHEK_MAX_ACTIVE_JOBS` | 4 | Job កំពុងរង់ចាំ/ដំណើរការសរុប |
| `CHEK_MAX_JOBS_PER_IP` | 2 | Job សកម្មក្នុងមួយ IP |
| `CHEK_SIGN_RATE` | 12 | Sign ក្នុង 10 នាទី ក្នុងមួយ IP |
| `CHEK_ZSIGN_TIMEOUT` | 900 | វិនាទី មុនបញ្ឈប់ zsign ដែលគាំង |
| `CHEK_TRUST_PROXY` | 0 (Dockerfile ដាក់ 1) | ជឿ X-Forwarded-* របស់ Hosting (ដើម្បីដឹង IP ពិត) |
| `CHEK_CLIENT_IP_HEADER` | (ទទេ) | ឧ. `CF-Connecting-IP` បើនៅពីក្រោយ Cloudflare |
| `CHEK_PUBLIC_URL` | (ទទេ) | ឧ. `https://sign.chekstore.store` (បើចង់កំណត់ដោយដៃ) |
| `KEY_SERVER_VERIFY_URL` | (ទទេ) | ឧ. `https://ឈ្មោះ-key-server.fly.dev/api/keys/verify`។ បើមិនដាក់ Signer ប្រើ vault ក្នុង Server នេះ (ទទេ → Key ថ្មីពី key_generator មិនអាចប្រើបាន) |
| `CHEK_SIGNER_SECRET` | (ទទេ) | សម្ងាត់ 16+ តួ ដូចគ្នានឹង Key Server (ដើម្បីបញ្ជូន IP ពិតរបស់អ្នកប្រើ) |
| `CHEK_KEY_FALLBACK_LOCAL` | 0 | 1 = បើ Key Server ដាច់ ប្រើ vault ក្នុង Server នេះ (មិនណែនាំ ព្រោះទិន្នន័យអាចចាស់) |
| `CHEK_ENABLE_KEY_VAULT` | 0 | 1 = បើកទំព័រ `/key-vault` (មិនគួរបើកលើដែនសាធារណៈ) |
| `CHEK_LINK_SECRET` | ចៃដន្យ | សម្ងាត់ហត្ថលេខា Link ដំឡើង (ដាក់ថេរ បើចង់ឱ្យ Link នៅរស់ពេល restart) |

## ដាក់ Online (Railway)
1. Push ទៅ GitHub (Private) → Railway → New → GitHub Repo (វានឹងប្រើ Dockerfile)។
2. Settings → Region: Southeast Asia (Singapore)។
3. Add Volume mount `/data` (សម្រាប់ keys_vault.json និង Link រក្សារហូត)។
4. Variables: `CHEK_ADMIN_KEY`, `CHEK_LINK_SECRET`, `CHEK_CLIENT_IP_HEADER=CF-Connecting-IP` (បើប្រើ Cloudflare)។
5. កុំរត់ច្រើន Instance/Worker (Job នៅក្នុង RAM)។
6. Cloudflare Free កំណត់ Upload 100MB/Request ពេលបើកពពក (Proxy)។ IPA ធំជាងនេះ ត្រូវបិទ Proxy (DNS only) ឬបន្ថយ `CHEK_MAX_IPA_MB`។

## ទំហំ Disk ដែលត្រូវការ
ក្នុងពេល Sign IPA 1 ឯកសារ ប្រើ Disk ប្រហែល 3–4 ដង នៃទំហំ IPA (waitress ទុកបណ្តោះអាសន្ន + ហ្វាល Upload + ហ្វាលពន្លា + ហ្វាលលទ្ធផល)។
