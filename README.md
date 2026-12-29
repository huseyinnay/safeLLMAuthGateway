# safeLLMAuthGateway — Auth + RBAC + Audit Log + API Gateway (BFF)

`safeLLMAuthGateway`, 4 katmanlı **SafeLLM** platformunun tek HTTP giriş kapısıdır (BFF / API Gateway). Sıfır üçüncü parti Go bağımlılığı (`stdlib`-only) ile yazılmıştır.

## 4 Katmanlı Mimari

1. **`safeLLMEngine`** (`api.sock`) — Sıfır-dış-ağ GGUF çıkarım motoru.
2. **`safeLLMMemoryDatabase`** (`memory.sock`) — AES-256-GCM şifreli kalıcı kişi hafızası.
3. **`safeLLMChatMemoryDatabase`** (`chat.sock`) — AES-256-GCM şifreli çok turlu sohbet geçmişi.
4. **`safeLLMAuthGateway`** (`127.0.0.1:8080`) — Kullanıcı kaydı/girişi, `HttpOnly` oturum cookie'si, `user`/`admin` RBAC, admin denetim kaydı (`admin_audit_logs`) ve `safeLLMWeb` (TypeScript arayüzü) için BFF/Gateway.

## Güvenlik Tasarımı

- **İç Servisler Sıfır-Dış-Ağ Kalır:** `chat.sock` ve `memory.sock` yalnızca Unix Domain Socket + `/run/secrets/` iç token'ları ile erişilir; tarayıcı bu token'ları asla görmez.
- **Sıkı Kullanıcı İzolasyonu:** `/api/chat`, `/api/sessions` ve `/api/memories` uçlarında `user_id` istemciden alınmaz; yalnızca doğrulanmış sunucu taraflı oturumdan (`auth_sessions`) okunur.
- **Parola & Oturum Güvenliği:** Parolalar **PBKDF2-HMAC-SHA256** (210.000 iterasyon + 128-bit CSPRNG salt) ile hash'lenir; oturum token'larının yalnızca `SHA-256` özeti `auth_db`'de tutulur.
- **Admin Audit Log:** Bir `admin`, başka bir kullanıcının sohbetlerini/hafızasını görüntülediğinde veya rol/durum değiştirdiğinde `admin_audit_logs` tablosuna değiştirilemez kayıt düşülür (mesaj içeriği asla loglanmaz).
- **CORS + Origin CSRF Koruması:** Yalnızca `--cors-origins` ile izin verilen `safeLLMWeb` origin'lerine `Access-Control-Allow-Credentials: true` izni verilir.

## Başlatma

Önce `safeLLMEngine`, `safeLLMMemoryDatabase` ve `safeLLMChatMemoryDatabase` servislerinin çalıştığından emin olun, ardından:

```bash
chmod +x ./up.sh
./up.sh
```

İlk başlatmada `./secrets/bootstrap_admin_password.txt` içine otomatik güçlü bir `admin` parolası oluşturulur.

## API Kullanımı (`curl` ile Hızlı Test)

### 1. Sağlık Kontrolü
```bash
curl http://127.0.0.1:8080/api/health
```

### 2. Kullanıcı Kaydı & Oturum Cookie'si Alma (`POST /api/auth/register`)
```bash
curl -c cookies.txt -X POST http://127.0.0.1:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"ali","display_name":"Ali Yılmaz","password":"GucluParola123!"}'
```

### 3. Sohbet Etme & Kendi Geçmişini / Hafızasını Görme (yalnızca kendi `user_id`'si)
```bash
# Tek seferde JSON yanıt
curl -b cookies.txt -X POST http://127.0.0.1:8080/api/chat \
  -H "Content-Type: application/json" \
  -d '{"message":"Merhaba, ben Ali. Go ile sistem programlıyorum."}'

# Anlık kelime akışlı (SSE Streaming) yanıt — safeLLMWeb arayüzü için
curl -N -b cookies.txt -X POST http://127.0.0.1:8080/api/chat/stream \
  -H "Content-Type: application/json" \
  -d '{"message":"Bana 3 maddede sıfır-dış-ağ mimarisini anlat."}'

curl -b cookies.txt http://127.0.0.1:8080/api/sessions
curl -b cookies.txt http://127.0.0.1:8080/api/memories
```

### 4. Admin Girişi & Admin Paneli Uçları
```bash
curl -c admin_cookies.txt -X POST http://127.0.0.1:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"admin\",\"password\":\"$(cat ./secrets/bootstrap_admin_password.txt)\"}"

# Tüm kullanıcıları listele
curl -b admin_cookies.txt http://127.0.0.1:8080/api/admin/users

# Seçilen kullanıcının sohbetlerini ve hafızasını incele (audit log otomatik yazılır)
curl -b admin_cookies.txt http://127.0.0.1:8080/api/admin/users/<USER_ID>/sessions
curl -b admin_cookies.txt http://127.0.0.1:8080/api/admin/users/<USER_ID>/memories

# Admin denetim kayıtlarını görüntüle
curl -b admin_cookies.txt http://127.0.0.1:8080/api/admin/audit-logs

# Kullanıcıyı tüm sistemden kademeli sil (KVKK: chat.sock + memory.sock + auth_db)
curl -X DELETE -b admin_cookies.txt http://127.0.0.1:8080/api/admin/users/<USER_ID>
```
