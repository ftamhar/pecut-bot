# Pecut Bot (PB)

## Run

```bash
	go run main.go -token <token> -id <chat_id> -thread <thread_id> -v
```

## Environment variables

Semua flag juga bisa diset lewat environment variable. **Env yang ter-set
(non-kosong) menimpa nilai flag.**

| Env var              | Flag      | Keterangan                | Contoh                 |
|----------------------|-----------|---------------------------|------------------------|
| `TELEGRAM_TOKEN`     | `-token`  | Token bot Telegram        | `123456:ABC-DEF...`    |
| `TELEGRAM_CHAT_ID`   | `-id`     | Chat ID grup              | `-1002406547141`       |
| `TELEGRAM_THREAD_ID` | `-thread` | Thread/topic ID           | `17239`                |
| `VERBOSE`            | `-v`      | Logging debug (`true`/`false`) | `true`            |
| `SKIP_FLAG_CHECK`    | —         | Lewati validasi konfigurasi (dipakai test) | `1`  |

Nilai env yang tidak valid (mis. `TELEGRAM_CHAT_ID=abc`) menghentikan startup
dengan pesan error yang jelas.

Contoh:

```bash
	export TELEGRAM_TOKEN="123456:ABC-DEF..."
	export TELEGRAM_CHAT_ID="-1002406547141"
	export TELEGRAM_THREAD_ID="17239"
	export VERBOSE=true
	go run main.go
```
