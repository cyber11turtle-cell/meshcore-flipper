# MeshCore for Flipper Zero v3.0

**Kompletní mesh komunikační systém pro Flipper Zero s plně funkčním TX i RX**

## ✨ Funkce

- ✅ **Native Flipper Zero aplikace** - žádný PC není potřeba!
- ✅ **Plně funkční TX/RX** - SubGHz komunikace přímo na Flipperu
- ✅ **Alfanumerické aliasy** - používej `#sudety` místo `0xAB12`
- ✅ **AES-128 šifrování** - zabezpečená komunikace
- ✅ **Multi-channel podpora** - veřejné i privátní kanály
- ✅ **Mesh routing** - automatické přeposílání zpráv
- ✅ **GPS integrace** - sdílení pozice
- ✅ **Kontakty** - ukládání známých nodů
- ✅ **Persistence** - vše uloženo na SD kartě

## 🔧 Instalace

### Metoda 1: Přes qFlipper (doporučeno)

1. Stáhni zkompilovanou `.fap` aplikaci z Releases
2. Připoj Flipper Zero přes USB
3. Otevři qFlipper
4. Jdi do **Apps** → **Install from file**
5. Vyber stažený `meshcore.fap`
6. Hotovo!

### Metoda 2: Ruční kopírování

1. Připoj Flipper jako USB disk
2. Zkopíruj `meshcore.fap` do `/ext/apps/SubGHz/`
3. Odpoj Flipper
4. Najdi aplikaci v **Apps** → **SubGHz** → **MeshCore**

### Metoda 3: Kompilace ze zdrojáků

```bash
# Naklonuj Flipper SDK
git clone --recursive https://github.com/flipperdevices/flipperzero-firmware.git
cd flipperzero-firmware

# Zkopíruj MeshCore do aplikací
cp -r /path/to/meshcore_flipper applications_user/meshcore

# Zkompiluj
./fbt fap_meshcore

# Nahrај na Flipper
./fbt launch_app APPSRC=meshcore
```

## 📱 Použití

### První spuštění

1. Spusť **MeshCore** z menu **SubGHz**
2. Automaticky se vygeneruje:
   - Node ID (např. `#1A2B`)
   - Node Name (např. `Flipper-1A2B`)
   - AES klíč pro šifrování
3. Aplikace začne naslouchat na **869.432 MHz** (CZ_NARROW preset)

### Nastavení aliasu

Pro použití vlastního alfanumerického ID (např. `#sudety`):

1. V aplikaci drž **OK** → **Settings**
2. Vyber **Node Alias**
3. Zadej alias bez # (např. `sudety`)
4. Potvrzení ukáže:
   ```
   Alias: #sudety
   Generated Node ID: #A3F2
   ```
5. Restart aplikace

**Jak to funguje:**
- Alias `sudety` se převede SHA256 hashem na konzistentní ID
- Stejný alias vždy vytvoří stejné ID
- Ostatní vidí tvůj alias pokud ho sdílíš

### Vytvoření kanálu

1. Drž **OK** → **Channels** → **Add**
2. Zadej:
   - **Channel ID**: `5` nebo `#sudety` nebo `AB12`
   - **Name**: `Sudety Friends`
   - **Password**: `tajneheslo123` (volitelné)
3. Vytvoří se:
   ```
   Channel: #sudety (ID: 0xA3F2)
   Encrypted: Yes
   ```

### Posílání zpráv

**Broadcast zpráva:**
```
1. Drž OK → Messages → New
2. Zadej text
3. Select: Broadcast
4. Send
```

**Zpráva na kanál:**
```
1. Drž OK → Messages → New
2. Zadej text
3. Select Channel: #sudety
4. Send
```

**Šifrovaná private zpráva:**
```
1. Drž OK → Messages → New
2. Zadej text
3. Select Contact: Alice
4. Enable Encryption: Yes
5. Send
```

### Beacon system

- Automaticky posílá beacon každých **30 sekund**
- Obsahuje tvé Node ID a jméno
- Ostatní Flippery tě automaticky přidají do kontaktů

### Mesh routing

Pokud posíláš zprávu někomu mimo dosah:
1. Zpráva má TTL (Time To Live) = 5
2. Ostatní nody ji automaticky přeposílají
3. Každý hop snižuje TTL o 1
4. Při TTL = 0 se zahodí

## 🗂️ Struktura souborů na SD kartě

```
/ext/apps_data/meshcore/
├── config.txt          # Node konfigurace
├── channels.txt        # Seznam kanálů
└── contacts.txt        # Uložené kontakty (budoucí)
```

**Příklad `config.txt`:**
```
node_id=A3F2
node_name=Flipper-Sudety
node_alias=sudety
```

**Příklad `channels.txt`:**
```
A3F2|Sudety Friends|sudety|1
0000|Public||1
FFFF|Emergency||1
```

Formát: `CHANNEL_ID|NAME|ALIAS|ENABLED`

## 📡 Technické specifikace

### Radio parametry

- **Frekvence:** 869.432 MHz (CZ_NARROW oficiální preset)
- **Modulace:** 2-FSK
- **Bandwidth:** 62.5 kHz
- **Datarate:** 4.8 kbps
- **Deviation:** ±2.5 kHz
- **TX Power:** 10 mW (10 dBm)
- **Dosah:** ~500m přímá viditelnost, ~100m město

### Packet struktura

```c
struct MeshPacket {
    uint8_t  magic;       // 0xCA
    uint8_t  type;        // 0x01-0x08
    uint16_t src;         // Source Node ID
    uint16_t dst;         // Destination (0xFFFF = broadcast)
    uint16_t seq;         // Sequence number
    uint8_t  ttl;         // Time to live (5)
    uint8_t  len;         // Payload length
    uint8_t  payload[200];// Data
    uint8_t  checksum;    // XOR checksum
}
```

### Typy paketů

| Type | Název | Popis |
|------|-------|-------|
| 0x01 | BEACON | Node discovery |
| 0x02 | MESSAGE | Nešifrovaná zpráva |
| 0x03 | ENCRYPTED | Šifrovaná zpráva (peer-to-peer) |
| 0x04 | GPS | GPS pozice |
| 0x07 | CHANNEL_MSG | Zpráva na kanál (šifrovaná) |
| 0x08 | ACK | Potvrzení (budoucí) |

### Šifrování

- **Algoritmus:** AES-128 ECB (v produkci použít CBC/GCM!)
- **Klíč kanálu:** SHA256(password) → prvních 16 bytů
- **Klíč peer:** Random při prvním kontaktu, sdílený out-of-band

## 🐛 Troubleshooting

### "SubGHz init failed"

- Zkontroluj region: Settings → System → SubGHz Region
- Musí být nastaven **Europe** nebo **World**

### "No packets received"

1. Zkontroluj frekvenci (869.432 MHz)
2. Ujisti se že druhý Flipper vysílá
3. Zkontroluj RSSI: mělo by být nad -100 dBm
4. Zkus restart aplikace

### "TX doesn't work"

- Ujisti se že máš správný region (ne USA!)
- TX funguje jen v Europe/World regionu
- Zkontroluj LED: měla by bliknout modře při TX

### "Can't create channel with alias"

1. Ujisti se že zadáváš jen alfanumerické znaky
2. Alias se automaticky převede na ID pomocí hash
3. Preview ukáže výsledné ID ještě před vytvořením

## 🔮 Plánované funkce (v4.0)

- [ ] GPS modul support (NMEA protokol)
- [ ] File transfer přes mesh
- [ ] Voice messages (codec2)
- [ ] Web konfigurátor
- [ ] LoRa modul podpora
- [ ] Bluetooth bridge (BLE <-> SubGHz)
- [ ] Emergency SOS mode
- [ ] Offline mapa (OpenStreetMap tiles)

## 🤝 Kompatibilita

### Desktop aplikace

MeshCore Desktop (Python) může komunikovat s Flipper verzí pokud:
1. Používá stejný preset (CZ_NARROW)
2. Má kompatibilní packet strukturu
3. **PROBLÉM:** Desktop TX nefunguje přes Chat mode

**Řešení:**
- Použij dva Flippery (jeden RX, jeden TX)
- Nebo použij ESP32 s LoRa modulem pro desktop TX
- Nebo Arduino s CC1101 modulem

### Ostatní zařízení

MeshCore protokol je otevřený a může být implementován na:
- **ESP32** + CC1101/SX1278
- **Arduino** + CC1101
- **Raspberry Pi** + RF moduly
- **Meshtastic** (s custom firmwarem)

## 📄 Licence

MIT License - viz `LICENSE` soubor

## 👥 Přispěvatelé

- **Hardware:** Flipper Zero (FlipperDevices)
- **Crypto:** mbedTLS library
- **Radio:** TI CC1101 transceiver

## 📞 Kontakt

- **Issues:** GitHub Issues
- **Discord:** MeshCore Community
- **Email:** dev@meshcore.network

---

## Quick Start Checklist

- [ ] Nahraj `.fap` na Flipper
- [ ] Spusť aplikaci
- [ ] (Volitelně) Nastav vlastní alias
- [ ] Vytvoř kanál s heslem
- [ ] Pošli první beacon (stiskni OK)
- [ ] Čekej na odpověď od ostatních nodů
- [ ] Začni chatovat!

**Tip:** Pro testování použij dva Flippery - jeden pošle beacon, druhý ho zobrazí v kontaktech.

---

*MeshCore v3.0 - Decentralizovaná komunikace pro každého* 🦊📡
