# Nearby Recovery EACS — Cross-Platform Research Prototype (Windows / WSL2 / Linux)

مشروع بحثي تجريبي متكامل بلغة **Python** (واجهة سطر أوامر **CLI** + واجهة سطح مكتب داكنة **Tkinter GUI**) مستوحى ومُعاد بناؤه من بحث المستودع الأصلي **[`dreampiggy/nearby-recovery-eacs`](https://github.com/dreampiggy/nearby-recovery-eacs)** ليعمل خارج بيئة macOS، عبر إعادة تنفيذ طبقات بروتوكول Apple **`SetupKit` (`SKConnection`)** و**`CoreUtils` (`CUPairingSession` / `CUPairingStream` / `OPACK` / `TLV8`)** و**`NeRD` (Nearby Recovery)** فوق نواقل BLE قابلة للتبديل (`Bleak/WinRT`، و`Google Bumble`، و`Linux BlueZ`).

> ⚠️ **تنبيهات وتحذيرات أساسية**
> - **هذا نموذج بحثي غير مدعوم من Apple.**
> - أمر `eacs` **مدمّر بالكامل** ويمسح جميع بيانات وإعدادات الجهاز المستهدف.
> - في البحث الأصلي توجد **حالة نجاح موثّقة واحدة فقط** (`iPad mini A17 Pro / iPad16,1` على `iPadOS 18.6.2 / 22G100`). لا توجد أي ضمانات على بقاء إصدار النظام أو نجاح المسح أو سلامة الإقلاع على أجهزة أو إصدارات أخرى.
> - الأداة **لا تتجاوز Activation Lock / iCloud** ولا رمز الاقتران المكون من 6 أرقام الظاهر على شاشة الجهاز، ولا تنزّل Firmware، ولا ترسل `NeRDCommandRecover`.

---

## 1. أين وصلنا حالياً؟ (الحالة الراهنة وآخر نقطة توقّف)

هذا الملخّص يوثّق بدقة كل ما تم إنجازه والتحقق منه، وما تم اكتشافه ميدانياً حتى آخر نقطة توقّف، وما تبقى لإكمال التجربة الحيّة عبر L2CAP:

| المرحلة / المكوّن | الحالة | التفاصيل والنتائج الموثّقة |
|---|---|---|
| **مكدّس البروتوكول الكامل (Offline)** | ✅ مكتمل ومختبَر | تنفيذ كامل لـ `ble_adv`, `opack`, `tlv8`, `pair_setup` (SRP-6a + HKDF-SHA-512 + ChaCha20-Poly1305), `sk_connection`, و`guards` (`Fail-Closed`). |
| **الاختبارات الآلية (`pytest`)** | ✅ 34/34 ناجحة | تغطي جميع الطبقات، 8 متجهات اختبار لإعلانات BLE، محاكاة كاملة لنهاية-لنهاية (E2E) لبروتوكول `M1..M4` + `BasicConfig` + `EACS`، واختبارات الواجهة الرسومية وأمان `UsbDk`. |
| **واجهة سطح المكتب (`Tkinter GUI`) + `CLI`** | ✅ مكتمل | واجهة داكنة بـ 3 تبويبات (`BLE Probe`, `BasicConfig`, `EACS`) + مشغّل فوري `start_gui.bat` + نافذة PIN مقنّعة لا تسجل الرمز في السجلات. |
| **المسح الحي على Windows 11 (`BLE Probe`)** | ✅ ناجح ميدانياً | تم التحقق المباشر عبر `bleak` / WinRT باستخدام بطاقة البلوتوث المدمجة على Windows 11 والتقاط جهاز **iPhone 15 Pro Max** يعمل بنظام **iOS 27.2** يبث إعلان Nearby Recovery (`0x004C` / TLV `0x0F` / Action `0x25` (`37`)، `flags=64`، `nearbyActionLength=6`، `manufacturerLength=10`). |
| **ملاحظة نظام iOS 27.2 الميدانية** | 🔍 مكتَشف | على **iOS 27.2**، الضغط المطوّل على الزر الجانبي أثناء التشغيل يفتح قائمة **Recovery Options** الأصلية من Apple وفيها 5 خيارات مباشرة على الجهاز، من ضمنها خيار **`مسح جميع المحتويات والإعدادات` (Native EACS)** مباشرةً دون الحاجة لجهاز آخر. |
| **فتح قناة BLE L2CAP CoC (`PSM 130`) على Windows 11 بالبطاقة المدمجة** | ⚠️ عائق نظامي/تعريفي | 1) واجهة `WinRT` في Windows 11 **لا تدعم BLE L2CAP CoC** في User-Mode.<br>2) محاولة انتزاع بطاقة البلوتوث المدمجة (`Intel AX211` — `VID_8087&PID_0033`) من `BthUSB.sys` عبر `UsbDk 1.0.22` أدّت إلى **شاشة زرقاء (BSOD) في نواة Windows 11: `WDF_VIOLATION (0x0000010d)`** (موثّقة في سجل النظام `Event ID 1001`). **تم تعطيل `UsbDk` افتراضياً** وإضافة تحذير صريح في الكود والواجهة. |
| **الخطوة الحيّة المتبقية (نقطة الاستئناف القادمة)** | ⏳ بانتظار عتاد/بيئة L2CAP | تشغيل `basicconfig --auth-probe` ثم `basicconfig --read --verbose` عبر **دونجل USB Bluetooth خارجي (CSR/Realtek) بتعريف WinUSB (Zadig)** أو عبر **نظام Linux / آلة افتراضية Ubuntu مع BlueZ**، للتحقق الحي من مفاتيح غلاف `SKConnection` الأربعة (`--sk-keys`) عند أول حزمة `OPACK` مشفّرة واردة من الجهاز. |

> 📄 للتفاصيل الهندسية الكاملة، سجل المشكلات والحلول، نتائج التفكيك، وجدول الاستئناف خطوة بخطوة راجع: **[`docs/RESEARCH_AND_STATUS.md`](docs/RESEARCH_AND_STATUS.md)**

---

## 2. معمارية البروتوكول (5 طبقات)

على macOS تعتمد الأداة الأصلية على إطار النظام الخاص `SetupKit.framework`. لإعادة بناء التجربة خارج macOS، يقوم هذا المستودع بتنفيذ المكدّس كاملاً من طبقة الراديو حتى طبقة التطبيق:

```mermaid
flowchart TD
    A["Layer 1: BLE Advertising Scanner<br/>(ble_adv.py + winrt_bleak.py)<br/>Apple 0x004C / TLV 0x0F / Action 0x25 (37)"] --> B["Layer 2: BLE L2CAP CoC Transport<br/>(transports/bumble_l2cap.py | bluez_l2cap.py)<br/>Credit-Based Channel on PSM 130 (0x0082)"]
    B --> C["Layer 3: SKConnection Framing<br/>(sk_connection.py)<br/>4-byte header [frameType:u8, bodyLen:u24_be]"]
    C --> D["Layer 4: Transient Pair-Setup & Stream AEAD<br/>(tlv8.py + pair_setup.py)<br/>SRP-6a 3072-bit SHA-512 (M1..M4, flags=0x10)<br/>HKDF-SHA-512 + ChaCha20-Poly1305 (12B LE nonce, 4B AAD)"]
    D --> E["Layer 5: Apple OPACK + NeRD Application + Fail-Closed Guards<br/>(opack.py + guards.py)<br/>BasicConfig ('_bsCf') & Single-Shot EACS ('osrEventID')"]
```

### تفاصيل الطبقات المُنفّذة
1. **الاكتشاف السلبي (`nearby_eacs/ble_adv.py` + `nearby_eacs/transports/winrt_bleak.py`):**
   - تحليل إعلانات BLE لالتقاط `Company ID = 0x004C` ثم استخراج TLV من النوع `0x0F` (Nearby Action) والتحقق من أن `actionType == 0x25` (`37`)، مع احترام حدود طول الحزم وحماية المحلل ضد الحزم المشوّهة (8 متجهات اختبار مطابقة تماماً لـ `nearby_probe.m`).
2. **النقل عبر BLE L2CAP CoC (`nearby_eacs/transports/`):**
   - بروتوكول `SetupKit` / `NeRD` لا يستخدم GATT ولا كابل USB؛ بل يفتح قناة **BLE L2CAP Connection-Oriented Channel** على المنفذ الافتراضي **`PSM = 130` (`0x0082`)**.
   - نواقل قابلة للتبديل:
     - `winrt_bleak.py`: مسح سلبي أصلي على Windows 11/10 (وmacOS/Linux).
     - `bumble_l2cap.py`: مسح + L2CAP CoC عبر `Google Bumble` مع دونجل USB (`WinUSB` عبر Zadig أو `/dev/bus/usb`).
     - `bluez_l2cap.py`: قناة L2CAP CoC أصلية على Linux عبر `socket(AF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_L2CAP)`.
3. **التأطير (`nearby_eacs/sk_connection.py`):**
   - ترويسة من 4 بايت: `[frameType: uint8, bodyLen: uint24_be]`.
   - أنواع الإطارات المدعومة: `1` (NOP)، `2` (PairSetupStart)، `3` (PairSetupNext)، `5` (EncryptedObject)، `6` (PairVerifyStart)، `7` (PairVerifyNext)، `8` (UnencryptedConfig).
4. **الاقتران والتشفير (`nearby_eacs/tlv8.py` + `nearby_eacs/pair_setup.py`):**
   - ترميز **HAP / CoreUtils TLV8** مع دعم تجزئة القيم الأكبر من 255 بايت والقيم ذات الطول `0`.
   - **Transient Pair-Setup (`flags = 0x10`)** عبر **SRP-6a (RFC 5054, 3072-bit, SHA-512)** باسم المستخدم `"Pair-Setup"` ورمز الـ 6 أرقام الظاهر على شاشة الجهاز (`M1 -> M4`) مغلّفاً داخل `OPACK {"_pd": <TLV8>}`.
   - اشتقاق مفاتيح `CUPairingStream` عبر **`HKDF-SHA-512`** (`salt=b""`, `info=b"ClientEncrypt-main"` / `b"ServerEncrypt-main"`, بطول 32 بايت لكل مفتاح).
   - تشفير/فك تشفير **ChaCha20-Poly1305 AEAD** مع عدّاد Nonce من **12 بايت بترتيب Little-Endian** يبدأ من `0`، وتمرير ترويسة الإطار ذات الـ 4 بايت كـ **AAD**، وإلحاق وسم المصادقة (16 بايت).
5. **ترميز `OPACK` وبوابات الأمان (`nearby_eacs/opack.py` + `nearby_eacs/guards.py`):**
   - مُرمّز ومُفكّك كامل لصيغة Apple الثنائية **OPACK** مع فصل صارم بين `bool` و`int` ودعم جدول المراجع الخلفية (Back-reference table).
   - **بوابات `Fail-Closed`:**
     - `basicconfig` يستخدم سياسة `block_all` التي تمنع إرسال أي أمر تطبيقي قطعياً.
     - `eacs` يتحقق أولاً من استلام `BasicConfig` مطابق للشروط المراجعة (`NeRDIntentRecoveryMenu`، `NeRDVersionKey=2`، `NeRDSupportsMessaging=True`، `NeRDSupportsOOBMessaging=True`، `NeRDSupportsEACS=False`) قبل السماح بأمر وحيد فقط (`osrEventID` -> `{"NeRDCommand": "NeRDCommandEACS"}`) دون أي إعادة محاولة تلقائية.

---

## 3. هيكل المستودع والملفات

```text
nearby-recovery-eacs-win/
├── README.md                          # الشرح الكامل والوضع الحالي وتعليمات التشغيل
├── docs/
│   └── RESEARCH_AND_STATUS.md         # التوثيق الهندسي العميق، نتائج التفكيك، وسجل التجارب والمشكلات
├── pyproject.toml                     # إعدادات الحزمة ونقاط الدخول (nearby-eacs / nearby-eacs-gui)
├── requirements.txt                   # الاعتماديات الأساسية والتطويرية
├── start_gui.bat                      # مشغّل سريع بضغطة مزدوجة للواجهة الرسومية على Windows
├── nearby_cli.py                      # نقطة تشغيل CLI المباشرة
├── nearby_gui.py                      # نقطة تشغيل GUI المباشرة
├── nearby_eacs/
│   ├── __init__.py                    # إصدار الحزمة (0.1.0)
│   ├── ble_adv.py                     # محلل إعلانات Apple 0x004C / 0x0F / 0x25 + 8 اختبارات حدّية
│   ├── opack.py                       # مرمّز ومفكّك Apple OPACK الثنائي
│   ├── tlv8.py                        # مرمّز ومفكّك HAP/CoreUtils TLV8
│   ├── pair_setup.py                  # Transient SRP-6a (M1..M4) + CUPairingStream AEAD
│   ├── guards.py                      # بوابات الأمان Fail-Closed وسياسات الأوامر
│   ├── sk_connection.py               # عميل SKConnection (تأطير 4 بايت + PSM 130 + --sk-keys)
│   ├── cli.py                         # أوامر env-check / probe / basicconfig / eacs
│   ├── gui.py                         # واجهة Tkinter الداكنة (3 تبويبات + PIN modal + سجل مباشر)
│   └── transports/
│       ├── __init__.py
│       ├── base.py                    # الواجهة المجردة لنواقل L2CAP
│       ├── winrt_bleak.py             # المسح السلبي الأصلي عبر Bleak / WinRT
│       ├── bumble_l2cap.py            # ناقل Google Bumble BLE + L2CAP CoC (UsbDk معطّل افتراضياً)
│       └── bluez_l2cap.py             # ناقل Linux BlueZ L2CAP CoC الأصلي
└── tests/
    ├── __init__.py
    ├── test_ble_adv.py                # متجهات إعلانات BLE الـ 8
    ├── test_opack.py                  # اختبارات ترميز/فك ترميز OPACK وفصل bool/int
    ├── test_tlv8.py                   # اختبارات TLV8 والتجزئة (>255 بايت)
    ├── test_pair_setup.py             # اختبار المصادقة SRP-6a M1..M4 وتشفير CUPairingStream
    ├── test_guards.py                 # اختبارات بوابات Fail-Closed وسياسة single_eacs / block_all
    ├── test_sk_connection.py          # محاكاة كاملة E2E لـ SKConnection + BasicConfig + EACS
    ├── test_gui.py                    # اختبارات منطق GUI وقيم الأمان الافتراضية
    └── test_usbdk.py                  # اختبارات التأكد من تعطيل UsbDk افتراضياً وأمان الـ patch
```

---

## 4. التثبيت والتشغيل السريع

### أ) إنشاء البيئة الافتراضية وتثبيت الحزم (Python 3.11+)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### ب) تشغيل الواجهة الرسومية (GUI) على Windows

- انقر نقراً مزدوجاً على **`start_gui.bat`**.
- أو عبر PowerShell:
  ```powershell
  .\.venv\Scripts\python.exe nearby_gui.py
  ```

### ج) البدء الفوري على Windows في وضع المسح السلبي (`probe`)

يعمل المسح السلبي (`probe`) **مباشرةً على Windows 11/10** باستخدام بطاقة البلوتوث المدمجة دون أي تعديل على التعريفات:

```powershell
# فحص البيئة والمكتبات دون تهيئة البلوتوث
.\.venv\Scripts\python.exe nearby_cli.py env-check

# اختبارات المحلل الأوفلاين (8 حالات حدّية)
.\.venv\Scripts\python.exe nearby_cli.py probe --test-parser

# مسح سلبي لمدة 20 ثانية ورصد أجهزة Nearby Recovery (0x25) فقط
.\.venv\Scripts\python.exe nearby_cli.py probe --scan --nerd --seconds 20
```

---

## 5. متطلبات تشغيل `basicconfig` و `eacs` (فتح قناة L2CAP CoC على `PSM 130`)

لأن Windows (`WinRT` / `Win32`) لا يتيح فتح قنوات **BLE L2CAP CoC** من User-Mode، تحتاج عند الانتقال من `probe` إلى `basicconfig` أو `eacs` إلى أحد المسارين الآمنين التاليين:

### المسار 1 (الأكثر أماناً على Windows): `Google Bumble` + دونجل USB Bluetooth خارجي (`WinUSB`)

> 🛑 **تحذير حرج — لا تستخدم `UsbDk 1.0.22` مع بطاقة البلوتوث المدمجة على Windows 11:**
> أثبتت التجربة الفعلية أن محاولة فتح بطاقة البلوتوث المدمجة النشطة (`Intel(R) Wireless Bluetooth(R)` — `VID_8087&PID_0033` / `BthUSB.sys`) عبر `UsbDk 1.0.22` تسبّب شاشة زرقاء في نواة Windows 11 (`WDF_VIOLATION 0x0000010d`). لذلك تم تعطيل `UsbDk` افتراضياً في الكود والواجهة.

1. أوصل **دونجل USB Bluetooth خارجي مخصص** (مثل CSR 4.0/5.0 أو Realtek أو Broadcom) واترك بطاقة البلوتوث المدمجة لـ Windows دون مساس.
2. ثبّت تعريف **`WinUSB`** للدونجل الخارجي فقط عبر أداة **Zadig**.
3. شغّل الفحص غير المدمّر أولاً:
   ```powershell
   # 1. اختبار الوصول إلى تحدّي الاقتران فقط (لا يرسل أي PIN)
   .\.venv\Scripts\python.exe nearby_cli.py basicconfig --auth-probe AA:BB:CC:DD:EE:FF --transport bumble --hci usb:0 --verbose

   # 2. قراءة BasicConfig فقط (يمنع إرسال أي أمر تطبيقي قطعياً)
   .\.venv\Scripts\python.exe nearby_cli.py basicconfig --read AA:BB:CC:DD:EE:FF --transport bumble --hci usb:0 --verbose
   ```

### المسار 2: Linux أصلي / آلة افتراضية Ubuntu (`BlueZ`) أو `WSL2 + usbipd-win`

- **على Linux أصلي أو Ubuntu VM (مع تمرير الدونجل عبر USB Passthrough):**
  ```bash
  python3 nearby_cli.py basicconfig --auth-probe AA:BB:CC:DD:EE:FF --transport bluez --verbose
  python3 nearby_cli.py basicconfig --read AA:BB:CC:DD:EE:FF --transport bluez --verbose
  ```
- **على WSL2 مع `usbipd-win`:**
  - يمكن تمرير الدونجل الخارجي بـ `usbipd attach --wsl --busid <BUSID>` وتشغيل `--transport bumble --hci usb:0` مباشرةً دون إعادة بناء نواة Linux.
  - أما `--transport bluez` داخل WSL2 فيتطلب بناء نواة WSL2 مع تفعيل `CONFIG_BT`, `CONFIG_BT_LE`, و`CONFIG_BT_HCIBTUSB` وتشغيل `bluetoothd`.

---

## 6. التفصيل الوحيد المتبقي للتحقق الحي: مفاتيح غلاف `SKConnection` (`--sk-keys`)

في تفكيك `SetupKit.framework/SKConnection.m` (iOS 18.2)، يستخدم غلاف رسائل `OPACK` المشفّرة أربعة مفاتيح أرقام صحيحة (`NSNumber` literals عند العناوين `&unk_26D1D0370`, `388`, `3A0`, `3D0`) تمثل حقول `body`, `id`, `type`, `xid` (في حين أن قيم `type` مؤكدة: `1`=Event، `2`=Request، `3`=Response، وتستخدم `RPConnection` المفاتيح النصية `"_c"`, `"_i"`, `"_t"`, `"_x"`).

- القيم الافتراضية في الكود حالياً هي `1,2,3,4`.
- عند أول تشغيل حي ناجح للأمر غير المدمّر `basicconfig --read ... --verbose`، ستطبع الأداة مفاتيح حزمة `OPACK` الخام المستلمة؛ ويمكنك مطابقتها فوراً دون تعديل الكود عبر:
  ```powershell
  --sk-keys 0,1,2,3
  # أو لمفاتيح Rapport النصية:
  --sk-keys _c,_i,_t,_x
  ```

---

## 7. الاختبارات الأوفلاين (Offline Verification)

جميع الاختبارات التالية تعمل دون تهيئة البلوتوث أو فتح أي جهاز USB:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe nearby_cli.py env-check
.\.venv\Scripts\python.exe nearby_cli.py probe --check
.\.venv\Scripts\python.exe nearby_cli.py probe --test-parser
.\.venv\Scripts\python.exe nearby_cli.py basicconfig --check
.\.venv\Scripts\python.exe nearby_cli.py eacs --check
.\.venv\Scripts\python.exe nearby_cli.py eacs --selftest
```

---

## 8. الشكر والإسناد (Credits)

- يستند البحث البروتوكولي وبوابات الأمان ومتجهات الاختبار إلى العمل الأصلي في **[`dreampiggy/nearby-recovery-eacs`](https://github.com/dreampiggy/nearby-recovery-eacs)**.
- يعتمد نقل BLE L2CAP CoC خارج macOS على **[`Google Bumble`](https://github.com/google/bumble)** و**[`bleak`](https://github.com/hbldh/bleak)** و**`Linux BlueZ`**.
