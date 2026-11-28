# Research Notes, Protocol Specification & Current Stopping Point

> توثيق هندسي وميداني شامل لكل ما تم بناؤه، تفكيكه، اختباره، والمشكلات التي تم حلّها أو رصدها حتى آخر نقطة توقّف في المشروع.

---

## 1. ملخص البروتوكول المُفكّك (Reverse-Engineered Spec)

اعتمد تنفيذ المكدّس على تحليل المستودع الأصلي [`dreampiggy/nearby-recovery-eacs`](https://github.com/dreampiggy/nearby-recovery-eacs) ومراجعة تفكيكات أطر iOS العامة (`SKSetupClient.m`, `SKConnection.m`, `SKStepBasicConfigClient.m`, `CUPairingSession.m`, `CUPairingStream.m`, `NeRDTapToManager.mm`):

### أ) الاكتشاف (BLE Advertising)
| الحقل | القيمة |
|---|---|
| Apple Company Identifier | `0x004C` (Little-Endian: `4C 00`) |
| Continuity TLV Type | `0x0F` (Nearby Action) |
| Nearby Action Type | `0x25` (`37` عشرياً — Nearby Recovery / NeRD) |
| مثال إعلان حي تم رصده | `nearbyActionType: 37`, `nearbyActionFlags: 64 (0x40)`, `nearbyActionLength: 6`, `manufacturerLength: 10` |

### ب) طبقة النقل (Transport)
- يستخدم `NeRDTapToManager` خادم `SKSetupServer` عبر `CBConnection` لفتح قناة **BLE L2CAP Connection-Oriented Channel (CoC)** على المنفذ الافتراضي **`PSM = 130` (`0x0082`)**.
- لا يوجد مسار GATT بديل ولا مسار USB cable في `NeRDTapToManager`.

### ج) تأطير `SKConnection` (4-Byte Framing)
كل إطار على قناة L2CAP يبدأ بترويسة من 4 بايت:
```text
+-------------------+-----------------------------------+-------------------------+
| frameType (1B u8) | bodyLength (3B uint24 big-endian) | payload (bodyLength B)  |
+-------------------+-----------------------------------+-------------------------+
```

| `frameType` | المعنى |
|---|---|
| `1` | `NOP` |
| `2` | `PairSetupStart` (M1 داخل OPACK `{"_pd": <TLV8>}`) |
| `3` | `PairSetupNext` (M2 / M3 / M4 داخل OPACK `{"_pd": <TLV8>}`) |
| `5` | `EncryptedObject` (نص مشفّر ChaCha20-Poly1305 + وسم 16 بايت) |
| `6` | `PairVerifyStart` |
| `7` | `PairVerifyNext` |
| `8` | `UnencryptedConfig` |

### د) الاقتران المؤقت وتشفير القناة (`CUPairingSession` / `CUPairingStream`)
- **وضع الاقتران:** Transient Pair-Setup (`kPairingFlags = 0x10` عبر TLV8 tag `0x13`).
- **خوارزمية SRP:** RFC 5054 بمجموعة 3072-bit، دالة التجزئة `SHA-512`، اسم المستخدم الثابت `"Pair-Setup"`، وكلمة المرور هي رمز الـ 6 أرقام المعروض على شاشة الجهاز.
- **التسلسل:** `M1 -> M2 -> M3 -> M4` (بدون تبادل مفاتيح طويلة الأمد M5/M6 لأن الوضع Transient).
- **اشتقاق المفاتيح (`HKDF-SHA-512`):**
  - `salt = b""`
  - مفتاح إرسال العميل: `info = b"ClientEncrypt-main"` (32 بايت)
  - مفتاح استقبال العميل (إرسال الخادم): `info = b"ServerEncrypt-main"` (32 بايت)
- **التشفير المتدفّق (`ChaCha20-Poly1305 AEAD`):**
  - Nonce بطول **12 بايت**، عدّاد يبدأ من `0` ويُرمّز بترتيب **Little-Endian** (زيادة البايت `0` أولاً مع كل إطار مشفّر).
  - الـ `AAD` هي **ترويسة الإطار ذات الـ 4 بايت** (`[frameType, len24_be]`) كما هي على السلك.
  - يُلحق وسم Poly1305 (16 بايت) بنهاية النص المشفّر.

### هـ) طبقة التطبيق وبوابات الأمان (`NeRD` + `guards.py`)
- **طلب `BasicConfig`:** معرّف الطلب `"_bsCf"` بحمولة:
  ```json
  {
    "NeRDVersionKey": 2,
    "NeRDSupportsMessaging": true,
    "NeRDSupportsOOBMessaging": true
  }
  ```
- **بوابة المراجعة (`reviewed_config`):** يجب أن يطابق الرد التكوين المراجع (`NeRDIntentRecoveryMenu`، `NeRDVersionKey == 2`، `NeRDSupportsMessaging == True`، `NeRDSupportsOOBMessaging == True`، `NeRDSupportsEACS == False`)، وإلا تُرفض أي خطوة تالية (`Fail-Closed`).
- **حدث `EACS` الوحيد المسموح:** معرّف الحدث `"osrEventID"` بحمولة `{"NeRDCommand": "NeRDCommandEACS"}` فقط، وينتظر `{"NeRDState": "NeRDStateEACSSuccess"}` دون إعادة محاولة تلقائية.
- **التفصيل الوحيد غير المؤكّد حيّاً بعد:** القيم العددية الدقيقة لمفاتيح القاموس الأربعة (`body`, `id`, `type`, `xid`) داخل غلاف `SKConnection` المشفّر (`&unk_26D1D0370 / 388 / 3A0 / 3D0` في IDA)، وتم جعلها قابلة للتغيير الفوري عبر `--sk-keys` (الافتراضي `1,2,3,4`) مع طباعة المفاتيح الخام عند تفعيل `--verbose`.

---

## 2. نتائج التجارب الميدانية (Empirical Hardware Findings)

أُجريت التجارب على جهاز **Windows 11** ببطاقة بلوتوث مدمجة **`Intel(R) Wireless Bluetooth(R)` (`USB\VID_8087&PID_0033`)** مقابل هاتف **`iPhone 15 Pro Max`** يعمل بنظام **`iOS 27.2`**:

### 1) اكتشاف خيارات الاسترداد الأصلية في `iOS 27.2`
عند الضغط المطوّل على الزر الجانبي أثناء تشغيل الهاتف من وضع الإطفاء (حتى تجاوز شعار Apple)، ظهرت شاشة **`Loading recovery options`** بـ 5 خيارات أصلية باللغة العربية:
1. مساعد الاسترداد
2. تحديث البرنامج
3. نمط التشخيص
4. **`مسح جميع المحتويات والإعدادات`** *(تتيح Apple الآن خيار EACS مباشرةً من قائمة الاسترداد على الجهاز في iOS 27.2!)*
5. نمط الاسترداد باستخدام الكمبيوتر

### 2) نجاح المسح الحي (`BLE Probe`) على Windows 11
باستخدام الواجهة الرسومية (`nearby_gui.py` / `bleak` WinRT) والبطاقة المدمجة بدون أي تعديل على التعريفات، تم رصد الهاتف المستهدف حيّاً بسجل NDJSON مطابق للمواصفات (تم تعمية العنوان العشوائي لأغراض الخصوصية):
```json
{
  "addressType": "random_or_winrt",
  "appleManufacturer": true,
  "identifier": "XX:XX:XX:XX:XX:XX",
  "localName": "",
  "manufacturerLength": 10,
  "nearbyActionFlags": 64,
  "nearbyActionLength": 6,
  "nearbyActionType": 37,
  "observation": "osrecovery_candidate_identity_unconfirmed",
  "rssi": -60,
  "serviceUUIDs": []
}
```
> النتيجة: طبقة الاكتشاف (`ble_adv.py` + `winrt_bleak.py`) وتمرير العنوان إلى تبويب `BasicConfig` تعمل 100% على Windows 11.

### 3) العوائق المرصودة عند محاولة فتح `BLE L2CAP CoC` على Windows 11 بالبطاقة المدمجة
1. **عائق WinRT:** نظام Windows 11 لا يتيح أي API في User-Mode لفتح قناة BLE L2CAP CoC (`PSM 130`).
2. **محاولة `Bumble` مباشرةً (`usb:0`):** أعادت `LIBUSB_ERROR_NOT_SUPPORTED [-12]` لأن بطاقة `Intel AX211` ممسوكة بتعريف Windows الأصلي `BthUSB.sys`.
3. **محاولة `UsbDk 1.0.22` (توقّف إجباري بسبب BSOD):**
   - تم أولاً حل خطأ عدم توافق `libusb_init_context` عبر استدعاء `libusb_set_option(ctx, LIBUSB_OPTION_USE_USBDK)` مما أتاح تعداد الجهاز `8087:0033`.
   - لكن عند النقر على `Auth Probe` ومحاولة `UsbDk 1.0.22` فصل بطاقة `Intel AX211` النشطة عن `BthUSB.sys`، حدثت **شاشتان زرقاوان (Kernel BSOD)** مسجّلتان في Windows System Event Log (`Event ID 1001`):
     - **BugCheck:** `0x0000010d` (`WDF_VIOLATION`, Param1: `0x0d`).
   - **الإجراء الوقائي المنفّذ في الكود:** تم تعطيل التفعيل التلقائي لـ `UsbDk` بالكامل (`use_usbdk=False` افتراضياً في `bumble_l2cap.py` و`gui.py`)، وأُضيفت تحذيرات صريحة + اختبار آلي `tests/test_usbdk.py` يضمن عدم عودته مفعّلاً افتراضياً أبداً.

---

## 3. سجل الأخطاء التقنية التي تم حلّها أثناء البناء

| المشكلة | السبب الجذري | الحل المطبّق |
|---|---|---|
| تعارض API مكتبة `srptools 2.0.0` | تغيير توقيع `SRPClientSession(..., private=...)` وتوليد triplet بـ `get_user_data_triplet(binary=True)` | تحديث `pair_setup.py` و`tests/test_pair_setup.py` ليتوافقا مع `srptools 2.0.0`. |
| تصادم `bool`/`int` كمفاتيح قاموس في اختبارات OPACK | Python تعتبر `True == 1` و`False == 0` داخل نفس القاموس | فصل حالات الاختبار في `tests/test_opack.py` والتأكد من التمييز التام في `opack.py`. |
| نص أبيض على خلفية بيضاء في `Combobox` الداكن وقص الشارات | حالة `readonly` في `ttk.Combobox` تعيد الخلفية الافتراضية على Windows + عرض النافذة 980px كان ضيقاً للشارات الأربع | إضافة `style.map("Dark.TCombobox", ...)` وتوسيع النافذة إلى `1080x760` وضبط حشوة الشارات (`ReqW: 933`). |
| `libusb_init_context is not available` مع `UsbDk` | `bumble` يحمّل `libusb-1.0.26.dll` (التي تدعم `libusb_set_option` وليس `1.0.27`) بينما `usb1` حاولت استدعاء `libusb_init_context` | تطبيق patch آمن عبر `libusb_set_option` عند تفعيل `use_usbdk=True` صراحةً فقط. |
| شاشة زرقاء `WDF_VIOLATION (0x0000010d)` على Windows 11 | عدم توافق `UsbDk 1.0.22` مع `BthUSB.sys` لبطاقة `Intel AX211` المدمجة | التخلي عن مسار `UsbDk` للبطاقة المدمجة، تعطيله افتراضياً، واعتماد مسار **دونجل USB خارجي + WinUSB** أو **Linux BlueZ**. |

---

## 4. خارطة الطريق للاستئناف من نقطة التوقّف (Next Steps)

لإكمال الجزء الحي المتبقي بأمان تام (دون أي مخاطر على نواة Windows):

1. **تجهيز ناقل L2CAP آمن:**
   - **الخيار الأسرع على Windows:** شراء/توصيل **دونجل USB Bluetooth خارجي** (شريحة CSR / Realtek) وتثبيت تعريف **WinUSB** له فقط عبر **Zadig** (دون لمس بطاقة `Intel AX211` المدمجة).
   - **أو الخيار الأصلي على Linux:** تشغيل المشروع على جهاز Linux أو آلة افتراضية **Ubuntu** مع تمرير الدونجل واستخدام `--transport bluez`.
2. **تشغيل `Auth Probe` (بدون PIN — غير مدمّر):**
   ```powershell
   .\.venv\Scripts\python.exe nearby_cli.py basicconfig --auth-probe <TARGET_MAC> --transport bumble --hci usb:0 --verbose
   ```
   - الهدف: التأكد من نجاح فتح قناة L2CAP CoC على `PSM 130`، وإرسال `M1`، واستلام `M2` مع ظهور رمز الـ 6 أرقام على شاشة الجهاز المستهدف.
3. **تشغيل `BasicConfig --read` (مع PIN — غير مدمّر):**
   ```powershell
   .\.venv\Scripts\python.exe nearby_cli.py basicconfig --read <TARGET_MAC> --transport bumble --hci usb:0 --verbose
   ```
   - الهدف:
     - إثبات نجاح `M1..M4` واشتقاق مفاتيح `CUPairingStream` وفك تشفير أول إطار `frameType=5`.
     - قراءة مفاتيح غلاف `OPACK` الخام المطبوعة في وضع `--verbose` وتثبيت القيم النهائية المؤكدة لـ `SKEnvelopeKeys` (`body`, `id`, `type`, `xid`) داخل `sk_connection.py`.
4. **اختبار التوافق عبر إصدارات iOS:**
   - مقارنة حقل `BasicConfig` المُعاد من `iOS 18.x` مقابل `iOS 26.x / 27.x` وتوثيق ما إذا كانت بوابة `reviewed_config` تحتاج تحديثاً لإصدارات أحدث.
