# -*- coding: utf-8 -*-
"""Premier edition of the AndroGoat static-analysis report."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import fitz

ROOT = Path(r"D:\SANS SEC 511\_report_build")
SRC_FIGS = ROOT / "figures"
OUT_FIGS = ROOT / "fig"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PDF_TMP = ROOT / "_pass1.pdf"
PDF_FINAL = Path(r"C:\Users\SKYTOP\Downloads\AndroGoat_Static_Analysis_Final_Report_Premier.pdf")

FIG_SRC = {
    1: "p08_2_940x62.png",
    2: "p08_1_1210x691.png",
    3: "p12_1_1210x374.png",
    4: "p14_1_940x128.png",
    5: "p14_2_1452x302.png",
    6: "p14_3_1253x611.png",
    7: "p15_1_1454x256.png",
    8: "p15_2_1465x146.png",
    9: "p16_1_1454x147.png",
    10: "p16_2_1454x179.png",
    11: "p17_1_1456x97.png",
    12: "p18_1_1456x232.png",
    13: "p18_2_1429x238.png",
    14: "p19_1_1456x425.png",
    15: "p20_1_1450x577.png",
    16: "p21_1_831x78.png",
    17: "p21_2_900x110.png",
    18: "p21_3_873x93.png",
    19: "p22_1_1455x483.png",
    20: "p23_2_1448x143.png",
    21: "p23_1_1120x397.png",
    22: "p25_1_940x94.png",
    23: "p26_1_900x183.png",
    24: "p26_2_840x396.png",
    25: "p27_1_640x110.png",
    26: "p28_2_1448x341.png",
    27: "p28_1_1512x192.png",
    28: "p29_1_900x43.png",
    29: "p29_2_1000x270.png",
    30: "p30_1_1449x565.png",
    31: "p31_1_1100x383.png",
    32: "p32_1_1024x387.png",
    33: "p33_1_1360x244.png",
    34: "p34_1_1181x671.png",
    35: "p35_1_1312x141.png",
    36: "p35_4_1239x117.png",
    37: "p35_2_1215x288.png",
    38: "p35_3_782x394.png",
    39: "p36_1_1459x283.png",
    40: "p37_1_1150x70.png",
    41: "p38_1_1461x258.png",
    42: "p36_1_1459x283.png",
    43: "p43_2_1456x97.png",
    44: "p43_1_1440x660.png",
    45: "p43_3_1406x397.png",
    46: "p44_1_1459x423.png",
    47: "p44_2_1449x427.png",
    48: "p44_3_1322x294.png",
    49: "p45_2_1444x467.png",
    50: "p45_1_1449x331.png",
}


def e(s: str) -> str:
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def prepare_figs() -> None:
    OUT_FIGS.mkdir(parents=True, exist_ok=True)
    for n, name in FIG_SRC.items():
        shutil.copyfile(SRC_FIGS / name, OUT_FIGS / f"fig{n:02d}.png")


def fig(n: int, evid: str, cap: str, notice: str = "") -> str:
    note = f'<p class="notice"><b>What to notice.</b> {e(notice)}</p>' if notice else ""
    return f"""
<figure class="exhibit" id="fig-{n}">
  <img src="fig/fig{n:02d}.png" alt="{e(cap)}">
  <figcaption>
    <b>FIG {n:02d}</b>
    <span>{e(evid)}</span>
    <em>{e(cap)}</em>
    <i>{n:02d} / 50</i>
  </figcaption>
</figure>
{note}
"""


def code(lines: list[tuple[str, str]]) -> str:
    body = "\n".join(
        f'<span class="{kind}">{e(text)}</span>' for kind, text in lines
    )
    return f'<pre class="code">{body}</pre>'


def finding(f: dict) -> str:
    sev = f["sev"]
    cwe = f.get("cwe") or "—"
    manual = '<span class="tag manual">Found in source</span>' if f.get("manual") else ""
    figs = "\n".join(fig(n, ev, cap, note) for n, ev, cap, note in f.get("figs", []))
    return f"""
<article class="finding" id="{f['id']}">
  <header class="fh {sev.lower()}">
    <div class="sev">{sev}</div>
    <div class="fh-main">
      <div class="fh-id"><a href="#{f['id']}">{f['id']}</a> {manual}</div>
      <h3>{e(f['title'])}</h3>
    </div>
    <div class="fh-meta">
      <span>{e(cwe)}</span>
      <span>{e(f['masvs'])}</span>
      <span>{e(f['mtop'])}</span>
    </div>
  </header>
  <dl class="meta">
    <div><dt>Location</dt><dd>{e(f['loc'])}</dd></div>
    <div><dt>MobSF</dt><dd>{e(f['mobsf'])}</dd></div>
    <div><dt>Confirmed in</dt><dd>{e(f['where'])}</dd></div>
  </dl>
  <p class="kicker">Vulnerable code · faulty lines marked</p>
  {code(f['code'])}
  <div class="split">
    <div>
      <p class="kicker">Impact</p>
      <p>{e(f['impact'])}</p>
    </div>
    <div class="ar" dir="rtl" lang="ar">
      <p class="kicker">الشرح</p>
      <p>{f['ar']}</p>
    </div>
  </div>
  <div class="fix">
    <p class="kicker">Recommended fix</p>
    {code(f['fix'])}
    <p class="done"><b>Done when.</b> {e(f['done'])}</p>
  </div>
  {figs}
</article>
"""


FINDINGS = [
    {
        "id": "F-01", "sev": "HIGH",
        "title": "Signed with a debug certificate",
        "loc": "APK signing certificate",
        "cwe": "Release signing",
        "masvs": "MASVS-CODE",
        "mtop": "M8 Misconfiguration",
        "mobsf": "HIGH",
        "where": "Certificate",
        "code": [("bad", "X.509 Subject: CN=Android Debug, O=Android, C=US")],
        "impact": "Not a trustworthy publisher identity. Unsuitable for a production build.",
        "ar": "التطبيق متوقّع بشهادة الـ debug بتاعة Android، مش شهادة المطوّر الخاصة. نسخة الإنتاج ما ينفعش تتنشر بالشهادة دي.",
        "fix": [("ok", "Sign the release build with a private release key.")],
        "done": "The signer is a release identity, and the debug subject is gone.",
        "figs": [(3, "F-01-E1", "MobSF certificate analysis, from the MobSF PDF", "")],
    },
    {
        "id": "F-02", "sev": "HIGH",
        "title": "Debuggable application",
        "loc": "AndroidManifest.xml, line 11",
        "cwe": "CWE-489",
        "masvs": "MASVS-RESILIENCE",
        "mtop": "M8 Misconfiguration",
        "mobsf": "HIGH",
        "where": "Manifest",
        "code": [
            ("ok", '<application android:allowBackup="true"'),
            ("bad", '    android:debuggable="true"'),
            ("ok", '    android:networkSecurityConfig="@xml/network_security_config" ...>'),
        ],
        "impact": "A debugger can attach and inspect the process.",
        "ar": "العلامة debuggable=true معناها إن أي حد معاه وصول للجهاز عن طريق adb يقدر يوصل debugger بالتطبيق ويتابع الذاكرة والمتغيرات. دي إعدادات تطوير، ما ينفعش تطلع في نسخة release.",
        "fix": [("ok", 'android:debuggable="false"')],
        "done": "A release build has debuggable omitted or set to false.",
        "figs": [(8, "F-02-E1", "debuggable=true in the decoded manifest", "")],
    },
    {
        "id": "F-03", "sev": "MEDIUM",
        "title": "Application data backup allowed",
        "loc": "AndroidManifest.xml, line 11",
        "cwe": "CWE-921",
        "masvs": "MASVS-STORAGE",
        "mtop": "M9 Insecure storage",
        "mobsf": "WARNING",
        "where": "Manifest",
        "code": [
            ("ok", "<application"),
            ("bad", '    android:allowBackup="true"'),
            ("ok", "    ...>"),
        ],
        "impact": "Stored credentials may be included in a backup. Extraction was not tested.",
        "ar": "allowBackup=true بيسمح بأخذ نسخة احتياطية من بيانات التطبيق، ومفيش أي rules بتستثني الملفات الحساسة. والتطبيق، زي ما هنشوف تحت، بيخزّن باسوردات.",
        "fix": [("ok", 'android:allowBackup="false"'), ("ok", "or ship backup rules that exclude credential files")],
        "done": "Backup is off, or rules exclude databases, shared prefs and temp files that hold secrets.",
        "figs": [
            (9, "F-03-E1", "allowBackup=true", ""),
            (10, "F-03-E2", "No backup rule files found", ""),
        ],
    },
    {
        "id": "F-04", "sev": "HIGH",
        "title": "Installable on outdated Android versions",
        "loc": "APK SDK settings, minSdk 19",
        "cwe": "SDK policy",
        "masvs": "MASVS-PLATFORM",
        "mtop": "M8 Misconfiguration",
        "mobsf": "HIGH",
        "where": "SDK",
        "code": [
            ("bad", "sdkVersion: '19'"),
            ("ok", "targetSdkVersion: '33'"),
        ],
        "impact": "Devices that no longer receive platform patches can still run the app.",
        "ar": "أقل إصدار مدعوم هو Android 4.4، وده إصدار ما بقاش بياخد تحديثات أمنية. التطبيق ممكن يشتغل على جهاز فيه ثغرات نظام معروفة.",
        "fix": [("ok", "minSdkVersion 29")],
        "done": "minSdk is a still-supported API level. This review recommends 29.",
        "figs": [(11, "F-04-E1", "aapt output", "")],
    },
    {
        "id": "F-05", "sev": "HIGH",
        "title": "Content provider exported without a permission",
        "loc": "AndroidManifest.xml line 55; ContentProviderActivity.java lines 108–207",
        "cwe": "CWE-926",
        "masvs": "MASVS-PLATFORM",
        "mtop": "M3 Insecure authz",
        "mobsf": "WARNING",
        "where": "Manifest + code",
        "code": [
            ("bad", 'android:exported="true"   // provider "...userpinsprovider", no permission'),
            ("ok", "public Cursor query(Uri uri, String[] projection, String selection, ...)"),
            ("bad", "cursor = queryBuilder.query(db, projection, selection, selectionArgs, ...);"),
            ("ok", "// insert(), update(), delete(): no permission check either"),
        ],
        "impact": "Other apps can read and modify the user-PIN table. The database is seeded with hardcoded PINs, masked in this report.",
        "ar": "الـ provider مفتوح لأي تطبيق على الجهاز من غير أي permission. يعني تطبيق تاني يقدر يعمل query على جدول user_pins ويضيف ويعدّل ويمسح. اتدور على checkCallingPermission وأخواتها، ومفيش فحص.",
        "fix": [
            ("ok", 'android:exported="false"'),
            ("ok", "// or a signature-level permission, and a check inside query/insert/update/delete"),
        ],
        "done": "The provider is not exported, or every path checks a signature permission.",
        "figs": [
            (12, "F-05-E1", "Exported components in the manifest, including the provider", ""),
            (13, "F-05-E2", "CRUD methods with no permission check", ""),
        ],
    },
    {
        "id": "F-06", "sev": "MEDIUM",
        "title": "Exported deep-link activity starts a service without access control",
        "loc": "AndroidManifest.xml line 30; AccessControl1ViewActivity.java",
        "cwe": "CWE-926",
        "masvs": "MASVS-AUTH",
        "mtop": "M3 Insecure authz",
        "mobsf": "WARNING",
        "where": "Manifest + code",
        "code": [
            ("bad", 'android:exported="true"  // AccessControl1ViewActivity'),
            ("ok", '<data android:scheme="androgoat" android:host="vulnapp"/>'),
            ("ok", "// onClick:"),
            ("bad", "Intent serviceIntent = new Intent(this$0, DownloadInvoiceService.class);"),
            ("bad", "this$0.startService(serviceIntent);"),
        ],
        "impact": "External apps or links can reach the invoice screen. A user tap then starts the download with no authentication.",
        "ar": "الشاشة دي ممكن تتفتح من برّه بالرابط androgoat://vulnapp، ومفيش أي تحقق من هوية المستخدم قبل ما زرار التحميل يشغّل الخدمة. يعني بنتخطى أي login.",
        "fix": [
            ("ok", "Require authentication before the invoice action."),
            ("ok", 'Set exported="false" if the deep link is not needed.'),
        ],
        "done": "The deep link is not exported, or the screen refuses to act before authentication.",
        "figs": [
            (14, "F-06-E1", "Exported activity and deep-link data", ""),
            (15, "F-06-E2", "Activity source: the click starts DownloadInvoiceService", ""),
        ],
    },
    {
        "id": "F-07", "sev": "HIGH",
        "title": "Exported broadcast receiver discloses hardcoded credentials",
        "loc": "AndroidManifest.xml line 37; ShowDataReceiver.java onReceive()",
        "cwe": "CWE-926",
        "masvs": "MASVS-PLATFORM",
        "mtop": "M1 Credential usage",
        "mobsf": "WARNING",
        "where": "Manifest + code",
        "code": [
            ("bad", 'android:exported="true"   // ShowDataReceiver, no permission'),
            ("ok", "public void onReceive(Context context, Intent intent) {"),
            ("bad", '    Toast.makeText(context, "Username is ... Password is **** Key is ****", 1).show();'),
            ("ok", "}"),
        ],
        "impact": "Any app can trigger the receiver and make the hardcoded credentials appear on screen. A Toast does not return the text to the caller.",
        "ar": "الـ receiver مفتوح لأي تطبيق ومفيش permission. أول ما يستقبل broadcast بيعرض username وpassword وkey مكتوبين في الكود، من غير ما يتحقق مين اللي بعت.",
        "fix": [
            ("ok", 'android:exported="false"'),
            ("ok", "// and remove the hardcoded values"),
        ],
        "done": "The receiver is not exported, and the literals are gone from the class.",
        "figs": [
            (16, "F-07-E1", "ShowDataReceiver declaration", ""),
            (17, "F-07-E2", "onReceive() source, values masked", ""),
        ],
    },
    {
        "id": "F-08", "sev": "MEDIUM",
        "title": "Exported service without a permission",
        "loc": "AndroidManifest.xml line 47",
        "cwe": "CWE-926",
        "masvs": "MASVS-PLATFORM",
        "mtop": "M8 Misconfiguration",
        "mobsf": "WARNING",
        "where": "Manifest",
        "code": [
            ("ok", '<service android:enabled="true"'),
            ("bad", '    android:exported="true"'),
            ("ok", '    android:name="owasp.sat.agoat.DownloadInvoiceService"/>'),
        ],
        "impact": "Other apps can start the download operation.",
        "ar": "الخدمة اللي بتنزّل الفاتورة مفتوحة لأي تطبيق، فيقدر يشغّلها من غير علم المستخدم.",
        "fix": [("ok", 'android:exported="false"')],
        "done": "The service is not exported, or it requires a signature permission.",
        "figs": [
            (18, "F-08-E1", "Service declaration", ""),
            (19, "F-08-E2", "All exported attributes in the manifest", ""),
        ],
    },
    {
        "id": "F-09", "sev": "HIGH",
        "title": "Network configuration allows cleartext and user certificates",
        "loc": "res/xml/network_security_config.xml",
        "cwe": "CWE-319",
        "masvs": "MASVS-NETWORK",
        "mtop": "M5 Insecure communication",
        "mobsf": "HIGH",
        "where": "Config",
        "code": [
            ("bad", '<base-config cleartextTrafficPermitted="true">'),
            ("ok", "  <trust-anchors>"),
            ("ok", '    <certificates src="system" />'),
            ("bad", '    <certificates src="user" />'),
            ("ok", "  </trust-anchors>"),
            ("ok", "</base-config>"),
        ],
        "impact": "Traffic can be read or altered on the network, or by a user-installed certificate. cve.org is the pinning exception.",
        "ar": "الملف ده بيسمح بـ HTTP لكل الدومينات، وكمان بيثق في الشهادات اللي المستخدم ثبّتها، فيسهل اعتراض الترافيك. الاستثناء إن cve.org عليه certificate pinning.",
        "fix": [
            ("ok", '<base-config cleartextTrafficPermitted="false">'),
            ("ok", '  <trust-anchors><certificates src="system"/></trust-anchors>'),
            ("ok", "</base-config>"),
        ],
        "done": "Cleartext is off for the base config, and user trust anchors are removed.",
        "figs": [
            (20, "F-09-E1", "Manifest points at the configuration file", ""),
            (21, "F-09-E2", "The configuration file", ""),
        ],
    },
    {
        "id": "F-10", "sev": "HIGH",
        "title": "SQL injection",
        "loc": "SQLinjectionActivity.java lines 44, 48",
        "cwe": "CWE-89",
        "masvs": "MASVS-CODE",
        "mtop": "M4 Input validation",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", 'String qry = "SELECT * FROM users WHERE username=\'" + $username.getText() + "\'";'),
            ("ok", "..."),
            ("bad", "Cursor qryResult = sQLiteDatabase.rawQuery(qry, null);"),
            ("ok", "..."),
            ("bad", 'strb.append("Username: (" + qryResult.getString(1) + ") password: (" + qryResult.getString(2) + ")");'),
        ],
        "impact": "Disclosure of user records, including passwords, because the query is built by concatenation and the result is shown.",
        "ar": "اللي المستخدم بيكتبه بيتلزق جوه جملة SQL. لو الشرط اتلعب فيه، الاستعلام يرجّع صفوف زيادة. والكود بيعرض الباسوردات في النتيجة.",
        "fix": [
            ("ok", 'db.rawQuery("SELECT * FROM users WHERE username=?",'),
            ("ok", "            new String[]{ username });"),
        ],
        "done": "Every query uses bound parameters, and passwords are not rendered.",
        "figs": [
            (23, "F-10-E1", "Query concatenation and rawQuery()", ""),
            (24, "F-10-E2", "The result path prints passwords", ""),
        ],
    },
    {
        "id": "F-11", "sev": "HIGH",
        "title": "Unsafe WebView settings with a user-supplied URL",
        "loc": "InputValidationsWebViewURLActivity.java lines 37–43",
        "cwe": "CWE-200",
        "masvs": "MASVS-PLATFORM",
        "mtop": "M4 Input validation",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", "webViewSettings.setJavaScriptEnabled(true);"),
            ("bad", "webViewSettings.setAllowFileAccess(true);"),
            ("bad", "webViewSettings.setAllowContentAccess(true);"),
            ("bad", "webViewSettings.setAllowFileAccessFromFileURLs(true);"),
            ("bad", "webViewSettings.setAllowUniversalAccessFromFileURLs(true);"),
            ("ok", "String url = $urlEditText.getText().toString();"),
            ("bad", "$webView.loadUrl(url);"),
        ],
        "impact": "Local file disclosure and cross-origin access from content the user is talked into loading.",
        "ar": "الـ WebView بيفتح أي رابط المستخدم يكتبه من غير validation، ومعاه JavaScript وصلاحية قراءة الملفات. يعني ممكن يتكتب file:// ويتقرا محتوى التطبيق.",
        "fix": [
            ("ok", "settings.setAllowFileAccess(false);"),
            ("ok", "settings.setAllowFileAccessFromFileURLs(false);"),
            ("ok", "settings.setAllowUniversalAccessFromFileURLs(false);"),
            ("ok", 'if (url.startsWith("https://trusted.example/")) webView.loadUrl(url);'),
        ],
        "done": "File and universal access are off, and loadUrl accepts only an allow-listed scheme and host.",
        "figs": [
            (25, "F-11-E1", "Settings and loadUrl()", ""),
            (26, "F-11-E2", "Search output for the same lines", ""),
        ],
    },
    {
        "id": "F-12", "sev": "HIGH", "manual": True,
        "title": "Cross-site scripting through a scanned QR code",
        "loc": "QRCodeXSSActivity.java lines 36, 74–76",
        "cwe": "CWE-79",
        "masvs": "MASVS-PLATFORM",
        "mtop": "M4 Input validation",
        "mobsf": "Not flagged",
        "where": "Code",
        "code": [
            ("bad", "webView.getSettings().setJavaScriptEnabled(true);"),
            ("ok", "..."),
            ("ok", "String scannedText = it.getText();"),
            ("bad", 'String htmlData = "... <p>Product ID: <b>" + scannedText + "</b></p> ...";'),
            ("bad", '$webView.loadData(htmlData, "text/html", "UTF-8");'),
        ],
        "impact": "A crafted QR code can run script or inject content in the WebView. Confirmed from source. Not executed.",
        "ar": "النص اللي جوه الـ QR بيتحط في الـ HTML زي ما هو، من غير encoding، والـ WebView مفعّل فيه JavaScript. لو النص فيه وسم، هيتعرض كـ HTML لما المستخدم يعمل scan.",
        "fix": [
            ("ok", "settings.setJavaScriptEnabled(false);"),
            ("ok", "String safe = TextUtils.htmlEncode(scannedText);"),
        ],
        "done": "Scanned text is encoded before it is placed in HTML, and JavaScript is off unless a trusted page needs it.",
        "figs": [
            (27, "F-12-E1", "JavaScript enabled, HTML built from the scan, then loadData()", ""),
            (28, "F-12-E2", "Camera permission, scanned text and loadData()", ""),
        ],
    },
    {
        "id": "F-13", "sev": "HIGH",
        "title": "Cleartext HTTP request",
        "loc": "TrafficActivity.java lines 106–108, 132–134",
        "cwe": "CWE-319",
        "masvs": "MASVS-NETWORK",
        "mtop": "M5 Insecure communication",
        "mobsf": "Indirect",
        "where": "Code",
        "code": [
            ("bad", 'private String httpurl = "http://demo.testfire.net";'),
            ("ok", "..."),
            ("bad", "this$0.run(this$0.httpurl);"),
            ("ok", "..."),
            ("ok", "Request request = new Request.Builder().url(url).build();"),
            ("bad", "this.client.newCall(request).enqueue(...);"),
        ],
        "impact": "No confidentiality or integrity for this request.",
        "ar": "ده مش مجرد رابط مكتوب. الرابط HTTP بيتبعت فعلًا لدالة run وبيتعمل بيه request، فالبيانات ماشية من غير تشفير.",
        "fix": [("ok", 'private String httpurl = "https://...";')],
        "done": "The call uses HTTPS, and cleartext is denied by the network security config (F-09).",
        "figs": [
            (29, "F-13-E1", "URL declaration and request execution", ""),
            (30, "F-13-E2", "Full TrafficActivity extract, including the calls to run()", ""),
        ],
    },
    {
        "id": "F-14", "sev": "HIGH",
        "title": "Credentials stored in plaintext SQLite",
        "loc": "InsecureStorageSQLiteActivity.java lines 27–56",
        "cwe": "CWE-312",
        "masvs": "MASVS-STORAGE",
        "mtop": "M9 Insecure storage",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", 'execSQL("CREATE TABLE ... (..., username VARCHAR, password VARCHAR)");'),
            ("ok", "..."),
            ("bad", '"INSERT INTO users (username, password) VALUES(\'" + user + "\',\'" + pass + "\')"'),
            ("bad", "sQLiteDatabase.execSQL(qry);"),
        ],
        "impact": "Passwords are recoverable from the database file. The write path is also concatenated SQL.",
        "ar": "الباسورد بيتخزّن زي ما هو من غير hashing ولا تشفير. وجملة الـ INSERT متلزقة، فهي نفسها معرضة لحقن SQL.",
        "fix": [
            ("ok", 'db.execSQL("INSERT INTO users(username, password) VALUES(?,?)",'),
            ("ok", "           new Object[]{ user, passwordHash });"),
        ],
        "done": "The column holds a salted slow hash or a token, and the insert uses placeholders.",
        "figs": [(31, "F-14-E1", "Table creation and INSERT", "")],
    },
    {
        "id": "F-15", "sev": "HIGH",
        "title": "Credentials stored in plaintext SharedPreferences",
        "loc": "InsecureStorageSharedPrefs.java lines 40–44",
        "cwe": "CWE-312",
        "masvs": "MASVS-STORAGE",
        "mtop": "M9 Insecure storage",
        "mobsf": "Partial",
        "where": "Code",
        "code": [
            ("ok", 'SharedPreferences sharedPreference = this$0.getSharedPreferences("users", 0);'),
            ("ok", "..."),
            ("bad", "editor.putString(ContentProviderActivity.USERNAME, $username.getText().toString());"),
            ("bad", 'editor.putString("password", $password.getText().toString());'),
            ("ok", "editor.commit();"),
        ],
        "impact": "Exposed through backup, debugging, or a rooted device. MODE_PRIVATE only blocks other apps.",
        "ar": "الباسورد بيتكتب نص صريح في ملف XML. الـ MODE_PRIVATE بيمنع التطبيقات التانية، لكنه ما بيشفرش.",
        "fix": [
            ("ok", "Do not store the password."),
            ("ok", "Store a token with EncryptedSharedPreferences (Android Keystore)."),
        ],
        "done": "No password string is written to SharedPreferences.",
        "figs": [(32, "F-15-E1", "SharedPreferences write", "")],
    },
    {
        "id": "F-16", "sev": "HIGH",
        "title": "Credentials written to a temporary file",
        "loc": "InsecureStorageTempActivity.java lines 43–48",
        "cwe": "CWE-312",
        "masvs": "MASVS-STORAGE",
        "mtop": "M9 Insecure storage",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", 'File userinfo = File.createTempFile("users", "tmp", new File(...dataDir));'),
            ("bad", "userinfo.setReadable(true);"),
            ("bad", "userinfo.setWritable(true);"),
            ("ok", "FileWriter fw = new FileWriter(userinfo);"),
            ("bad", 'fw.write("username is " + $username.getText() + "\\n");'),
            ("bad", 'fw.write("password is " + $password.getText() + "\\n");'),
        ],
        "impact": "Credentials remain on disk. The file is not deleted.",
        "ar": "اسم المستخدم والباسورد بيتكتبوا في ملف مؤقت بنص صريح، والملف ما بيتمسحش.",
        "fix": [("ok", "Do not write credentials to files.")],
        "done": "The temp-file path is removed.",
        "figs": [(33, "F-16-E1", "Temporary file code", "")],
    },
    {
        "id": "F-17", "sev": "HIGH",
        "title": "Credentials written to external storage",
        "loc": "InsecureStorageSDCardActivity.java lines 48–54",
        "cwe": "CWE-312",
        "masvs": "MASVS-STORAGE",
        "mtop": "M9 Insecure storage",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", 'String data = "... Username - " + user + " Password -" + pass;'),
            ("bad", 'File userinfo = File.createTempFile("users", "_tmp", getExternalFilesDir(null));'),
            ("ok", "userinfo.setReadable(true);"),
            ("ok", "FileWriter fw = new FileWriter(userinfo);"),
            ("bad", "fw.write(data);"),
        ],
        "impact": "Plaintext credentials on external storage. Readable on older devices, or with physical access. getExternalFilesDir is app-specific on modern Android, so this is not “any app can read it” on current versions.",
        "ar": "البيانات بتتكتب على التخزين الخارجي من غير تشفير. خد بالك: getExternalFilesDir خاص بالتطبيق، فمش بنقول إن أي تطبيق يقدر يقرأه على الإصدارات الحديثة.",
        "fix": [("ok", "Keep secrets out of external storage.")],
        "done": "No credential is written under external files.",
        "figs": [(34, "F-17-E1", "External-storage write. The capture also shows clipboard code.", "")],
    },
    {
        "id": "F-18", "sev": "HIGH",
        "title": "Sensitive data written to logs",
        "loc": "InsecureLoggingActivity.java 41–43; CloudServicesActivity.java 62; SQLinjectionActivity.java 61, 76; InsecureStorageSQLiteActivity.java 74",
        "cwe": "CWE-532",
        "masvs": "MASVS-STORAGE",
        "mtop": "M1 Credential usage",
        "mobsf": "INFO",
        "where": "Code",
        "code": [
            ("bad", 'String logMessage = "Username: " + user + " and Password: " + pass;'),
            ("bad", 'Log.i("Info:", logMessage);'),
            ("bad", "System.out.println(logMessage);"),
            ("bad", 'Log.d("[Info]", "... Access key " + aws_access_key_id + " and secret key " + aws_secret_access_key);'),
        ],
        "impact": "Credential disclosure through device logs.",
        "ar": "الباسورد ومفاتيح AWS بتتطبع في الـ logcat. أي حد يقرا الـ logs هيشوفهم.",
        "fix": [
            ("ok", "// never log secrets"),
            ("ok", 'Log.i(TAG, "Login verified");'),
        ],
        "done": "A search for Log., println and the secret fields returns no value interpolated into a message.",
        "figs": [
            (35, "F-18-E1", "Username and password logged", ""),
            (36, "F-18-E2", "AWS key fields logged", ""),
            (37, "F-18-E3", "Logging calls across the project", ""),
            (38, "F-18-E4", "Logging calls grouped by file", ""),
        ],
    },
    {
        "id": "F-19", "sev": "MEDIUM",
        "title": "OTP copied to the clipboard",
        "loc": "ClipboardActivity.java lines 47–53",
        "cwe": "CWE-200",
        "masvs": "MASVS-STORAGE",
        "mtop": "M6 Privacy controls",
        "mobsf": "INFO",
        "where": "Code",
        "code": [
            ("bad", 'ClipData clip = ClipData.newPlainText("CC Card", String.valueOf(otp));'),
            ("bad", "clipboard.setPrimaryClip(clip);"),
        ],
        "impact": "Possible OTP exposure. On older Android versions other apps can read the clipboard.",
        "ar": "الـ OTP بيتنسخ في الحافظة، ودي مساحة مشتركة ممكن تطبيقات تانية تقراها على الإصدارات القديمة.",
        "fix": [("ok", "Do not copy OTPs automatically.")],
        "done": "The OTP is shown to the user and is not placed on the clipboard by the app.",
        "figs": [(39, "F-19-E1", "MD5, root detection and clipboard extracts", "")],
    },
    {
        "id": "F-20", "sev": "HIGH",
        "title": "Hardcoded AWS credentials",
        "loc": "CloudServicesActivity.java lines 19–20, 52, 62",
        "cwe": "CWE-798",
        "masvs": "MASVS-STORAGE",
        "mtop": "M1 Credential usage",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", 'private final String aws_access_key_id = "AKIA**** (masked)";'),
            ("bad", 'private final String aws_secret_access_key = "**** (masked)";'),
            ("ok", "..."),
            ("bad", 'builder.setMessage("... Access key " + aws_access_key_id + " and secret key " + aws_secret_access_key);'),
            ("bad", 'Log.d("[Info]", "... Access key " + ... + " and secret key " + ...);'),
        ],
        "impact": "Anyone who decompiles the APK can read the literals. They are also shown on screen and written to logcat. Validity was not tested, so this report does not claim the keys work.",
        "ar": "مفاتيح AWS مكتوبة نصًا في الكود، وبتتعرض على الشاشة وبتتطبع في الـ log. أي حد يعمل decompile يطلّعها. ما جربناش المفاتيح، فمش بنقول إنها شغالة.",
        "fix": [
            ("ok", "// no cloud secrets in the app"),
            ("ok", "// a backend issues short-lived credentials"),
        ],
        "done": "The literals are gone, and any real key that ever shipped in a build is rotated.",
        "figs": [(40, "F-20-E1", "Key declaration, display and logging. Values masked.", "")],
    },
    {
        "id": "F-21", "sev": "MEDIUM",
        "title": "Hardcoded API key",
        "loc": "AIChatActivity.java lines 18, 39, 49",
        "cwe": "CWE-798",
        "masvs": "MASVS-STORAGE",
        "mtop": "M1 Credential usage",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", 'private final String openAIApiKey = "sk-**** (masked)";'),
            ("ok", "..."),
            ("bad", 'builder.setMessage("Connected to OpenAI using key " + openAIApiKey);'),
            ("bad", 'Toast.makeText(this$0, "... using key " + openAIApiKey, 1).show();'),
        ],
        "impact": "A real key in this position can be extracted. The value looks like a placeholder. Validity was not tested.",
        "ar": "المفتاح مكتوب في الكود، فأي decompile يطلّعه، وكمان بيظهر على الشاشة. شكله placeholder، فمش بنقول إنه مفتاح شغّال.",
        "fix": [("ok", "Keep the key on a backend.")],
        "done": "The client holds no provider key.",
        "figs": [(41, "F-21-E1", "Key declaration and display. Value masked.", "")],
    },
    {
        "id": "F-22", "sev": "MEDIUM",
        "title": "Weak hash algorithm (MD5)",
        "loc": "AccessControlIssue1Activity.java lines 98–101, as located by MobSF",
        "cwe": "CWE-327",
        "masvs": "MASVS-CRYPTO",
        "mtop": "M10 Insufficient crypto",
        "mobsf": "WARNING",
        "where": "Code",
        "code": [
            ("bad", 'MessageDigest messageDigest = MessageDigest.getInstance("MD5");'),
            ("ok", "byte[] bArrDigest = messageDigest.digest(bytes);"),
        ],
        "impact": "MD5 is not a password hash. If this digest is what the check compares, the value is weakly protected.",
        "ar": "MD5 خوارزمية ضعيفة ومعروف فيها collisions. لو بتتستخدم للتحقق من PIN، الحماية ضعيفة.",
        "fix": [("ok", "Use a salted password hash: PBKDF2, bcrypt or Argon2.")],
        "done": "MessageDigest.getInstance(\"MD5\") is gone from authentication code.",
        "figs": [(42, "F-22-E1", "MD5 extract, first block of the capture shared with F-19", "")],
    },
]

REGISTER = [
    ("F-01", "Signed with a debug certificate", "HIGH", "Signing certificate", "01"),
    ("F-02", "Debuggable application", "HIGH", "Manifest, line 11", "02"),
    ("F-03", "Application data backup allowed", "MEDIUM", "Manifest, line 11", "02"),
    ("F-04", "Installable on outdated Android", "HIGH", "minSdk 19", "02"),
    ("F-05", "Content provider exported, no permission", "HIGH", "Manifest 55; provider CRUD", "02"),
    ("F-06", "Exported deep link, no access control", "MEDIUM", "Manifest 30; view activity", "02"),
    ("F-07", "Exported receiver shows hardcoded credentials", "HIGH", "Manifest 37; ShowDataReceiver", "02"),
    ("F-08", "Exported service, no permission", "MEDIUM", "Manifest 47", "02"),
    ("F-09", "Cleartext and user certificates trusted", "HIGH", "network_security_config.xml", "02"),
    ("F-10", "SQL injection", "HIGH", "SQLinjectionActivity.java 44, 48", "03"),
    ("F-11", "Unsafe WebView, user-supplied URL", "HIGH", "InputValidationsWebViewURLActivity 37–43", "03"),
    ("F-12", "XSS through a scanned QR code", "HIGH", "QRCodeXSSActivity.java 36, 74–76", "03"),
    ("F-13", "Cleartext HTTP request", "HIGH", "TrafficActivity.java", "03"),
    ("F-14", "Plaintext credentials in SQLite", "HIGH", "InsecureStorageSQLiteActivity 27–56", "03"),
    ("F-15", "Plaintext credentials in SharedPreferences", "HIGH", "InsecureStorageSharedPrefs 40–44", "03"),
    ("F-16", "Credentials written to a temp file", "HIGH", "InsecureStorageTempActivity 43–48", "03"),
    ("F-17", "Credentials written to external storage", "HIGH", "InsecureStorageSDCardActivity 48–54", "03"),
    ("F-18", "Sensitive data written to logs", "HIGH", "Four classes, see finding", "03"),
    ("F-19", "OTP copied to the clipboard", "MEDIUM", "ClipboardActivity.java 47–53", "03"),
    ("F-20", "Hardcoded AWS credentials", "HIGH", "CloudServicesActivity.java", "03"),
    ("F-21", "Hardcoded API key", "MEDIUM", "AIChatActivity.java", "03"),
    ("F-22", "Weak hash algorithm (MD5)", "MEDIUM", "AccessControlIssue1Activity 98–101", "03"),
]


def register_rows() -> str:
    rows = []
    for fid, title, sev, loc, part in REGISTER:
        rows.append(
            f'<tr><td><a href="#{fid}">{fid}</a></td><td>{e(title)}</td>'
            f'<td><span class="pill {sev.lower()}">{sev}</span></td>'
            f'<td>{e(loc)}</td><td class="num">{part}</td></tr>'
        )
    return "\n".join(rows)


CSS = r"""
@font-face { font-family: Syne; src: url("fonts/Syne-700.ttf") format("truetype"); font-weight: 500 800; font-style: normal; }
@font-face { font-family: Outfit; src: url("fonts/Outfit.ttf") format("truetype"); font-weight: 300 700; font-style: normal; }
@font-face { font-family: Plex; src: url("fonts/IBMPlexMono-Regular.ttf") format("truetype"); font-weight: 400; }
@font-face { font-family: Plex; src: url("fonts/IBMPlexMono-Medium.ttf") format("truetype"); font-weight: 500; }
@font-face { font-family: Naskh; src: url("fonts/NotoNaskhArabic-Regular.ttf") format("truetype"); font-weight: 400 700; }
:root {
  --ink: #1a1814;
  --muted: #6f675c;
  --line: #e3d9cc;
  --paper: #f4f0e6;
  --card: #fbf8f2;
  --gold: #9a7040;
  --gold2: #e6c48a;
  --high: #9d2c2c;
  --med: #8a5a12;
  --ok: #1d6b56;
  --code: #14160f;
}
* { box-sizing: border-box; }
html { background: var(--paper); }
@page {
  size: A4;
  margin: 16mm 13mm 14mm 13mm;
  background: #f4f0e6;
  @top-left {
    content: "ANDROGOAT-SA   ·   STATIC ANALYSIS";
    font-family: Plex, monospace; font-size: 7.5pt; letter-spacing: 0.14em; color: #8a8074;
  }
  @top-right {
    content: "FINAL REPORT";
    font-family: Plex, monospace; font-size: 7.5pt; letter-spacing: 0.16em; color: #8a8074;
  }
  @bottom-left {
    content: "TRAINING APP   ·   SECRETS MASKED   ·   STATIC ONLY";
    font-family: Plex, monospace; font-size: 7pt; letter-spacing: 0.08em; color: #8a8074;
  }
  @bottom-right {
    content: counter(page);
    font-family: Syne, sans-serif; font-size: 10pt; color: #1a1814;
  }
}
@page cover { margin: 0; background: #0c0d10;
  @top-left { content: none; } @top-right { content: none; }
  @bottom-left { content: none; } @bottom-right { content: none; } }
@page :first { margin: 0; background: #0c0d10;
  @top-left { content: none; } @top-right { content: none; }
  @bottom-left { content: none; } @bottom-right { content: none; } }
@page bleed {
  margin: 0; background: #0c0d10;
  @top-left { content: none; } @top-right { content: none; }
  @bottom-left { content: none; } @bottom-right { content: none; }
}
@page back {
  margin: 0; background: #0c0d10;
  @top-left { content: none; } @top-right { content: none; }
  @bottom-left { content: none; } @bottom-right { content: none; }
}
body { margin: 0; color: var(--ink); font-family: Outfit, sans-serif; font-size: 10.4pt; line-height: 1.45; font-weight: 420; }
a { color: inherit; text-decoration: none; }
img { max-width: 100%; height: auto; display: block; }
h2 { font-family: Syne, sans-serif; font-weight: 700; font-size: 22pt; letter-spacing: -0.03em; line-height: 0.95; margin: 0 0 3mm; }
h3 { font-family: Syne, sans-serif; font-weight: 700; font-size: 13.5pt; letter-spacing: -0.02em; margin: 0; line-height: 1.15; }
.kicker, .eyebrow {
  font-family: Plex, monospace; font-size: 7.6pt; letter-spacing: 0.16em;
  text-transform: uppercase; color: var(--gold); margin: 0 0 1.5mm; font-weight: 500;
}
p { margin: 0 0 2.5mm; }
.lead { font-size: 12pt; line-height: 1.4; max-width: 175mm; }
.muted { color: var(--muted); }

.cover, .divider, .back {
  height: 297mm; overflow: hidden; box-sizing: border-box; color: #f6f1e7;
  break-after: page; position: relative;
}
.divider, .back { break-before: page; }
.mark { position: absolute; width: 1px; height: 1px; overflow: hidden; color: transparent; font-size: 1px; }
.cover { page: cover; background:
  radial-gradient(900px 480px at 110% -10%, rgba(230,196,138,0.28), transparent 55%),
  radial-gradient(700px 500px at -15% 110%, rgba(31,138,112,0.22), transparent 50%),
  #0c0d10; padding: 16mm 16mm 14mm; }
.divider, .back { page: bleed; }
.back { page: back; background: #0c0d10; padding: 18mm; }
.frame { position: absolute; inset: 7mm; border: 1px solid rgba(230,196,138,0.35); pointer-events: none; }
.cover-top, .div-top { display: flex; justify-content: space-between; font-family: Plex, monospace; font-size: 8pt; letter-spacing: 0.18em; color: #e6c48a; }
.cover h1 { font-family: Syne, sans-serif; font-weight: 750; font-size: 86pt; line-height: 0.78; letter-spacing: -0.045em; margin: 18mm 0 6mm; }
.cover h1 span { display: block; }
.sub { font-family: Syne, sans-serif; font-size: 16pt; font-weight: 600; letter-spacing: -0.02em; max-width: 150mm; color: #f6f1e7; }
.rule { height: 1px; background: linear-gradient(90deg, #e6c48a, transparent); border: 0; margin: 6mm 0; }
.cover-grid { display: grid; grid-template-columns: 1.3fr 0.7fr; gap: 8mm; margin-top: 8mm; align-items: end; }
.stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3mm; }
.stat b { display: block; font-family: Syne, sans-serif; font-size: 26pt; letter-spacing: -0.04em; line-height: 1; }
.stat span { font-family: Plex, monospace; font-size: 7pt; letter-spacing: 0.14em; color: #b7ab9a; }
.ringwrap { justify-self: end; text-align: center; }
.ring {
  width: 38mm; height: 38mm; border-radius: 50%;
  background: conic-gradient(#e6c48a 0deg 140deg, #2a2c33 140deg 360deg);
  display: grid; place-items: center; margin: 0 auto 2mm;
}
.ring i {
  width: 29mm; height: 29mm; border-radius: 50%; background: #0c0d10;
  display: grid; place-items: center; font-style: normal;
  font-family: Syne, sans-serif; font-size: 20pt; letter-spacing: -0.04em;
}
.ringwrap small { font-family: Plex, monospace; letter-spacing: 0.16em; font-size: 7.5pt; color: #e6c48a; }
.hashline { position: absolute; left: 16mm; right: 16mm; bottom: 14mm; font-family: Plex, monospace; font-size: 7.4pt; letter-spacing: 0.04em; color: #b7ab9a; }
.hashline b { color: #f6f1e7; font-weight: 500; }

.divider { padding: 18mm 16mm; display: flex; flex-direction: column; }
.d1 { background: radial-gradient(800px 400px at 100% 0%, rgba(109,94,252,0.45), transparent 50%), #0c0d10; }
.d2 { background: radial-gradient(800px 400px at 100% 0%, rgba(31,138,112,0.5), transparent 50%), #0c0d10; }
.d3 { background: radial-gradient(800px 400px at 100% 0%, rgba(212,101,74,0.45), transparent 50%), #0c0d10; }
.d4 { background: radial-gradient(800px 400px at 100% 0%, rgba(230,196,138,0.35), transparent 50%), #0c0d10; }
.div-no { font-family: Syne, sans-serif; font-size: 108pt; line-height: 0.8; letter-spacing: -0.05em; margin: 22mm 0 4mm; }
.divider h2 { font-size: 32pt; color: #f6f1e7; max-width: 160mm; }
.divider .blurb { font-size: 13pt; max-width: 155mm; color: #e7e0d4; }
.div-meta { margin-top: auto; display: grid; grid-template-columns: repeat(3, 1fr); gap: 4mm; border-top: 1px solid rgba(246,241,231,0.2); padding-top: 6mm; }
.div-meta b { display: block; font-family: Syne, sans-serif; font-size: 16pt; }
.div-meta span { font-family: Plex, monospace; font-size: 7.5pt; letter-spacing: 0.12em; color: #b7ab9a; }
.ar-light { font-family: Naskh, serif; direction: rtl; text-align: right; font-size: 12.5pt; line-height: 1.7; color: #f6f1e7; margin-top: 6mm; }

.sec { break-before: page; }
.sec.follow { break-before: auto; }
.toc a { display: grid; grid-template-columns: 18mm 1fr 12mm; gap: 4mm; align-items: baseline; padding: 3.2mm 0; border-bottom: 1px solid var(--line); }
.toc .no { font-family: Syne, sans-serif; font-size: 14pt; color: var(--gold); }
.toc .name { font-family: Syne, sans-serif; font-size: 13pt; letter-spacing: -0.02em; }
.toc .pg { font-family: Plex, monospace; text-align: right; color: var(--muted); }
.toc .subrow { display: block; grid-column: 2 / 3; font-family: Outfit, sans-serif; font-size: 9.5pt; color: var(--muted); margin-top: 0.6mm; }
.band { display: grid; grid-template-columns: 42mm 1fr; gap: 6mm; margin: 4mm 0 6mm; }
.scorecard { background: #17160f; color: #f6f1e7; padding: 5mm; break-inside: avoid; }
.scorecard .big { font-family: Syne, sans-serif; font-size: 42pt; line-height: 0.85; letter-spacing: -0.04em; }
.scorecard .big em { font-style: normal; font-size: 14pt; color: #e6c48a; }
.chips { display: flex; flex-wrap: wrap; gap: 2mm; margin-top: 3mm; }
.chip { font-family: Plex, monospace; font-size: 7.4pt; letter-spacing: 0.08em; border: 1px solid rgba(230,196,138,0.4); padding: 1mm 2mm; color: #e6c48a; }
.metrics { display: grid; grid-template-columns: repeat(4, 1fr); gap: 2.5mm; margin: 3mm 0 5mm; }
.metric { background: var(--card); border: 1px solid var(--line); padding: 3mm 3.5mm; break-inside: avoid; }
.metric b { font-family: Syne, sans-serif; font-size: 20pt; display: block; letter-spacing: -0.03em; line-height: 1; }
.metric span { font-family: Plex, monospace; font-size: 7pt; letter-spacing: 0.12em; color: var(--muted); }
.metric.high b { color: var(--high); }
.metric.med b { color: var(--med); }
.bars { margin: 2mm 0 4mm; }
.bar { display: grid; grid-template-columns: 52mm 1fr 14mm; gap: 3mm; align-items: center; margin: 1.6mm 0; font-size: 9.5pt; }
.track { height: 3.2mm; background: #e7e0d4; display: flex; }
.track i { display: block; height: 100%; }
.track i.h { background: #9d2c2c; }
.track i.m { background: #c4923a; }
.bar .n { font-family: Plex, monospace; font-size: 8pt; text-align: right; }
.callout { border-left: 2px solid var(--gold); padding: 2mm 0 2mm 4mm; margin: 3mm 0 4mm; break-inside: avoid; }
.callout strong { font-family: Syne, sans-serif; font-weight: 700; }
.ar { font-family: Naskh, serif; direction: rtl; text-align: right; font-size: 11.5pt; line-height: 1.75; }
.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 3.5mm; }
.grid3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 3mm; }
.card { background: var(--card); border: 1px solid var(--line); padding: 3.5mm 4mm; break-inside: avoid; }
.card h3 { font-size: 12pt; margin-bottom: 1.5mm; }
.card ol, .card ul { margin: 0; padding-left: 4.5mm; }
.card li { margin: 0 0 1mm; }
.theme { display: grid; grid-template-columns: 12mm 1fr; gap: 3mm; padding: 3mm 0; border-top: 1px solid var(--line); break-inside: avoid; }
.theme .n { font-family: Syne, sans-serif; font-size: 18pt; color: var(--gold); line-height: 1; }
.ids { display: flex; flex-wrap: wrap; gap: 1.5mm; margin-top: 1.5mm; }
.ids a, .pill {
  font-family: Plex, monospace; font-size: 7.4pt; letter-spacing: 0.06em;
  border: 1px solid var(--line); padding: 0.4mm 1.4mm; background: #fff;
}
.pill.high { color: var(--high); border-color: #e4c2c2; background: #f8ecec; }
.pill.medium { color: var(--med); border-color: #ead7b2; background: #f8f1e2; }
.steps { display: grid; grid-template-columns: repeat(3, 1fr); gap: 3mm; }
.step { border-top: 2px solid #1a1814; padding-top: 2mm; break-inside: avoid; }
.step b { font-family: Syne, sans-serif; font-size: 12pt; display: block; }
.step em { font-family: Plex, monospace; font-style: normal; font-size: 7.5pt; letter-spacing: 0.12em; color: var(--gold); }
table { width: 100%; border-collapse: collapse; font-size: 8.7pt; margin: 2mm 0 4mm; }
th { font-family: Plex, monospace; font-size: 7pt; letter-spacing: 0.12em; text-align: left; font-weight: 500; color: var(--muted); border-bottom: 1px solid #1a1814; padding: 1.5mm 1.5mm; }
td { border-bottom: 1px solid var(--line); padding: 1.5mm 1.5mm; vertical-align: top; }
tr { break-inside: avoid; }
td.num, th.num { text-align: right; font-family: Plex, monospace; }
table a { border-bottom: 1px solid #e6c48a; font-family: Plex, monospace; }

.finding { break-inside: auto; margin: 0 0 6mm; padding-top: 2mm; }
.fh { display: grid; grid-template-columns: 16mm 1fr auto; gap: 3mm; align-items: stretch; break-inside: avoid; break-after: avoid; }
.sev { font-family: Syne, sans-serif; font-size: 8pt; letter-spacing: 0.08em; color: white; display: grid; place-items: center; }
.fh.high .sev { background: #9d2c2c; }
.fh.medium .sev { background: #8a5a12; }
.fh-id { font-family: Plex, monospace; font-size: 8pt; letter-spacing: 0.14em; color: var(--gold); }
.fh-meta { display: flex; flex-direction: column; gap: 1mm; align-items: flex-end; }
.fh-meta span { font-family: Plex, monospace; font-size: 7pt; letter-spacing: 0.04em; color: var(--muted); text-align: right; }
.tag.manual { margin-left: 2mm; color: #9d2c2c; border: 1px solid #e4c2c2; padding: 0.3mm 1.2mm; }
.meta { display: grid; grid-template-columns: 1.4fr 0.6fr 0.8fr; gap: 3mm; margin: 2.5mm 0; break-inside: avoid; }
.meta div { border-top: 1px solid var(--line); padding-top: 1.5mm; }
.meta dt { font-family: Plex, monospace; font-size: 7pt; letter-spacing: 0.14em; color: var(--muted); }
.meta dd { margin: 0.5mm 0 0; }
.split { display: grid; grid-template-columns: 1fr 1fr; gap: 4mm; margin: 2mm 0 3mm; break-inside: avoid; }
.fix { background: #17160f; color: #f3ecdf; padding: 3.5mm 4mm; break-inside: avoid; margin-bottom: 3mm; }
.fix .kicker { color: #e6c48a; }
.fix .code { background: transparent; color: #f3ecdf; padding: 0; margin: 0; }
.fix .done { margin: 2mm 0 0; color: #d9d0c2; font-size: 9.5pt; }
.code {
  font-family: Plex, monospace; font-size: 8pt; line-height: 1.45;
  background: var(--code); color: #ece6da; padding: 3.5mm 4mm; margin: 0 0 2mm;
  white-space: pre-wrap; break-inside: avoid;
}
.code .bad { color: #ffb4a8; box-shadow: inset 1.5px 0 0 #e15a4a; display: block; }
.code .ok { display: block; }
.exhibit { margin: 0 0 3.5mm; break-inside: avoid; background: white; border: 1px solid var(--line); }
.exhibit img { width: 100%; }
.exhibit figcaption {
  display: grid; grid-template-columns: 16mm 28mm 1fr 14mm; gap: 2mm;
  padding: 1.8mm 3mm; font-size: 8pt; align-items: baseline; background: #fbf8f2;
}
.exhibit figcaption b { font-family: Plex, monospace; font-size: 7.5pt; letter-spacing: 0.08em; }
.exhibit figcaption span { font-family: Plex, monospace; font-size: 7.5pt; color: var(--gold); }
.exhibit figcaption em { font-style: normal; color: var(--ink); }
.exhibit figcaption i { font-style: normal; font-family: Plex, monospace; font-size: 7.5pt; text-align: right; color: var(--muted); }
.notice { font-size: 9.5pt; border-left: 2px solid var(--gold); padding-left: 3mm; margin: -1mm 0 4mm; }
.kv { display: grid; grid-template-columns: 38mm 1fr; gap: 1mm 3mm; font-size: 9.5pt; }
.kv b { font-family: Plex, monospace; font-weight: 500; font-size: 7.6pt; letter-spacing: 0.08em; color: var(--muted); padding-top: 0.7mm; }
.prio { display: grid; grid-template-columns: 16mm 1fr; gap: 3mm; padding: 3.5mm 0; border-top: 1px solid var(--line); break-inside: avoid; }
.prio .n { font-family: Syne, sans-serif; font-size: 20pt; line-height: 1; }
.check { break-inside: avoid; display: grid; grid-template-columns: 8mm 1fr 40mm; gap: 2mm; padding: 2.2mm 0; border-bottom: 1px solid var(--line); }
.check .box { font-family: Syne, sans-serif; color: var(--ok); }
.back h2 { color: #f6f1e7; font-size: 28pt; max-width: 170mm; }
.back p { color: #e7e0d4; font-size: 12pt; max-width: 165mm; }
.fine { font-family: Plex, monospace; font-size: 8pt; color: #b7ab9a; letter-spacing: 0.04em; }
"""


def body(pages: dict[str, str]) -> str:
    def pg(key: str) -> str:
        return pages.get(key, "·")

    toc = f"""
<section class="sec follow" id="contents">
  <p class="eyebrow">Contents</p>
  <h2>Four parts. One APK. Every lead checked by hand.</h2>
  <p class="lead">The work order is unchanged: hash, MobSF, Apktool, JADX, then confirm and fix. This edition keeps that spine and adds the control map, the attack-surface inventory, and a verification line on every fix.</p>
  <nav class="toc">
    <a href="#verdict"><span class="no">00</span><span><span class="name">Verdict</span><span class="subrow">Score, counts, and why the two severity scales differ.</span></span><span class="pg">{pg('verdict')}</span></a>
    <a href="#themes"><span class="no">00</span><span><span class="name">What matters most</span><span class="subrow">Five themes that group the 22 findings.</span></span><span class="pg">{pg('themes')}</span></a>
    <a href="#method"><span class="no">00</span><span><span class="name">Scope and method</span><span class="subrow">Static only. Six steps, four tools.</span></span><span class="pg">{pg('method')}</span></a>
    <a href="#register"><span class="no">00</span><span><span class="name">Findings register</span><span class="subrow">F-01 to F-22. Select an ID.</span></span><span class="pg">{pg('register')}</span></a>
    <a href="#crosswalk"><span class="no">00</span><span><span class="name">Control crosswalk</span><span class="subrow">MASVS and OWASP Mobile Top 10, added in this edition.</span></span><span class="pg">{pg('crosswalk')}</span></a>
    <a href="#surface"><span class="no">00</span><span><span class="name">Attack surface</span><span class="subrow">Exported components and trust boundaries, from the manifest.</span></span><span class="pg">{pg('surface')}</span></a>
    <a href="#part1"><span class="no">01</span><span><span class="name">Preparation and MobSF</span><span class="subrow">Hash, score, certificate, permissions. F-01.</span></span><span class="pg">{pg('part1')}</span></a>
    <a href="#part2"><span class="no">02</span><span><span class="name">Apktool: manifest and resources</span><span class="subrow">F-02 to F-09.</span></span><span class="pg">{pg('part2')}</span></a>
    <a href="#part3"><span class="no">03</span><span><span class="name">JADX: source review</span><span class="subrow">F-10 to F-22, including one finding MobSF did not flag.</span></span><span class="pg">{pg('part3')}</span></a>
    <a href="#part4"><span class="no">04</span><span><span class="name">Confirmation and remediation</span><span class="subrow">False positives, the fix order, the checklist.</span></span><span class="pg">{pg('part4')}</span></a>
    <a href="#appendix"><span class="no">A</span><span><span class="name">Supporting searches</span><span class="subrow">Figures 43–50.</span></span><span class="pg">{pg('appendix')}</span></a>
  </nav>
</section>
"""

    verdict = f"""
<section class="sec" id="verdict">
  <p class="mark">MARK::verdict</p>
  <p class="eyebrow">00  ·  Executive verdict</p>
  <h2>The training app is insecure, and the static review can show exactly where.</h2>
  <div class="band">
    <div class="scorecard">
      <p class="eyebrow" style="color:#e6c48a">MobSF security score</p>
      <div class="big">39<em>/100</em></div>
      <div class="chips"><span class="chip">HIGH RISK</span><span class="chip">GRADE C</span><span class="chip">10 DEC 2026</span></div>
    </div>
    <div>
      <p>AndroGoat is an intentionally insecure Kotlin sample. This review confirms 22 weaknesses: 16 High and 6 Medium. They cover build configuration, exported components, networking, storage, secrets and cryptography.</p>
      <p>Every finding was traced in the decoded manifest or the decompiled source. Two MobSF items were rejected. The APK was never executed. Secrets in this document are masked. The attached MobSF PDF prints possible secrets in the clear and should be shared only with the reader who needs it.</p>
    </div>
  </div>
  <div class="metrics">
    <div class="metric"><b>22</b><span>Confirmed</span></div>
    <div class="metric high"><b>16</b><span>High</span></div>
    <div class="metric med"><b>6</b><span>Medium</span></div>
    <div class="metric"><b>2</b><span>False positives</span></div>
  </div>
  <div class="callout">
    <strong>Two scales, on purpose.</strong>
    MobSF reported 5 High, 16 Medium, 3 Info, 3 Secure and 1 Hotspot, and scored the file 39/100. This review re-rated after reading the code. High means the exposure is direct. Medium means the weakness is real and still needs a condition: a tap, an old Android version, or a secret whose validity was not tested. The 16 and the 6 are this review’s counts, not MobSF’s.
  </div>
  <div class="ar" dir="rtl" lang="ar">
    <p>التطبيق متعمد إنه يبقى غير آمن، والمراجعة الثابتة أكدت ٢٢ ثغرة: ١٦ عالية و٦ متوسطة. أخطرها المكونات المفتوحة لأي تطبيق، وتخزين وطباعة كلمات السر والمفاتيح، وحقن SQL، وإعدادات الشبكة اللي بتسمح بـ HTTP. كل نتيجة اتأكدت من الكود أو الـ manifest، واتشال نتيجتين false positive. الـ APK ما اتشغلش.</p>
  </div>
  <p class="kicker">Findings by category</p>
  <div class="bars">
    <div class="bar"><span>Build, signing and SDK</span><div class="track"><i class="h" style="width:75%"></i><i class="m" style="width:25%"></i></div><span class="n">4</span></div>
    <div class="bar"><span>Exported components</span><div class="track"><i class="h" style="width:50%"></i><i class="m" style="width:50%"></i></div><span class="n">4</span></div>
    <div class="bar"><span>Network trust and transport</span><div class="track"><i class="h" style="width:100%"></i></div><span class="n">2</span></div>
    <div class="bar"><span>Injection and WebView</span><div class="track"><i class="h" style="width:100%"></i></div><span class="n">3</span></div>
    <div class="bar"><span>Data at rest, logs, clipboard</span><div class="track"><i class="h" style="width:83%"></i><i class="m" style="width:17%"></i></div><span class="n">6</span></div>
    <div class="bar"><span>Secrets and weak crypto</span><div class="track"><i class="h" style="width:33%"></i><i class="m" style="width:67%"></i></div><span class="n">3</span></div>
  </div>
  <p class="muted">Crimson is High, gold is Medium. Width is the share inside that category, not a comparison across categories.</p>
</section>
"""

    themes = """
<section class="sec" id="themes">
  <p class="mark">MARK::themes</p>
  <p class="eyebrow">00  ·  What matters most</p>
  <h2>Five themes, in the order a defender should care.</h2>
  <div class="theme"><div class="n">1</div><div><h3>Other apps on the device can reach private data</h3><p>The user-PIN provider, the invoice screen, the credential receiver and the download service are exported without a permission that would keep them inside this app.</p><div class="ids"><a href="#F-05">F-05</a><a href="#F-06">F-06</a><a href="#F-07">F-07</a><a href="#F-08">F-08</a></div></div></div>
  <div class="theme"><div class="n">2</div><div><h3>Secrets sit in code, storage and logs</h3><p>Passwords and cloud keys are hardcoded, stored in plaintext, copied toward the clipboard, and printed to logcat. Backup and the debuggable flag make that storage easier to inspect.</p><div class="ids"><a href="#F-14">F-14</a><a href="#F-15">F-15</a><a href="#F-16">F-16</a><a href="#F-17">F-17</a><a href="#F-18">F-18</a><a href="#F-20">F-20</a><a href="#F-21">F-21</a></div></div></div>
  <div class="theme"><div class="n">3</div><div><h3>User input reaches SQL and HTML unchecked</h3><p>A query is concatenated, a WebView will load a typed URL with file access on, and a scanned QR payload is dropped into HTML.</p><div class="ids"><a href="#F-10">F-10</a><a href="#F-11">F-11</a><a href="#F-12">F-12</a></div></div></div>
  <div class="theme"><div class="n">4</div><div><h3>Network trust is weak</h3><p>The base network config permits cleartext and user-installed certificates, and one request is plain HTTP to a public test site.</p><div class="ids"><a href="#F-09">F-09</a><a href="#F-13">F-13</a></div></div></div>
  <div class="theme"><div class="n">5</div><div><h3>Release hygiene is missing</h3><p>Debug certificate, debuggable flag, backups on, and Android 4.4 still in the supported range.</p><div class="ids"><a href="#F-01">F-01</a><a href="#F-02">F-02</a><a href="#F-03">F-03</a><a href="#F-04">F-04</a></div></div></div>
  <div class="callout">
    <strong>They stack.</strong>
    The same credentials show up in SQLite, preferences, files and logs, while the build is debuggable and backup is allowed. Closing one sink and leaving the others, or leaving the debug flag on, does not finish the job. Priority 1 and 2 in Part 4 are written so the stack is closed together.
  </div>
  <h3 style="margin-top:4mm">Rules used in this review</h3>
  <div class="grid3" style="margin-top:2mm">
    <div class="card"><h3>Static only</h3><p>The APK was never executed. Behaviour was read from code and configuration.</p></div>
    <div class="card"><h3>Secrets masked</h3><p>Key values, PINs and passwords are hidden in excerpts and in the figures. The MobSF PDF is not masked.</p></div>
    <div class="card"><h3>Validity not tested</h3><p>The AWS and OpenAI-style keys, backup extraction, and the Janus condition were not exercised.</p></div>
  </div>
</section>
"""

    method = """
<section class="sec" id="method">
  <p class="mark">MARK::method</p>
  <p class="eyebrow">00  ·  Scope and method</p>
  <h2>Six steps, in the order the work was done.</h2>
  <div class="steps">
    <div class="step"><em>01  ·  Output SHA-256</em><b>Prepare</b><p>Record the APK hash before any tool runs.</p></div>
    <div class="step"><em>02  ·  Score and PDF</em><b>MobSF scan</b><p>Automated static scan. Results are leads.</p></div>
    <div class="step"><em>03  ·  Config findings</em><b>Apktool decode</b><p>Manifest, flags, exported components, network config.</p></div>
    <div class="step"><em>04  ·  Code findings</em><b>JADX review</b><p>Keyword search, then each hit read inside its class.</p></div>
    <div class="step"><em>05  ·  Keep or drop</em><b>Confirm</b><p>Compare MobSF with the manual review.</p></div>
    <div class="step"><em>06  ·  Fix plan</em><b>Report</b><p>Severity, location, evidence and a fix for each finding.</p></div>
  </div>
  <p class="kicker" style="margin-top:5mm">Tools</p>
  <table>
    <thead><tr><th>Tool</th><th>Role in this report</th><th>Version</th></tr></thead>
    <tbody>
      <tr><td>MobSF</td><td>Score, permissions, manifest, code issues, secrets, certificate, PDF</td><td>4.7.2</td></tr>
      <tr><td>Apktool</td><td>Decode AndroidManifest.xml and resources to readable XML</td><td>2.7.0</td></tr>
      <tr><td>JADX</td><td>Decompile to Java, keyword search, call tracing</td><td>jadx-gui</td></tr>
      <tr><td>aapt / sha256sum</td><td>SDK levels and the SHA-256 of the sample</td><td>system</td></tr>
      <tr><td>APKiD</td><td>Packer and compiler markers, recorded as context</td><td>3.2.0</td></tr>
    </tbody>
  </table>
  <div class="grid2">
    <div class="card">
      <h3>Target</h3>
      <div class="kv">
        <b>FILE</b><span>AndroGoat.apk · 6.77 MB</span>
        <b>APP</b><span>AndroGoat Insecure App (Kotlin) 1.0</span>
        <b>PACKAGE</b><span>owasp.sat.agoat</span>
        <b>SDK</b><span>min 19 · target 33</span>
        <b>MAIN</b><span>owasp.sat.agoat.SplashActivity</span>
      </div>
    </div>
    <div class="card">
      <h3>Out of scope</h3>
      <p>Dynamic testing, traffic capture, key validity, backup extraction, and whether the v1 signature is practically reachable. Janus stays a conditional note, not a finding.</p>
      <p class="muted">Negative searches are results too. AES/ECB, checkServerTrusted, addJavascriptInterface and token returned nothing in the owasp package.</p>
    </div>
  </div>
</section>
"""

    register = f"""
<section class="sec" id="register">
  <p class="mark">MARK::register</p>
  <p class="eyebrow">00  ·  Findings register</p>
  <h2>Twenty-two findings. Sixteen high, six medium.</h2>
  <p>Select an ID to open the evidence. Part is the chapter that holds the write-up.</p>
  <table>
    <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Location</th><th class="num">Part</th></tr></thead>
    <tbody>
      {register_rows()}
    </tbody>
  </table>
</section>
"""

    crosswalk = """
<section class="sec" id="crosswalk">
  <p class="mark">MARK::crosswalk</p>
  <p class="eyebrow">00  ·  Control crosswalk  ·  this edition</p>
  <h2>The same 22 findings, read as control failures.</h2>
  <p>MASVS and the OWASP Mobile Top 10 labels were added so a fix can be tracked against a standard. They do not change the severity decided in the review.</p>
  <table>
    <thead><tr><th>Control</th><th>What failed</th><th>Findings</th></tr></thead>
    <tbody>
      <tr><td>MASVS-PLATFORM<br>M3 · M8</td><td>Exported entry points and an outdated minSdk</td><td>F-04 F-05 F-06 F-07 F-08 F-11 F-12</td></tr>
      <tr><td>MASVS-STORAGE<br>M1 · M6 · M9</td><td>Plaintext secrets, logs, clipboard, backup</td><td>F-03 F-14 F-15 F-16 F-17 F-18 F-19 F-20 F-21</td></tr>
      <tr><td>MASVS-NETWORK<br>M5</td><td>Cleartext permitted, and one cleartext call</td><td>F-09 F-13</td></tr>
      <tr><td>MASVS-CODE<br>M4 · M8</td><td>Debug signing, concatenated SQL</td><td>F-01 F-10</td></tr>
      <tr><td>MASVS-CRYPTO<br>M10</td><td>MD5 used where a password hash belongs</td><td>F-22</td></tr>
      <tr><td>MASVS-RESILIENCE<br>M8</td><td>Release build left debuggable</td><td>F-02</td></tr>
      <tr><td>MASVS-AUTH<br>M3</td><td>Deep link reaches an action with no authentication</td><td>F-06</td></tr>
    </tbody>
  </table>
  <div class="callout">
    <strong>One manual finding the scanner missed.</strong>
    F-12, script injection from a scanned QR code into a WebView, is confirmed in QRCodeXSSActivity and was not flagged by MobSF. The register would be short a High if the review had stopped at the scan.
  </div>
  <h3>What is already in decent shape</h3>
  <div class="grid3" style="margin-top:2mm">
    <div class="card"><h3>Pinning exists</h3><p>cve.org has certificate pins. The weakness is the base config around that exception, not the absence of any pinning.</p></div>
    <div class="card"><h3>Root checks exist</h3><p>Root detection is anti-tamper behaviour. It is not a vulnerability, and it does not offset the exported components.</p></div>
    <div class="card"><h3>v2 signature exists</h3><p>Scheme v2 is present beside v1. Janus stays conditional and limited to old Android versions. Not tested.</p></div>
  </div>
</section>
"""

    surface = """
<section class="sec" id="surface">
  <p class="mark">MARK::surface</p>
  <p class="eyebrow">00  ·  Attack surface  ·  this edition</p>
  <h2>What another app, or the network, can already see.</h2>
  <p>Counted from the manifest and the network file. This is an inventory of exposure, not a procedure.</p>
  <table>
    <thead><tr><th>Surface</th><th>Exposure</th><th>Gate</th><th>ID</th></tr></thead>
    <tbody>
      <tr><td>userpinsprovider</td><td>Exported content provider, full CRUD</td><td>None found</td><td><a href="#F-05">F-05</a></td></tr>
      <tr><td>AccessControl1ViewActivity</td><td>Exported, deep link androgoat://vulnapp</td><td>None before the download action</td><td><a href="#F-06">F-06</a></td></tr>
      <tr><td>ShowDataReceiver</td><td>Exported receiver</td><td>None; shows hardcoded values</td><td><a href="#F-07">F-07</a></td></tr>
      <tr><td>DownloadInvoiceService</td><td>Exported service</td><td>None</td><td><a href="#F-08">F-08</a></td></tr>
      <tr><td>ProfileInstallReceiver</td><td>Exported</td><td>android.permission.DUMP</td><td>False positive</td></tr>
      <tr><td>Base network config</td><td>All domains</td><td>Cleartext on, user CAs trusted</td><td><a href="#F-09">F-09</a></td></tr>
      <tr><td>demo.testfire.net</td><td>Cleartext request in TrafficActivity</td><td>HTTP</td><td><a href="#F-13">F-13</a></td></tr>
      <tr><td>cve.org</td><td>Pinned host</td><td>Three SHA-256 pins, to 2050</td><td>Secure control</td></tr>
    </tbody>
  </table>
  <div class="metrics">
    <div class="metric"><b>30</b><span>Activities · 1 exported</span></div>
    <div class="metric"><b>1</b><span>Service · 1 exported</span></div>
    <div class="metric"><b>2</b><span>Receivers · 2 exported</span></div>
    <div class="metric"><b>2</b><span>Providers · 1 exported</span></div>
  </div>
  <p class="muted">The other 29 activities are not the exposure. The four exported components above, plus the network base config, are.</p>
</section>
"""

    part = """
<section class="divider {cls}" id="{id}">
  <div class="frame"></div>
  <div class="div-top"><span>ANDROGOAT-SA</span><span>PART {no}</span></div>
  <div class="div-no">{no}</div>
  <p class="eyebrow" style="color:#e6c48a">{kicker}</p>
  <h2>{title}</h2>
  <p class="blurb">{blurb}</p>
  <p class="ar-light" dir="rtl" lang="ar">{ar}</p>
  <div class="div-meta">
    <div><b>{a}</b><span>{al}</span></div>
    <div><b>{b}</b><span>{bl}</span></div>
    <div><b>{c}</b><span>{cl}</span></div>
  </div>
</section>
"""

    p1 = part.format(
        cls="d1", id="part1", no="01", kicker="MobSF",
        title="Preparation and the automated scan.",
        blurb="Record the hash, run MobSF, and read the score as a set of leads: certificate, permissions, manifest and code. One finding is confirmed here. The rest are checked in Parts 2 and 3.",
        ar="هنا بنسجل الـ hash، ونشغّل MobSF، ونقرأ الدرجة والشهادة والصلاحيات والـ manifest كمؤشرات لسه هتتأكد يدوي.",
        a="1", al="FINDING  ·  F-01", b="3", bl="FIGURES", c="4.7.2", cl="MOBSF",
    )
    p2 = part.format(
        cls="d2", id="part2", no="02", kicker="Apktool",
        title="Manifest and resources.",
        blurb="Decode the APK and review the application flags, the exported components, and the network security configuration. Eight findings are confirmed from XML and the classes those components point at.",
        ar="هنا بنفك الـ APK بـ Apktool ونراجع المكونات المفتوحة، وعلامة debuggable وallowBackup، وإعدادات الشبكة.",
        a="8", al="FINDINGS  ·  F-02–F-09", b="18", bl="FIGURES", c="2.7.0", cl="APKTOOL",
    )
    p3 = part.format(
        cls="d3", id="part3", no="03", kicker="JADX",
        title="Source code review.",
        blurb="Search the decompiled sources, then read every hit inside its class. Thirteen findings: injection, WebView, cleartext, storage, logs, hardcoded secrets and MD5. One of them was not in the MobSF list.",
        ar="هنا بندور في الكود بعد الـ decompile، ونتتبع كل نتيجة جوه الكلاس بتاعها قبل ما نتأكدها.",
        a="13", al="FINDINGS  ·  F-10–F-22", b="21", bl="FIGURES", c="1", cl="NOT FLAGGED BY MOBSF",
    )
    p4 = part.format(
        cls="d4", id="part4", no="04", kicker="Confirm and fix",
        title="Keep, drop, then fix in order.",
        blurb="Every MobSF item is given a verdict. False positives leave the register. What remains becomes five priorities, each with the findings it closes and a check that proves it.",
        ar="هنا بنقارن MobSF بالمراجعة اليدوية، ونشيل الـ false positives، ونطلع خطة إصلاح مترتبة.",
        a="5", al="PRIORITIES", b="2", bl="FALSE POSITIVES", c="6", cl="REQUIREMENTS MET",
    )

    part1_body = f"""
<section class="sec follow" id="s-hash">
  <p class="eyebrow">1.1  ·  Step 1  ·  Preparation</p>
  <h2>The hash comes before any tool.</h2>
  <p>The SHA-256 was recorded with sha256sum. It matches the value printed in the MobSF report, so MobSF, Apktool and JADX analysed the same file.</p>
  <div class="card">
    <p class="kicker">SHA-256 of the sample</p>
    <p class="fine" style="color:#1a1814;font-size:9pt">sha256sum AndroGoat.apk</p>
    <p class="fine" style="color:#1a1814;font-size:8.6pt">3e6f6b538b82874dd94c0d8cdadd69ba54d49b59d2c7eb055073892e8a4fc0e0</p>
  </div>
  {fig(1, "S-1", "APK hash", "The hash recorded with sha256sum equals the value in the MobSF report, so every later tool worked on this file.")}
  <p class="eyebrow">1.2  ·  Step 2  ·  MobSF</p>
  <h2>A score of 39 is a queue, not a conclusion.</h2>
  <p>MobSF 4.7.2 scanned the APK on 10 Dec 2026 at 20:37. Duration 89 seconds, 37 steps, all ok. The scanner reported 5 High, 16 Medium, 3 Info, 3 Secure and 1 Hotspot. Each line below was checked in Parts 2 to 4.</p>
  {fig(2, "S-2", "MobSF score and severity summary", "")}
  <div class="metrics">
    <div class="metric high"><b>5</b><span>MobSF high</span></div>
    <div class="metric med"><b>16</b><span>MobSF medium</span></div>
    <div class="metric"><b>3</b><span>Info</span></div>
    <div class="metric"><b>3</b><span>Secure</span></div>
  </div>
  <div class="grid2">
    <div class="card">
      <h3>File</h3>
      <div class="kv">
        <b>PACKAGE</b><span>owasp.sat.agoat</span>
        <b>VERSION</b><span>1.0 (code 1)</span>
        <b>SIZE</b><span>6.77 MB</span>
        <b>MIN SDK</b><span>19 · Android 4.4</span>
        <b>TARGET</b><span>33</span>
        <b>MAIN</b><span>SplashActivity</span>
        <b>MD5</b><span class="fine">8a38254ba65fa4ad4c6982f69ac72666</span>
        <b>SHA-1</b><span class="fine">7bd6736e38f9cede5accc5351b2f8d9373687fb9</span>
      </div>
    </div>
    <div class="card">
      <h3>Signing certificate</h3>
      <div class="kv">
        <b>SUBJECT</b><span>CN=Android Debug, O=Android, C=US</span>
        <b>ISSUER</b><span>Same as subject</span>
        <b>VALID</b><span>2025-11-22 → 2055-11-15</span>
        <b>KEY</b><span>RSA 2048, SHA-256</span>
        <b>SCHEMES</b><span>v1 true · v2 true · v3 false · v4 false</span>
        <b>SHA-256</b><span class="fine">bdb56be3467056d3db427ba8ff0afd4e44831244cad13589778fa0cb0fb2c37a</span>
      </div>
    </div>
  </div>
  <p class="kicker">Certificate checks</p>
  <table>
    <thead><tr><th>Check</th><th>MobSF</th><th>This report</th></tr></thead>
    <tbody>
      <tr><td>Signed with a debug certificate</td><td>HIGH</td><td>F-01 confirmed</td></tr>
      <tr><td>Janus (v1 signature)</td><td>WARNING</td><td>Conditional. v2 is also present. Not tested. Not a finding.</td></tr>
      <tr><td>Signed application</td><td>INFO</td><td>A certificate is present. No action by itself.</td></tr>
    </tbody>
  </table>
  <p class="kicker">Permissions</p>
  <table>
    <thead><tr><th>Permission</th><th>Status</th><th>What it allows</th></tr></thead>
    <tbody>
      <tr><td>INTERNET</td><td>Normal</td><td>Network sockets. Also one of four permissions MobSF marks as widely abused.</td></tr>
      <tr><td>WRITE_EXTERNAL_STORAGE</td><td>Dangerous</td><td>Write external storage. Context for F-17.</td></tr>
      <tr><td>READ_EXTERNAL_STORAGE</td><td>Dangerous</td><td>Read external storage.</td></tr>
      <tr><td>CAMERA</td><td>Dangerous</td><td>Used by the QR scanner. Context for F-12.</td></tr>
      <tr><td>USE_BIOMETRIC</td><td>Normal</td><td>Device biometrics.</td></tr>
      <tr><td>USE_FINGERPRINT</td><td>Normal</td><td>Deprecated, replaced by USE_BIOMETRIC.</td></tr>
      <tr><td>DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION</td><td>App-defined</td><td>owasp.sat.agoat.*</td></tr>
    </tbody>
  </table>
  <p class="muted">MobSF: 4 of 25 permissions widely abused by malware are requested (INTERNET, both storage permissions, CAMERA). 0 of 44 other common malware permissions.</p>
  <p class="kicker">Network security configuration, as MobSF read it</p>
  <table>
    <thead><tr><th>Scope</th><th>MobSF</th><th>Meaning</th></tr></thead>
    <tbody>
      <tr><td>*</td><td>HIGH</td><td>Base config permits cleartext to all domains. Detail in F-09.</td></tr>
      <tr><td>*</td><td>WARNING</td><td>Trusts system certificates. Normal Android behaviour. Not an issue.</td></tr>
      <tr><td>*</td><td>HIGH</td><td>Trusts user-installed certificates. Detail in F-09.</td></tr>
      <tr><td>cve.org</td><td>INFO</td><td>Pinning set, expiring 2050-01-01, three SHA-256 pins. A secure control.</td></tr>
    </tbody>
  </table>
  <p class="kicker">Manifest analysis, cross-referenced</p>
  <table>
    <thead><tr><th>#</th><th>MobSF manifest issue</th><th>MobSF</th><th>This report</th></tr></thead>
    <tbody>
      <tr><td>1</td><td>Installable on Android 4.4 (minSdk 19)</td><td>HIGH</td><td>F-04 confirmed</td></tr>
      <tr><td>2</td><td>Network security configuration present</td><td>INFO</td><td>F-09 confirmed</td></tr>
      <tr><td>3</td><td>android:debuggable=true</td><td>HIGH</td><td>F-02 confirmed</td></tr>
      <tr><td>4</td><td>android:allowBackup=true</td><td>WARNING</td><td>F-03 confirmed</td></tr>
      <tr><td>5</td><td>AccessControl1ViewActivity exported</td><td>WARNING</td><td>F-06 confirmed</td></tr>
      <tr><td>6</td><td>ShowDataReceiver exported</td><td>WARNING</td><td>F-07 confirmed</td></tr>
      <tr><td>7</td><td>DownloadInvoiceService exported</td><td>WARNING</td><td>F-08 confirmed</td></tr>
      <tr><td>8</td><td>ContentProviderActivity exported</td><td>WARNING</td><td>F-05 confirmed</td></tr>
      <tr><td>9</td><td>ProfileInstallReceiver exported</td><td>WARNING</td><td>False positive. Guarded by android.permission.DUMP.</td></tr>
    </tbody>
  </table>
  <p class="kicker">Code analysis, cross-referenced</p>
  <table>
    <thead><tr><th>#</th><th>MobSF code issue</th><th>MobSF</th><th>This report</th></tr></thead>
    <tbody>
      <tr><td>1</td><td>App logs information</td><td>INFO</td><td>F-18 confirmed</td></tr>
      <tr><td>2</td><td>Hardcoded sensitive information</td><td>WARNING</td><td>F-20, F-21 confirmed. Validity not tested.</td></tr>
      <tr><td>3</td><td>Raw SQL queries</td><td>WARNING</td><td>F-10, F-14 confirmed</td></tr>
      <tr><td>4</td><td>SSL certificate pinning in use</td><td>SECURE</td><td>Secure control</td></tr>
      <tr><td>5</td><td>User URL reaches WebView, file access</td><td>WARNING</td><td>F-11 confirmed</td></tr>
      <tr><td>6</td><td>May request root privileges</td><td>WARNING</td><td>Not a vulnerability</td></tr>
      <tr><td>7</td><td>Root detection present</td><td>SECURE</td><td>Anti-tamper</td></tr>
      <tr><td>8</td><td>MD5</td><td>WARNING</td><td>F-22 confirmed</td></tr>
      <tr><td>9</td><td>Reads and writes external storage</td><td>WARNING</td><td>F-17 confirmed</td></tr>
      <tr><td>10</td><td>Creates a temp file</td><td>WARNING</td><td>F-16 confirmed</td></tr>
      <tr><td>11</td><td>Copies data to the clipboard</td><td>INFO</td><td>F-19 confirmed</td></tr>
    </tbody>
  </table>
  <p class="kicker">Binary, behaviour, domains, and strings that are not secrets</p>
  <table>
    <thead><tr><th>Source</th><th>Note</th></tr></thead>
    <tbody>
      <tr><td>APKiD 3.2.0</td><td>DexGuard marker, compiler r8, anti-VM checks on Build.FINGERPRINT, MODEL, MANUFACTURER, PRODUCT, HARDWARE. Informational.</td></tr>
      <tr><td>Behaviour</td><td>Implicit intent in DownloadInvoiceService, camera parameters in the scanner, a file opened in InsecureStorageSDCardActivity. Context for F-06, F-12, F-17.</td></tr>
      <tr><td>Domains</td><td>raw.githubusercontent.com, github.com, owasp.org, twitter.com, cve.org. None on the OFAC list in the MobSF check. demo.testfire.net is the cleartext URL, a public test site. F-13.</td></tr>
      <tr><td>E-mail</td><td>satishkumarpatnayak@live.com in string resources. Public developer contact, not a secret.</td></tr>
      <tr><td>Masked string</td><td>Looks like placeholder text. Not traced to a credential use.</td></tr>
      <tr><td>258E… WebSocket GUID</td><td>False positive. The standard public WebSocket GUID.</td></tr>
      <tr><td>OviC… string</td><td>Not confirmed as a credential.</td></tr>
      <tr><td>sha256/… pins</td><td>Certificate pin hashes. Public by design.</td></tr>
    </tbody>
  </table>
  <p class="eyebrow">1.3  ·  The finding that belongs to the scan</p>
  {finding(FINDINGS[0])}
</section>
"""

    # Findings index: 0 is F-01 already used. F-02 is index 1 ... 
    def block(indices: list[int]) -> str:
        return "\n".join(finding(FINDINGS[i]) for i in indices)

    part2_body = f"""
<section class="sec follow">
  <p class="eyebrow">2.1  ·  Step 3  ·  Decode</p>
  <h2>Three files carry this part.</h2>
  <p>The APK was decoded with Apktool 2.7.0. AndroidManifest.xml, network_security_config.xml and strings.xml were reviewed. The keyword search in strings.xml returned no hardcoded secrets in the filtered results, so the secrets in this app live in Java (F-20, F-21), not in resources.</p>
  {fig(4, "S-4", "Apktool decode", "")}
  {fig(5, "S-5", "Declared permissions", "")}
  {fig(6, "S-6", "Application components", "")}
  {fig(7, "S-7", "Keyword search in strings.xml", "No hardcoded secrets in the filtered results. The secrets are in code.")}
  {block([1, 2, 3, 4, 5, 6, 7, 8])}
</section>
"""

    part3_body = f"""
<section class="sec follow">
  <p class="eyebrow">3.1  ·  Step 4  ·  JADX</p>
  <h2>A miss is a result.</h2>
  <p>The decompiled sources were searched by keyword, then each hit was read in its class. AES/ECB, checkServerTrusted, addJavascriptInterface and token returned no results in the owasp package, so those weaknesses are absent here.</p>
  {fig(22, "S-22", "Searches with no results", "Absence of a hit is a result. Those four patterns are not in this package.")}
  {block(list(range(9, 22)))}
</section>
"""

    part4_body = """
<section class="sec follow" id="confirm">
  <p class="mark">MARK::confirm</p>
  <p class="eyebrow">4.1  ·  Step 5  ·  Confirmation</p>
  <h2>Every MobSF line got a verdict.</h2>
  <p>Confirmed items entered the register. The rest are recorded here so a reader can see they were considered and why they were left out.</p>
  <table>
    <thead><tr><th>MobSF item</th><th>Verdict</th><th>Note</th></tr></thead>
    <tbody>
      <tr><td>minSdk 19, debuggable, allowBackup</td><td>Confirmed</td><td>F-02, F-03, F-04</td></tr>
      <tr><td>Exported activity, receiver, service, provider</td><td>Confirmed</td><td>F-05 to F-08</td></tr>
      <tr><td>ProfileInstallReceiver exported</td><td>False positive</td><td>Guarded by android.permission.DUMP, not available to normal apps</td></tr>
      <tr><td>Cleartext and user certificates</td><td>Confirmed</td><td>F-09</td></tr>
      <tr><td>System certificates trusted</td><td>Not an issue</td><td>Normal Android behaviour</td></tr>
      <tr><td>Debug certificate</td><td>Confirmed</td><td>F-01</td></tr>
      <tr><td>Janus (v1 signature)</td><td>Conditional</td><td>v2 is also present. Limited to old Android versions. Not tested.</td></tr>
      <tr><td>Logging, raw SQL, WebView, MD5</td><td>Confirmed</td><td>Traced in source</td></tr>
      <tr><td>External storage, temp file, clipboard</td><td>Confirmed</td><td>Traced in source</td></tr>
      <tr><td>Hardcoded AWS and API-style keys</td><td>Confirmed</td><td>Validity not tested. The API value looks like a placeholder.</td></tr>
      <tr><td>QR HTML injection</td><td>Confirmed, manual</td><td>F-12. Not flagged by MobSF.</td></tr>
      <tr><td>WebSocket GUID 258EAFA5-…</td><td>False positive</td><td>Standard public WebSocket GUID</td></tr>
      <tr><td>sha256/… strings</td><td>Not secrets</td><td>Certificate pin hashes, public by design</td></tr>
      <tr><td>Root detection / su</td><td>Not a vulnerability</td><td>Anti-tamper behaviour</td></tr>
      <tr><td>E-mail in string resources</td><td>Not a secret</td><td>Public developer contact</td></tr>
      <tr><td>SSL pinning</td><td>Secure</td><td>Present for cve.org and referenced from traffic code</td></tr>
    </tbody>
  </table>
  <div class="metrics">
    <div class="metric"><b>7</b><span>Confirmed groups</span></div>
    <div class="metric"><b>2</b><span>False positives</span></div>
    <div class="metric"><b>1</b><span>Conditional</span></div>
    <div class="metric"><b>1</b><span>Secure control</span></div>
  </div>
  <div class="ar" dir="rtl"><p>كل نتيجة في MobSF اتفحصت في الكود أو الـ manifest. اللي اتأكد دخل التقرير. ProfileInstallReceiver محمي بـ DUMP، والـ UUID بتاع WebSocket مش سر. الاتنين false positive واتشالوا. Janus ملاحظة مشروطة ومتجربةتش.</p></div>
</section>
<section class="sec" id="fix">
  <p class="mark">MARK::fix</p>
  <p class="eyebrow">4.2  ·  Step 6  ·  Remediation</p>
  <h2>Five moves. The first four close all 22.</h2>
  <p>Priority 5 is the re-test. The finding-to-priority mapping is part of the review. “Done when” is the check a second pass should be able to show.</p>
  <div class="prio"><div class="n">1</div><div>
    <h3>Close the open components, and stop concatenating SQL.</h3>
    <p>Other apps on the same device are the shortest path to the PIN table, the invoice action and the hardcoded toast. Do this before polishing crypto.</p>
    <div class="ids"><a href="#F-05">F-05</a><a href="#F-06">F-06</a><a href="#F-07">F-07</a><a href="#F-08">F-08</a><a href="#F-10">F-10</a><a href="#F-14">F-14</a></div>
    <p class="muted">Done when the four components are not exported (or require a signature permission), and both SQL statements use placeholders.</p>
  </div></div>
  <div class="prio"><div class="n">2</div><div>
    <h3>Take secrets out of the APK, the disk and the logs.</h3>
    <p>Storage, clipboard, MD5 and the hardcoded keys are one problem: the app treats secrets as ordinary strings. If any cloud key was ever real, rotate it. This review did not prove that they are real.</p>
    <div class="ids"><a href="#F-15">F-15</a><a href="#F-16">F-16</a><a href="#F-17">F-17</a><a href="#F-18">F-18</a><a href="#F-19">F-19</a><a href="#F-20">F-20</a><a href="#F-21">F-21</a><a href="#F-22">F-22</a></div>
    <p class="muted">Done when a JADX search for the password, key and log patterns returns no secret interpolated into storage, a toast, or a log line.</p>
  </div></div>
  <div class="prio"><div class="n">3</div><div>
    <h3>HTTPS only. Harden the WebView.</h3>
    <p>Cleartext in the base config and the HTTP call are the same decision. The WebView findings are the place user-controlled text becomes code or a file read.</p>
    <div class="ids"><a href="#F-09">F-09</a><a href="#F-11">F-11</a><a href="#F-12">F-12</a><a href="#F-13">F-13</a></div>
    <p class="muted">Done when cleartext is false, user trust anchors are gone, file access flags are false, and scanned text is encoded.</p>
  </div></div>
  <div class="prio"><div class="n">4</div><div>
    <h3>Ship a release build.</h3>
    <p>Debug certificate, debuggable, open backup and minSdk 19 are build choices. They make every finding above easier to inspect.</p>
    <div class="ids"><a href="#F-01">F-01</a><a href="#F-02">F-02</a><a href="#F-03">F-03</a><a href="#F-04">F-04</a></div>
    <p class="muted">Done when the signer is a release key, debuggable is off, backup is off or ruled, and minSdk is at least 29.</p>
  </div></div>
  <div class="prio"><div class="n">5</div><div>
    <h3>Rebuild, rescan, and repeat the JADX checks.</h3>
    <p>Run MobSF again and repeat the keyword searches from Part 3, including the four searches that correctly returned nothing. A clean rescan is the evidence that priorities 1–4 held.</p>
    <p class="muted">Done when the new score is explained, and F-01 to F-22 no longer match the rebuilt APK.</p>
  </div></div>
</section>
<section class="sec follow" id="checklist">
  <p class="eyebrow">4.3  ·  Requirements checklist</p>
  <h2>Each required step is visible in this file.</h2>
  <div class="check"><span class="box">01</span><div><b>Prepare.</b> APK copied and SHA-256 recorded with sha256sum.</div><span>Step 1 · Fig 01</span></div>
  <div class="check"><span class="box">02</span><div><b>MobSF scan.</b> Score, permissions, manifest, code, secrets and certificate reviewed. PDF downloaded.</div><span>Step 2 · Fig 02</span></div>
  <div class="check"><span class="box">03</span><div><b>Apktool decode.</b> Exported components, debuggable, allowBackup, network config and strings.xml checked.</div><span>Step 3 · Fig 04–21</span></div>
  <div class="check"><span class="box">04</span><div><b>JADX review.</b> Search for password, http://, MD5, rawQuery, Log, and the negative terms.</div><span>Step 4 · Fig 22–42</span></div>
  <div class="check"><span class="box">05</span><div><b>Confirm.</b> Every MobSF finding checked. Two false positives dropped.</div><span>Step 5</span></div>
  <div class="check"><span class="box">06</span><div><b>Report.</b> Severity, location, screenshot and fix for each finding. Secrets masked.</div><span>F-01–F-22</span></div>
</section>
<section class="sec" id="appendix">
  <p class="mark">MARK::appendix</p>
  <p class="eyebrow">4.4  ·  Appendix</p>
  <h2>Searches behind the findings, and behind the misses.</h2>
  <p>aapt and JADX output that supports the SDK numbers, the permission use, and the keyword passes. PIN values in the database capture are masked.</p>
  """ + "\n".join([
        fig(43, "APX-43", "aapt: minSdk 19, targetSdk 33", ""),
        fig(44, "APX-44", "Permission usage", ""),
        fig(45, "APX-45", "Intent and component-launch search", ""),
        fig(46, "APX-46", "User-input search", ""),
        fig(47, "APX-47", "SQL and database search. PIN values masked.", ""),
        fig(48, "APX-48", "Password and secret search", ""),
        fig(49, "APX-49", "WebView search", ""),
        fig(50, "APX-50", "Cryptography search. Output truncated by head -25.", ""),
    ]) + """
</section>
"""

    back = """
<section class="back" id="close">
  <div class="frame"></div>
  <p class="eyebrow" style="color:#e6c48a">Limits of this review</p>
  <h2>Static, masked, and ready to hand in.</h2>
  <p>Nothing was executed. Key validity, backup extraction and the Janus condition were not tested. Severity is this review’s, not the MobSF tally. The original MobSF PDF is a separate 12-page file from 10 Dec 2026, score 39/100, and it prints possible secrets unmasked.</p>
  <p class="fine">SHA-256  3e6f6b538b82874dd94c0d8cdadd69ba54d49b59d2c7eb055073892e8a4fc0e0</p>
  <p class="fine">PACKAGE  owasp.sat.agoat   ·   AndroGoat.apk 1.0   ·   MobSF 4.7.2   ·   Apktool 2.7.0</p>
  <p class="fine" style="margin-top:10mm">ANDROGOAT-SA  ·  PREMIER EDITION  ·  22 FINDINGS  ·  50 EXHIBITS</p>
</section>
"""

    cover = """
<section class="cover">
  <div class="frame"></div>
  <div class="cover-top"><span>CASE FILE  ·  ANDROGOAT-SA</span><span>12 DEC 2026</span></div>
  <p class="eyebrow" style="margin-top:28mm;color:#e6c48a">Android static analysis  ·  Final report</p>
  <h1><span>Andro</span><span>Goat</span></h1>
  <p class="sub">Insecure App (Kotlin). Hash it, scan it, decode it, read the code, then keep only what the code confirms.</p>
  <hr class="rule">
  <div class="cover-grid">
    <div>
      <div class="stats">
        <div class="stat"><b>22</b><span>FINDINGS</span></div>
        <div class="stat"><b>16</b><span>HIGH</span></div>
        <div class="stat"><b>06</b><span>MEDIUM</span></div>
        <div class="stat"><b>50</b><span>EXHIBITS</span></div>
      </div>
      <p class="fine" style="margin-top:6mm">owasp.sat.agoat  ·  minSdk 19  ·  targetSdk 33  ·  6.77 MB<br>MobSF 4.7.2  ·  Apktool 2.7.0  ·  JADX  ·  static only</p>
    </div>
    <div class="ringwrap">
      <div class="ring"><i>39</i></div>
      <small>SCORE / 100<br>GRADE C  ·  HIGH RISK</small>
    </div>
  </div>
  <p class="hashline"><b>SHA-256</b>&nbsp;&nbsp;3e6f6b538b82874dd94c0d8cdadd69ba54d49b59d2c7eb055073892e8a4fc0e0</p>
</section>
"""
    return cover + toc + verdict + themes + method + register + crosswalk + surface + p1 + part1_body + p2 + part2_body + p3 + part3_body + p4 + part4_body + back


def html(pages: dict[str, str]) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AndroGoat Static Analysis — Premier Edition</title>
<style>{CSS}</style>
</head>
<body>
{body(pages)}
</body>
</html>
"""


def print_pdf(html_path: Path, pdf_path: Path) -> None:
    if pdf_path.exists():
        pdf_path.unlink()
    url = html_path.resolve().as_uri()
    subprocess.run(
        [CHROME, "--headless", "--disable-gpu", "--no-pdf-header-footer",
         f"--print-to-pdf={pdf_path}", url],
        check=True,
    )


def locate(pdf: Path) -> dict[str, str]:
    doc = fitz.open(pdf)
    want = {
        "verdict": "MARK::verdict",
        "themes": "MARK::themes",
        "method": "MARK::method",
        "register": "MARK::register",
        "crosswalk": "MARK::crosswalk",
        "surface": "MARK::surface",
        "part1": "PART 01",
        "part2": "PART 02",
        "part3": "PART 03",
        "part4": "PART 04",
        "appendix": "MARK::appendix",
    }
    # PART 01 also appears in headers? Headers say FINAL REPORT, not PART.
    # Divider has "PART 01". But "PART 01" might match later? Only divider.
    found: dict[str, str] = {}
    for i, page in enumerate(doc):
        text = page.get_text()
        for key, needle in want.items():
            if key not in found and needle in text:
                # part markers: the divider page contains "PART 0N" once.
                # Avoid matching contents if contents includes PART? Contents uses "01" not "PART 01".
                found[key] = str(i + 1)
    print("pages", doc.page_count)
    print("located", found)
    doc.close()
    return found


def add_outline(pdf: Path, pages: dict[str, str]) -> None:
    doc = fitz.open(pdf)
    def p(key: str, default: int = 1) -> int:
        try:
            return int(pages.get(key, default))
        except ValueError:
            return default
    toc = [
        [1, "Cover", 1],
        [1, "Contents", 2],
        [1, "Verdict", p("verdict")],
        [1, "What matters most", p("themes")],
        [1, "Scope and method", p("method")],
        [1, "Findings register", p("register")],
        [1, "Control crosswalk", p("crosswalk")],
        [1, "Attack surface", p("surface")],
        [1, "Part 1 — MobSF", p("part1")],
        [2, "F-01 Debug certificate", p("part1")],
        [1, "Part 2 — Apktool", p("part2")],
        [1, "Part 3 — JADX", p("part3")],
        [1, "Part 4 — Confirm and fix", p("part4")],
        [1, "Appendix", p("appendix")],
    ]
    doc.set_toc(toc)
    doc.set_metadata({
        "title": "AndroGoat Static Analysis — Premier Edition",
        "author": "Static analysis report",
        "subject": "AndroGoat insecure app, static review, 22 confirmed findings",
        "keywords": "AndroGoat, MobSF, Apktool, JADX, static analysis",
    })
    tmp = pdf.with_suffix(".toc.pdf")
    doc.save(tmp, garbage=4, deflate=True)
    doc.close()
    shutil.move(tmp, pdf)


def main() -> None:
    prepare_figs()
    html_path = ROOT / "report.html"
    html_path.write_text(html({}), encoding="utf-8")
    print_pdf(html_path, PDF_TMP)
    pages = locate(PDF_TMP)
    html_path.write_text(html(pages), encoding="utf-8")
    print_pdf(html_path, PDF_FINAL)
    # page numbers shift by zero if TOC digits don't reflow pages. Re-locate to be sure.
    pages2 = locate(PDF_FINAL)
    if pages2 != pages:
        print("refit", pages2)
        html_path.write_text(html(pages2), encoding="utf-8")
        print_pdf(html_path, PDF_FINAL)
        pages2 = locate(PDF_FINAL)
    add_outline(PDF_FINAL, pages2)
    print("wrote", PDF_FINAL, PDF_FINAL.stat().st_size)


if __name__ == "__main__":
    main()
