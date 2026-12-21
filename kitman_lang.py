"""
Interface language for Kitman (English / Arabic).

Strings in the UI go through _(). English is the source text; the Arabic table
below maps each English string to its translation. Anything missing from the
table just shows in English, so a forgotten string never breaks the app.

Placeholders in braces ({value}, {n} ...) are filled in with .format() after
translating, so keep them unchanged in the Arabic text.

Tk draws every label left-to-right, so in the Arabic text a full stop or colon
at the end of a line, or a closing bracket, would land on the wrong side. The
Arabic strings leave those out on purpose (a dash replaces end brackets).
"""
import sys

_lang = "en"
RLM = "‏"          # keeps punctuation on the correct side of Arabic text


def resolve(cfg):
    """'ar' / 'en' from the settings; empty means follow the Windows display language."""
    lang = str((cfg or {}).get("ui_lang", "")).lower()
    if lang in ("ar", "en"):
        return lang
    if sys.platform.startswith("win"):
        try:
            import ctypes
            return "ar" if (ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF) == 0x01 else "en"
        except Exception:
            pass
    return "en"


def set_lang(lang):
    global _lang
    _lang = "ar" if lang == "ar" else "en"


def current():
    return _lang


def _(text):
    if _lang != "ar" or not isinstance(text, str):
        return text
    return AR.get(text, text)


AR = {
    # ---- header / tabs -----------------------------------------------------
    "   Hide sensitive data before you share it": "   أخفِ بياناتك الحساسة قبل ما تشاركها",
    "  1  Mask  ": "  1  إخفاء  ",
    "  2  Unmask  ": "  2  إرجاع  ",
    "  3  Mapping table  ": "  3  جدول الإخفاء  ",
    "  4  Settings  ": "  4  الإعدادات  ",

    # ---- mask tab ----------------------------------------------------------
    "📂  Open file": "📂  فتح ملف",
    "📋  Clipboard image → Text": "📋  صورة من الحافظة ← نص",
    "💾  Export masked file": "💾  تصدير الملف المخفي",
    "MASK  ➜": "إخفاء  ➜",
    "ORIGINAL  (real data)": "الأصل - البيانات الحقيقية",
    "SAFE TEXT  (share this with anyone)": "النص الآمن - شاركه مع أي أحد",
    "🔍  Search…": "🔍  بحث",
    "Colors:": "الألوان",
    "AI": "AI",
    "= found by AI": "= لقاه الذكاء الاصطناعي",
    "Sync scrolling (left ⇅ right)": "تمرير متزامن - يسار ⇅ يمين",
    "Live update": "تحديث مباشر",
    "Clipboard has no text.": "الحافظة ما فيها نص",
    "Text size: {n}": "حجم النص: {n}",
    "Cut": "قص",
    "Copy": "نسخ",
    "Paste": "لصق",
    "Select all": "تحديد الكل",
    "Undo": "تراجع",
    "✔ Copied to clipboard.": "✔ انتسخ للحافظة",
    "✔ Pasted below the existing text.": "✔ انلصق تحت النص الموجود",
    "Sync scrolling ON.": "التمرير المتزامن شغّال",
    "Sync scrolling OFF.": "التمرير المتزامن متوقف",
    "Live update ON - results update while you type or paste.":
        "التحديث المباشر شغّال - النتيجة تتحدث وأنت تكتب أو تلصق",
    "Live update OFF - press MASK / UNMASK (or Ctrl+Enter).":
        "التحديث المباشر متوقف - اضغط إخفاء / إرجاع (أو Ctrl+Enter)",
    "Text is large - live preview paused. Press MASK (Ctrl+Enter).":
        "النص كبير - توقفت المعاينة المباشرة. اضغط إخفاء (Ctrl+Enter)",
    "Text is large - live update paused. Press UNMASK (Ctrl+Enter).":
        "النص كبير - توقف التحديث المباشر. اضغط إرجاع (Ctrl+Enter)",
    "✔ Masked  →  nothing sensitive found": "✔ تم الإخفاء  ←  ما فيه شي حساس",
    "✔ Masked  →  {details}": "✔ تم الإخفاء  ←  {details}",
    "{lines} lines  •  {n} highlighted": "{lines} سطر  •  {n} مظلّل",
    "{lines} lines  •  coloring off (large text)": "{lines} سطر  •  التلوين متوقف - نص كبير",
    "{lines} lines  •  {items} items (coloring off)": "{lines} سطر  •  {items} عنصر - التلوين متوقف",
    "Clipboard button is on: copy text anywhere and a Kitman button appears.   "
    "Closing this window keeps it running next to the clock.":
        "زر الحافظة شغّال: انسخ نص من أي مكان ويطلع لك زر كتمان.   لو قفلت النافذة يظل شغّال جنب الساعة",
    "Clipboard button is off: {error}": "زر الحافظة متوقف: {error}",

    # mask stats (after "Masked ->")
    "secrets": "أسرار",
    "emails": "إيميلات",
    "users": "مستخدمين",
    "domains": "نطاقات",
    "hosts": "أجهزة",
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "mac": "MAC",
    "persons": "أشخاص",
    "keywords": "كلمات",
    "leaks_fixed": "تسريبات انسدّت",
    "pii": "بيانات شخصية",

    # colour legend
    "Public IP (kept)": "IP عام - يبقى",
    "Keyword": "كلمة مفتاحية",
    "Host": "جهاز",
    "User / Email": "مستخدم / إيميل",
    "Person": "شخص",
    "Domain": "نطاق",
    "IP / MAC": "IP / MAC",
    "Organization": "جهة",
    "ID / account / phone": "هوية / حساب / جوال",
    "Secret (deleted)": "سر - محذوف",

    # right-click menu
    "🔒  Hide  “{value}”": "🔒  أخفِ  “{value}”",
    "👁  Do not hide  “{value}”": "👁  لا تخفي  “{value}”",
    "Always  (saved in Settings)": "دائمًا - ينحفظ في الإعدادات",
    "Only this time": "هالمرة بس",
    "🧑  Teach as full name:  “{name}”": "🧑  اعتبره اسم كامل:  “{name}”",
    "Select the full name first (drag over it), then choose this.":
        "حدّد الاسم الكامل أول (اسحب عليه)، بعدين اختر هذا",
    "🔒 “{value}” will always be hidden (added to Settings).": "🔒 “{value}” بينخفي دائمًا (انضاف للإعدادات)",
    "🔒 “{value}” hidden for this session only.": "🔒 “{value}” انخفى لهالجلسة بس",
    "👁 “{value}” will never be hidden (saved in Settings).": "👁 “{value}” ما راح ينخفي أبدًا (انحفظ في الإعدادات)",
    "👁 “{value}” will stay visible this session.": "👁 “{value}” بيظل ظاهر لهالجلسة",
    "🧑 Learned full name: “{name}” (will hide as one person everywhere).":
        "🧑 تعلّمت الاسم الكامل: “{name}” (بينخفي كشخص واحد في كل مكان)",

    # files / OCR
    "Open file": "فتح ملف",
    "Opened {name}  •  review the safe text, then 'Export masked file' to get the same file with the values replaced.":
        "انفتح {name}  •  راجع النص الآمن، بعدين اضغط 'تصدير الملف المخفي' عشان تاخذ نفس الملف والقيم متبدّلة",
    "Could not read the file:\n{error}": "ما قدرت أقرا الملف\n{error}",
    "Missing library for this file type:\n{error}\n\nInstall: pip install python-docx openpyxl python-pptx pymupdf":
        "فيه مكتبة ناقصة لهالنوع من الملفات\n{error}\n\nنصّبها: pip install python-docx openpyxl python-pptx pymupdf",
    "OCR": "قراءة الصورة",
    "Running OCR locally...": "أقرا الصورة محليًا",
    "OCR failed:\n{error}\n\nIs Tesseract installed? (Settings -> Tesseract path)":
        "ما قدرت أقرا الصورة\n{error}\n\nهل Tesseract منصّب؟ - الإعدادات ← مسار Tesseract",
    "Install: pip install pillow pytesseract\nand install Tesseract OCR.":
        "نصّب: pip install pillow pytesseract\nونصّب برنامج Tesseract OCR",
    "Install: pip install pillow pytesseract": "نصّب: pip install pillow pytesseract",
    "No image in clipboard.": "ما فيه صورة في الحافظة",
    "OCR done - added below. ⚠ Review the text (OCR can misread IPs) before sending.":
        "خلصت قراءة الصورة - انضاف النص تحت. ⚠ راجع النص قبل الإرسال (ممكن تنقرا عناوين IP غلط)",
    "OCR done. ⚠ Review the text (OCR can misread IPs) before sending.":
        "خلصت قراءة الصورة. ⚠ راجع النص قبل الإرسال (ممكن تنقرا عناوين IP غلط)",
    "Export": "تصدير",
    "Exporting... (big PDFs can take a few seconds)": "أصدّر... - ملفات PDF الكبيرة تاخذ كم ثانية",
    "Choose a different name - the original file must not be overwritten.":
        "اختر اسم ثاني - ما ينفع تكتب فوق الملف الأصلي",
    "The AI is still checking the text.\nExport now anyway? (Wait a moment for full coverage.)":
        "الذكاء الاصطناعي لسه يفحص النص\nتصدّر الحين؟ - انتظر شوي عشان يكتمل الفحص",
    "Missing library:\n{error}\n\nInstall: pip install python-docx openpyxl python-pptx pymupdf":
        "فيه مكتبة ناقصة\n{error}\n\nنصّبها: pip install python-docx openpyxl python-pptx pymupdf",
    "Export failed:\n{error}": "فشل التصدير\n{error}",
    "Export - check needed": "تصدير - يحتاج مراجعة",
    "Export done": "خلص التصدير",
    "✔ Exported {name}": "✔ تصدّر {name}",

    # local AI
    "🤖 AI: off": "🤖 الذكاء الاصطناعي: متوقف",
    "🤖 AI off: {reason}": "🤖 الذكاء الاصطناعي متوقف: {reason}",
    "🤖 AI: text too large - skipped": "🤖 الذكاء الاصطناعي: النص كبير - تجاوزته",
    "🤖 AI: loading model (first time only)…": "🤖 الذكاء الاصطناعي: يحمّل النموذج (أول مرة بس)",
    "🤖 AI: checking {n} line(s)…": "🤖 الذكاء الاصطناعي: يفحص {n} سطر",
    "🤖 AI: ✔ checked": "🤖 الذكاء الاصطناعي: ✔ انفحص",
    "  •  +{n} more hidden": "  •  +{n} انخفت زيادة",
    "  •  {n} name form(s) linked": "  •  {n} صيغة اسم انربطت",
    "libraries missing - run: pip install onnxruntime tokenizers numpy":
        "مكتبات ناقصة - نفّذ: pip install onnxruntime tokenizers numpy",
    "optional - no model in models\\ner": "اختياري - ما فيه نموذج في models\\ner",

    # unmask tab
    "AI ANSWER  (with fake values)": "الرد - فيه القيم البديلة",
    "REAL ANSWER  (restored)": "الرد الحقيقي - بعد الإرجاع",
    "Paste the AI reply on the left - the real answer appears on the right.":
        "الصق الرد يسار - والرد الحقيقي يطلع يمين",
    "UNMASK  ➜": "إرجاع  ➜",
    "✔ Restored {n} value(s).": "✔ رجعت {n} قيمة",

    # mapping tab
    "{n} entries  •  {where}": "{n} عنصر  •  {where}",
    "shared with the clipboard button  •  kept between runs, sealed for your Windows user":
        "مشترك مع زر الحافظة  •  محفوظ بين المرات ومقفول لحسابك في ويندوز",
    "kept in memory until you close the app": "محفوظ في الذاكرة لين تقفل البرنامج",
    "Placeholder (shared)": "الرمز البديل - اللي تشاركه",
    "Real value": "القيمة الحقيقية",
    "Type": "النوع",
    "IPv4": "IPv4",
    "IPv6": "IPv6",
    "MAC": "MAC",
    "Place": "مكان",
    "ID number": "رقم هوية",
    "Phone": "جوال",
    "Account / IBAN / ID": "حساب / آيبان / معرّف",
    "Card": "بطاقة",
    "User": "مستخدم",
    "Clear session": "مسح الجلسة",
    "Load": "تحميل",
    "🔒  Save (encrypted)": "🔒  حفظ - مشفّر",
    "Password": "كلمة المرور",
    "Password to encrypt the mapping file:": "كلمة مرور لتشفير ملف الجدول",
    "Repeat password:": "أعد كلمة المرور",
    "Mapping file password:": "كلمة مرور ملف الجدول",
    "Save": "حفظ",
    "Passwords do not match.": "كلمتا المرور مو متطابقتين",
    "Install once: pip install cryptography\n(the mapping is never saved unencrypted)":
        "نصّب مرة وحدة: pip install cryptography\n(الجدول ما ينحفظ أبدًا بدون تشفير)",
    "Install once: pip install cryptography": "نصّب مرة وحدة: pip install cryptography",
    "Wrong password or damaged file.": "كلمة المرور غلط أو الملف تالف",
    "✔ Encrypted mapping saved: {path}": "✔ انحفظ الجدول مشفّر: {path}",
    "✔ Mapping loaded.": "✔ انحمّل الجدول",
    "Clear": "مسح",
    "Delete the current mapping?\nThis also clears it for the clipboard button.":
        "تمسح الجدول الحالي؟\nبينمسح بعد من زر الحافظة",
    "Mapping cleared.": "انمسح الجدول",

    # settings tab - lists
    "Lists are saved automatically.  Import a txt / csv file to add many values at once "
    "(IPs, domains, names and words are sorted automatically).":
        "القوائم تنحفظ تلقائيًا.  استورد ملف txt / csv عشان تضيف قيم كثيرة مرة وحدة (عناوين IP والنطاقات والأسماء والكلمات تنفرز تلقائيًا)",
    "Type a value and press Enter to add it  •  double-click to edit  •  Del to remove  •  saved automatically":
        "اكتب القيمة واضغط Enter لإضافتها  •  دبل كليك للتعديل  •  Del للحذف  •  تنحفظ تلقائيًا",
    "📤  Export lists": "📤  تصدير القوائم",
    "📥  Import from file": "📥  استيراد من ملف",
    "Domain keywords": "كلمات النطاق",
    "Any domain / host containing it is hidden fully": "أي نطاق أو جهاز فيه هالكلمة ينخفي كامل",
    "Other internal domains": "نطاقات داخلية ثانية",
    "Public IP ranges": "نطاقات IP العامة",
    "Your own ranges, e.g. 203.0.113.0/24": "نطاقاتك، مثل 203.0.113.0/24",
    "IDs and phone numbers": "الهويات والجوالات",
    "ID, account or phone numbers that are always hidden": "أرقام هوية أو حساب أو جوال تنخفي دائمًا",
    "Internal domains": "النطاقات الداخلية",
    ".local / .corp / .lan are automatic": ".local / .corp / .lan تنخفي تلقائيًا",
    "Org public IP ranges (CIDR)": "نطاقات IP العامة لجهتك - CIDR",
    "IP ranges": "نطاقات IP",
    "e.g. 203.0.113.0/24  •  private ranges are automatic": "مثل 203.0.113.0/24  •  النطاقات الخاصة تلقائية",
    "Person names": "أسماء الأشخاص",
    "Full name - Arabic or English": "الاسم الكامل - عربي أو إنجليزي",
    "Other keywords": "كلمات ثانية",
    "Systems, projects, secret words, NetBIOS name": "أنظمة، مشاريع، كلمات سرية، اسم NetBIOS",
    "Organization identity": "هوية الجهة",
    "Names, branches, cities that point to your organization": "أسماء وفروع ومدن تدل على جهتك",
    "Never hide": "لا تخفي أبدًا",
    "Values that must stay visible (from 'Do not hide → Always')":
        "قيم لازم تظل ظاهرة - من 'لا تخفي ← دائمًا'",
    "📄  Import file into this list…": "📄  استيراد ملف لهالقائمة",
    "+  Add new item": "+  إضافة عنصر",
    "+ Add": "+ إضافة",
    "✎  Edit": "✎  تعديل",
    "✎  Edit this one": "✎  عدّل هذا",
    "✕  Remove": "✕  حذف",
    "✕  Remove {n} selected": "✕  حذف {n} محدد",
    "Value": "القيمة",
    "{n} item(s)   •   type to search   •   double-click to edit   •   drag / Shift / Ctrl to select many   •   Del to remove":
        "{n} عنصر   •   اكتب للبحث   •   دبل كليك للتعديل   •   اسحب أو Shift / Ctrl لتحديد أكثر   •   Del للحذف",
    "{shown} of {total} match   •   press Enter to add it": "{shown} من {total} مطابق   •   اضغط Enter عشان تضيفه",
    "no match   •   press Enter to add it": "ما فيه تطابق   •   اضغط Enter عشان تضيفه",
    "Empty value ignored (use right-click → Remove to delete).": "القيمة فاضية فتجاهلتها (للحذف: كليك يمين ← حذف)",
    "'{value}' is not valid here.": "'{value}' ما تنفع هنا",
    "'{value}' is already in {list}.": "'{value}' موجودة أصلًا في {list}",
    "✔ Added '{value}' to {list}.": "✔ انضافت '{value}' إلى {list}",
    "✔ Changed '{old}' → '{new}'.": "✔ تغيّرت '{old}' ← '{new}'",
    "Confirm remove": "تأكيد الحذف",
    "Remove  '{value}'  from {list}?": "تحذف  '{value}'  من {list}؟",
    "Remove {n} selected item(s) from {list}?": "تحذف {n} عنصر محدد من {list}؟",
    "Removed {n} item(s) from {list}.": "انحذف {n} عنصر من {list}",
    "Import list file": "استيراد ملف قائمة",
    "Import": "استيراد",
    "Import lists": "استيراد القوائم",
    "Missing library:\n{error}": "فيه مكتبة ناقصة\n{error}",
    "Nothing new to add - every value is already in your lists.": "ما فيه شي جديد - كل القيم موجودة أصلًا في قوائمك",
    "✔ Imported {n} value(s) from {name}.": "✔ استوردت {n} قيمة من {name}",
    "Export lists": "تصدير القوائم",
    "Could not save:\n{error}": "ما قدرت أحفظ\n{error}",
    "✔ Lists exported to {path}   (⚠ it contains your sensitive values - keep it safe)":
        "✔ تصدّرت القوائم إلى {path} - ⚠ فيها قيمك الحساسة - احفظها بمكان آمن",

    # settings tab - options
    "Mask private IPv4": "إخفاء IPv4 الخاصة",
    "Mask ALL IPv4 (incl. public)": "إخفاء كل IPv4 - حتى العامة",
    "Mask internal IPv6": "إخفاء IPv6 الداخلية",
    "Mask MAC addresses": "إخفاء عناوين MAC",
    "Mask device / host names": "إخفاء أسماء الأجهزة",
    "Mask internal emails": "إخفاء الإيميلات الداخلية",
    "Mask usernames in logs": "إخفاء المستخدمين في السجلات",
    "Auto-detect person names": "كشف الأسماء تلقائيًا",
    "Hide first / last name alone": "إخفاء جزء الاسم لحاله",
    "Delete passwords / keys / tokens": "حذف كلمات المرور",
    "Mask IDs / IBAN / phone / card": "إخفاء الهوية والجوال والآيبان",
    "🤖 Local AI double-check": "🤖 فحص إضافي بالذكاء الاصطناعي",
    "Remember mapping (shared, sealed)": "حفظ جدول الإخفاء",
    "IP style:": "شكل الـ IP",
    "Same subnet together (A.A.A.A, A.A.A.B)": "الشبكة مع بعض - A.A.A.A, A.A.A.B",
    "Every IP separate (A.A.A.A, A.A.B.A)": "كل IP لحاله - A.A.A.A, A.A.B.A",
    "AI hides:": "الذكاء الاصطناعي يخفي",
    "People + orgs/places related to my organization": "الأشخاص + ما يخص جهتي",
    "People + ALL organizations and places": "الأشخاص + كل الجهات",
    "OCR languages:": "لغات OCR",
    "Tesseract path:": "مسار Tesseract",
    "💾  Save options": "💾  حفظ الخيارات",
    "Settings": "الإعدادات",
    "✔ Settings saved. (Lists are saved automatically • existing mapping kept)":
        "✔ انحفظت الإعدادات. - القوائم تنحفظ تلقائيًا • الجدول الحالي باقي",

    # network lock
    "🛡 Network lock:": "🛡 قفل الشبكة",
    "🔒  Lock network (firewall)": "🔒  قفل الشبكة - جدار الحماية",
    "Test the lock": "اختبار القفل",
    "Network lock": "قفل الشبكة",
    "Windows only": "ويندوز بس",
    "✔ Windows Firewall blocks this app and Tesseract (in + out)":
        "✔ جدار حماية ويندوز يمنع البرنامج و Tesseract - دخول + خروج",
    "✖ Not locked: {names}": "✖ مو مقفول: {names}",
    "Creating firewall rules… approve the Windows prompt.": "أسوّي قواعد جدار الحماية… وافق على رسالة ويندوز",
    "Windows did not allow it (admin approval needed).": "ويندوز ما سمح (يحتاج موافقة المدير)",
    "You are running the Python version (not the .exe).\n\nLocking will block ALL Python programs on this PC "
    "from the network (pip install won't work until you remove the rule).\n\nContinue?":
        "أنت مشغّل نسخة بايثون (مو ملف exe)\n\nالقفل بيمنع كل برامج بايثون في هالجهاز من الشبكة (pip install ما بيشتغل لين تشيل القاعدة)\n\nتكمل؟",
    "This tries ONE connection to 192.0.2.1 - an address reserved for tests that doesn't exist on the internet, "
    "so nothing leaves your PC.\nIf the firewall lock works, Windows blocks it.\n\nRun the test?":
        "هذا يجرّب اتصال واحد إلى 192.0.2.1 - عنوان مخصص للاختبار وما له وجود على الإنترنت، فما يطلع شي من جهازك\nلو القفل شغّال، ويندوز بيمنعه\n\nتسوي الاختبار؟",
    "✔ Blocked - this app cannot reach the network.": "✔ انمنع - البرنامج ما يقدر يوصل للشبكة",
    "✖ NOT blocked - the connection went through.\nUse 'Lock network' (needs admin approval).":
        "✖ ما انمنع - الاتصال مشى\nاستخدم 'قفل الشبكة' (يحتاج موافقة المدير)",
    "⚠ Network monitor unavailable (pip install psutil).": "⚠ مراقبة الشبكة مو متاحة (pip install psutil)",
    "Network activity blocked": "انمنع نشاط شبكة",
    "A network connection was detected and the app is closing to protect your data:\n\n{details}":
        "انكشف اتصال بالشبكة، والبرنامج بيقفل عشان يحمي بياناتك\n\n{details}",
    "Kitman - network lock": "كتمان - قفل الشبكة",
    "Kitman - network lock required": "كتمان - قفل الشبكة مطلوب",
    "🛡 Network lock confirmed - this app cannot reach the network.": "🛡 القفل مؤكد - البرنامج ما يقدر يوصل للشبكة",
    "The network lock was not created, so Kitman will close.\nRun it again and approve the Windows prompt.":
        "ما انسوّى قفل الشبكة، فكتمان بيقفل\nشغّله مرة ثانية ووافق على رسالة ويندوز",
    "Kitman cannot run without the network lock. It will close now.": "كتمان ما يشتغل بدون قفل الشبكة. بيقفل الحين",
    "The firewall lock was removed while Kitman was running.\nThe app is closing to protect your data.":
        "انشال قفل جدار الحماية وكتمان شغّال\nالبرنامج بيقفل عشان يحمي بياناتك",
    "Strict mode: Kitman only runs while Windows Firewall blocks it from the network.\n\n"
    "Not blocked yet: {names}\n\nCreate the lock now? (Windows will ask for admin approval once.)":
        "الوضع الصارم: كتمان يشتغل بس لما جدار حماية ويندوز يمنعه من الشبكة\n\nمو ممنوع للحين: {names}\n\nتسوي القفل الحين؟ - ويندوز بيطلب موافقة المدير مرة وحدة",

    # exit / language
    "Exit": "خروج",
    "The mapping table will be lost when you close.\nSave it encrypted first?":
        "جدول الإخفاء بيضيع لو قفلت\nتحفظه مشفّر أول؟",
    "Language": "اللغة",
    "Switching the language restarts the window.\nThe text in the boxes will be cleared - the mapping stays.\n\nContinue?":
        "تغيير اللغة يعيد تشغيل النافذة\nالنص اللي في الخانات بينمسح - الجدول يظل\n\nتكمل؟",
    "Host / device": "جهاز / سيرفر",
    "User / account": "مستخدم / حساب",
    "Domain keyword (hide anything containing it)": "كلمة نطاق (يخفي أي شي فيه هالكلمة)",
    "Internal domain": "نطاق داخلي",
    "IP address": "عنوان IP",
    "Host / device names": "أسماء الأجهزة والسيرفرات",
    "Usernames / accounts": "أسماء المستخدمين والحسابات",
    "ID / account / phone numbers": "أرقام الهوية والحسابات والجوالات",
    "Servers or devices the rules miss": "أجهزة أو سيرفرات ما يلقطها البرنامج لحاله",
    "Hidden anywhere they appear": "تنخفي وين ما طلعت",
    "Numbers that must always be hidden": "أرقام لازم تنخفي دايماً",
}
