# נוהל ניהול מערכת ותשתית SecOps במערכת Aurora IR

| שדה | פרטים |
| :--- | :--- |
| **שם המסמך** | נוהל פריסה, תצורה, אבטחה והתאמה ארגונית — Aurora Incident Response |
| **מזהה נוהל** | `SOP-ADM-AUR-03` |
| **גרסת מערכת** | `Aurora IR v2.5.0 (RBAC + Custom Roles + Local AI + 4 Themes)` |
| **קהל יעד** | מנהלי מערכת (System / SecOps Admins) ומובילי תשתית הגנת סייבר *(להנחיות ניהול תיק שוטף ראו `SOP-CASE-AUR-02`)* |
| **סיווג ותחולה** | התקנה, שיתוף קבצים ללא נעילה, תאימות AV/EDR, חיבור AI מקומי, MISP/VT וסטודיו התאמה אישית |

---

## 1. ארכיטקטורת הפריסה, אחסון משותף (`WAL & Delta Shards`) ואבטחה

מערכת **Aurora IR** פועלת ישירות על גבי כונני רשת ארגוניים (SMB / NetApp / Windows File Share) וברשתות סגורות (Air-Gapped) **ללא צורך בשרת Backend או במסד נתונים מרכזי**.

```mermaid
flowchart TD
    SMB["תיקיית אירוע בכונן רשת משותף (SMB / Share)"]
    MASTER["INC-2026-408.fox / .sqlite (Master Case - WAL)"]
    SHARDS["case_data/analysts/*.json (קבצי טיוטה נפרדים לכל בקר)"]
    JOURNAL["case_data/journal/audit.ndjson (יומן ביקורת Append-Only)"]
    A1["עמדת בקר SOC 1 (לשונית DANA)"]
    A2["עמדת בקר SOC 2 (לשונית YOAV)"]
    OWNER["עמדת בעל התיק (Case Owner — PIN + Merge)"]

    A1 -->|"כתיבה אטומית ללא נעילה"| SHARDS
    A2 -->|"כתיבה אטומית ללא נעילה"| SHARDS
    SHARDS -->|"מיזוג מבוקר (Merge)"| OWNER
    OWNER -->|"כתיבת WAL אטומית"| MASTER
    OWNER --> JOURNAL
    SMB --- MASTER
    SMB --- SHARDS
    SMB --- JOURNAL
```

### הנחיות פריסה, הרשאות ותאימות אבטחה:
1. **הרשאות בכונן הרשת**: צרו תיקייה ייעודית לכל אירוע (`\\soc-fs01\Cases\INC-2026-XXX\`) והעניקו לקבוצת בקרי ה-SOC הרשאת **`Modify`** (נדרש להחלפת קובצי `.wal` אטומיים עם Retry של `5000ms`).
2. **שחזור מקריסה (`Crash Recovery`)**: כל עמדה שומרת גיבוי התאוששות מקומי אוטומטי ב-`%APPDATA%\Aurora\aurora_session_recovery.json`.
3. **אבטחת `Case Owner PIN` (RBAC)**: קוד ה-PIN של בעל התיק נשמר בתוך ה-`.fox` כ-**Salted SHA-256 Hash** בלבד (לעולם לא בטקסט גלוי). בפתיחת תיק בעל בעלים בעמדה אחרת, המערכת ננעלת אוטומטית למצב `Admin Locked` ומציגה את חלון בחירת המשתמש (`Choose Your User Profile`).
4. **תאימות מלאה לסריקות AV / YARA / EDR**: החל מגרסה `v2.5.0`, כלל קובצי הקוד עברו סריקת ניקיון מלאה (**0 ממצאים**) — ללא חתימות EICAR, ללא פקודות PowerShell Download Cradle, ללא `comsvcs.dll` / `MiniDump`, ללא `eval()` / `child_process` וללא כתובות Tor חיות.

---

## 2. חיבור שרת מודל שפה מקומי / ארגוני (`Local & Enterprise LLM`)

להפעלת כפתור **`AI Extract`** על גבי שרת AI פנים-ארגוני מבלי להוציא מידע מהארגון:
1. לחצו על **`⚙`** בסרגל העליון -> **`LLM Connection Settings…`** (או `Ctrl+,` — דורש הרשאת בעל תיק אם האדמין נעול).

![הגדרת שרת LLM מקומי ובדיקת חיבור](images/sop_11_admin_ai_settings.png)

2. **`①` בחירת תבנית שרת**: `Ollama` (`http://<server>:11434/v1`), `LM Studio` (`:1234/v1`), `Open WebUI`, `vLLM` או `Gemini API`.
3. **`②` כתובת Endpoint ומפתח API**: מפתח ה-API נשמר אך ורק מקומית בעמדה (`aurora_ai_settings.json`) **ולעולם לא בתוך קובץ התיק המשותף**.
4. **`③` שליפת מודלים (`↻ Fetch Models`)**: בחרו מודל (מומלץ `llama3.1:8b-instruct` או `qwen2.5-coder:14b`) והשאירו `Temperature` על `0.1`.
5. **`④` + `⑤` בדיקה ושמירה**: לחצו **`Test Connection`**, ודאו חיווי ירוק (`ms`), ולחצו **`Save AI Settings`**.

---

## 3. הגדרות תיק ואינטגרציות מודיעין (`Case Details, MISP & VirusTotal`)

1. לחצו על **`⚙ -> MISP & VirusTotal Keys…`** (או מתפריט התיק -> `Case Details, MISP & VT…`).

![הגדרת פרטי תיק, חיבור MISP ו-VirusTotal](images/sop_12_admin_case_misp_vt.png)

- **`①` לשוניות ההגדרה**: `Case Details` (מזהה אירוע, לקוח, תקציר ל-SitRep), `MISP Threat Sharing` (`②`) ו-`VirusTotal` (בדיקת Hash מהירה מתפריט קליק ימני בטבלת `Malware`).
- **`③` שמירה (`Save Configuration`)**.

---

## 4. ניהול והתאמה אישית מלאה בסטודיו (`Customization Studio`)

סטודיו ההתאמה האישית (**`Customize & Templates`** בתחתית סרגל הצד) מאפשר להתאים את Aurora IR בדיוק לשפה, לתהליכים ולהרשאות של הארגון — ולהפיץ קובץ תצורה אחיד לכל עמדות ה-SOC!

![סטודיו ההתאמה האישית — לשוניות, שפה ותמונות מוטמעות בשורות](images/sop_13_admin_customization_studio.png)

### חמש לשוניות הניהול בסטודיו:
1. **`1. Sidebar Tabs & UI`**:
   - מעבר שפת לשוניות הצד בין **`עברית`** ל-**`English`**, הסתרת מודולים מיותרים, שינוי שמות וסידור מחדש (`↑` / `↓`).
   - בחירת מסך פתיחה (`Case Overview` / `Timeline`), הפעלה/כיבוי של `Quick-Add Bar`, ומתג **`Show Pasted Images Inline in Rows`** להצגת תצוגה מקדימה של צילומי מסך ישירות בתוך שורות הטבלה!
2. **`2. IR Playbook Templates`**: עריכה, הוספה ומחיקה של תבניות פק״לי תגובה ורשימות המשימות הנפתחות אוטומטית עם אירוע חדש.
3. **`3. Dropdowns & Taxonomy`**: התאמה מלאה של רשימות הבחירה (סוגי אירועים, Kill Chain, סוגי שרתים, סטטוסים וראיות).
4. **`4. SitRep & Team Branding`**: שם היחידה, סיווג אבטחה (`TLP:AMBER+STRICT`), שפת ברירת מחדל ופרקי דו״ח ה-SitRep.
5. **`5. Roles & Permissions` (חדש ב-v2.5!)**: התאמה מלאה של **תפקידי החקירה (`Investigation Roles`)** ו-**פרופילי ההרשאות (`Custom Permission Profiles`)**!

![לשונית התאמת תפקידי חקירה ופרופילי הרשאות בסטודיו](images/sop_18_studio_roles_perms.png)

- **`①` לשונית `5. Roles & Permissions`**: מרכזת את כל הרשאות המשתמשים ותפקידי הצוות.
- **`②` טבלת פרופילי הרשאות מותאמים (`+ New Permission Profile`)**: לכל פרופיל ניתן להגדיר במדויק 6 הרשאות (`Edit Own Tab`, `Delete Rows`, `AI Extract`, `Export Reports`, `Merge to Master`, `Case Settings`). מחיקת משתמשים וניהול `Owner PIN` נשארים תמיד בלעדיים ל-`Case Owner`.
- **`③` רשימת תפקידי חקירה (`Investigation Roles`)**: עריכה שורה-אחר-שורה (עברית או אנגלית) המזינה אוטומטית את תפריט הוספת המשתמשים (`+ Analyst`).

### הפצת תצורה אחידה לכל עמדות ה-SOC (`Export / Import Team Config`):
לחצו בראש מסך הסטודיו על **`Export Team Config`** ושמרו `aurora_team_config.json` בתיקייה משותפת. בכל עמדת בקר SOC לחצו **`Import Config`** לטעינה מיידית של כל הלשוניות, ה-Playbooks, המילונים, התפקידים ופרופילי ההרשאות!

---

## 5. תחזוקה ופתרון תקלות למנהלי מערכת

| תרחיש / תקלה | סיבה אפשרית | פתרון מומלץ |
| :--- | :--- | :--- |
| בקר לא יכול לערוך `Master` או לפתוח `Case Settings` / `Studio` | תיק האירוע מוגן ע״י `Case Owner` במצב `Admin Locked` | הבקר יעבוד בלשונית האישית שלו (`+ Analyst`); פעולות אדמין יבוצעו ע״י בעל התיק לאחר הזנת PIN. |
| בדיקת `Test Connection` לשרת Ollama נכשלת | Ollama מאזין ל-`127.0.0.1` בלבד | הגדירו בשרת `OLLAMA_HOST=0.0.0.0:11434` ופתחו פורט `11434` מ-VLAN ה-SOC בלבד. |
| עמדה כבתה פתאומית לפני `Ctrl+S` | הפסקת חשמל / סגירה כפויה | בהפעלה הבאה של `Aurora.exe` העמדה משחזרת אוטומטית מ-`aurora_session_recovery.json`. |
| צורך בארכוב תיק סגור לביקורת | סגירת אירוע ושימור שרשרת משמורת | גיבוי קובץ ה-`.fox` יחד עם תיקיית `_case_data` (`audit.ndjson`) + דו״ח `SitRep HTML` ו-`Slide PNG`. |
