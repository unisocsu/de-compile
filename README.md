# Ghidra Decompile – דה-קומפילציה של ספרייה מקורית

Workflow של GitHub Actions שמפעיל את **Ghidra** במצב headless כדי לעבור על פונקציות מיוצאות (exports) ופונקציות JNI בספרייה מקורית `lib.so` ולשחזר מהן קוד דמוי-C קריא.

## מה יש בריפו

| קובץ | תיאור |
|---|---|
| `lib.so` | הספרייה הבינארית לניתוח (arm64, כ-363KB – אותה ספרייה כמו `libnative-sec-lib_arm64.so` ב-`moovidos-patching`) |
| `.github/workflows/decompile.yml` | Workflow **Ghidra Decompile** (הפעלה ידנית `workflow_dispatch`) |
| `scripts/DecompileAllExports.java` | סקריפט Ghidra (post-script) שמייצר את הפסאודו-קוד |

## מה ה-workflow עושה

1. מוריד את **Ghidra 11.2.1** ופורס אותו.
2. מריץ `analyzeHeadless` על `lib.so` עם הסקריפט `DecompileAllExports.java`.
3. מעלה את הלוג והפלט כ-Artifacts:
   - `ghidra-log` – לוג הניתוח
   - `decompiled-output` – קובץ הפלט `out/result.c`

## מה הסקריפט `DecompileAllExports` עושה

- עובר על כל הפונקציות המיוצאות (exports) של הספרייה.
- מזהה פונקציות עם שם בסגנון JNI (`Java_...`) ופונקציות "זריעה" (seed) חשובות, כגון `uECC_verify`, `sha256_*`, `hmac_sha256`, `verifyAppSignature`.
- בנוסף, מושך את הפונקציות הקוראות (callers) של אותן פונקציות – כך אפשר למצוא גם את המימוש האמיתי של פונקציות native שנרשמות דינמית באמצעות `RegisterNatives` ושאין להן שם ייצוא בסגנון `Java_...`.
- כותב את כל התוצאות לקובץ אחד (`getScriptArgs()[0]`) כקוד דמוי-C.

## הפעלה

`Actions → Ghidra Decompile → Run workflow`, ואז הורדת ה-Artifacts מהריצה.

> הניתוח נועד למחקר ולבדיקת ספריות שבבעלותכם או שקיבלתם רשות לנתח אותן.
