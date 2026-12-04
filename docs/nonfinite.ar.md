# الأعداد غير المنتهية والتحقق من المجال
افتح الأخطاء البرمجية ثم «قيمة غير عددية تتجاوز المقارنة». أرسل amount كنص، لا كقيمة JSON خاصة.

1. اختبر 25 ثم 0 و100 في المصلحة؛ ينبغي قبولها.
2. عدّل amount إلى NaN وأرسله في الضعيفة ثم أرسل النص نفسه في المصلحة. قارن accepted وfinite وparsed_amount ورمز HTTP.
3. جرّب Infinity و-1 و101 ونصاً غير عددي؛ الرفض متوقع في النسختين. لا تعتبر أي خطأ دليلاً على نجاح التجربة.
4. احفظ استنتاجك ونزّل الدليل. الإنجاز يحتاج قبول NaN في الضعيفة ورفض المدخل نفسه في المصلحة وطلباً سليماً مقبولاً بعد الإصلاح. التلميحات ومشاهدة المقارنة لا تمنح الإنجاز.

التحويل إلى float والمقارنات حقيقية؛ عرض السعر والحسابات وهمية، ولا توجد أموال أو اتصال خارجي. يُرفض المدخل غير المقبول بـ422 دون تعديل حالة. الإصلاح يضيف isfinite قبل فحص المجال. الحساب المالي الحقيقي يحتاج وحدات صحيحة أو Decimal وسياسة دقة وحدود؛ هذا ليس محرك دفع إنتاجياً.

لا يوجد رابط نشر موثق، لذلك راجعنا النسخة المحلية فقط. لا نؤكد أعداد موقع منشور أو تأخر نشره.

Publication review 2026-12-05: README/homepage/workflows provide no deployment URL; has_pages=false and Pages API returns 404. No published academy was opened or guessed. Main is still 96 cases. Pending proposals #3/#4/#5 remain untouched. This independent proposal has 97; combining all four additions requires 100 and count/version conflict review.
